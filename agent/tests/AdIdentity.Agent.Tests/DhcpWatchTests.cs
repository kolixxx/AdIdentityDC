using AdIdentity.Agent.Abstractions;
using AdIdentity.Agent.Models;
using AdIdentity.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace AdIdentity.Agent.Tests;

public class DhcpWatchTests
{
    private static Session Session(string ip = "10.0.1.10") => new()
    {
        User = "ivanov",
        Domain = "TRAINING",
        Ip = ip,
        Groups = ["Managers"],
        Event = "login",
        Ts = DateTimeOffset.Parse("2026-11-29T00:00:00Z")
    };

    private static Dictionary<string, string> Mac(string ip, string mac) =>
        new(StringComparer.OrdinalIgnoreCase) { [ip] = mac };

    [Fact]
    public void A_static_address_with_no_lease_is_kept()
    {
        var result = DhcpWatch.Evaluate([Session()], new Dictionary<string, string>(), new Dictionary<string, string>());

        Assert.Empty(result.Removals);
        Assert.Empty(result.Owners);
    }

    [Fact]
    public void The_first_lease_is_remembered_and_does_not_remove_the_session()
    {
        var result = DhcpWatch.Evaluate(
            [Session()],
            new Dictionary<string, string>(),
            Mac("10.0.1.10", "00-50-56-b6-a4-09"));

        Assert.Empty(result.Removals);
        Assert.Equal("005056B6A409", result.Owners["10.0.1.10"]);
    }

    [Fact]
    public void The_same_mac_renewing_changes_nothing()
    {
        var owners = Mac("10.0.1.10", "005056B6A409");
        var result = DhcpWatch.Evaluate([Session()], owners, Mac("10.0.1.10", "00:50:56:B6:A4:09"));

        Assert.Empty(result.Removals);
        Assert.Equal(owners["10.0.1.10"], result.Owners["10.0.1.10"]);
    }

    [Fact]
    public void A_hardware_type_prefix_is_the_same_mac()
    {
        var result = DhcpWatch.Evaluate(
            [Session()],
            Mac("10.0.1.10", "005056B6A409"),
            Mac("10.0.1.10", "01-00-50-56-b6-a4-09"));

        Assert.Empty(result.Removals);

        var longer = DhcpWatch.Evaluate(
            [Session()],
            Mac("10.0.1.10", "005056B6A409"),
            Mac("10.0.1.10", "0100005056b6a409"));

        Assert.Empty(longer.Removals);
    }

    [Fact]
    public void A_different_mac_removes_the_session()
    {
        var result = DhcpWatch.Evaluate(
            [Session()],
            Mac("10.0.1.10", "00-50-56-b6-a4-09"),
            Mac("10.0.1.10", "00-11-22-33-44-55"));

        var removal = Assert.Single(result.Removals);
        Assert.Equal(DhcpWatch.Reassigned, removal.Reason);
        Assert.Equal("ivanov", removal.User);
        Assert.Equal("10.0.1.10", removal.Ip);
        Assert.False(result.Owners.ContainsKey("10.0.1.10"));
    }

    [Fact]
    public void A_lease_that_disappears_after_it_was_seen_removes_the_session()
    {
        var result = DhcpWatch.Evaluate(
            [Session()],
            Mac("10.0.1.10", "005056B6A409"),
            new Dictionary<string, string>());

        Assert.Equal(DhcpWatch.Released, Assert.Single(result.Removals).Reason);
    }

    [Fact]
    public void An_owner_without_a_session_is_forgotten()
    {
        var result = DhcpWatch.Evaluate(
            [],
            Mac("10.0.1.10", "005056B6A409"),
            Mac("10.0.1.10", "00-11-22-33-44-55"));

        Assert.Empty(result.Removals);
        Assert.Empty(result.Owners);
    }

    [Fact]
    public void One_json_object_and_an_array_both_parse()
    {
        var one = PowerShellDhcpLeaseReader.Parse("""{"ip":"10.0.1.10","mac":"00-50-56-b6-a4-09"}""");
        var many = PowerShellDhcpLeaseReader.Parse(
            """[{"ip":"10.0.1.10","mac":"aa"},{"ip":" ","mac":"bb"},{"ip":"10.0.1.11","mac":""}]""");

        Assert.Equal("10.0.1.10", Assert.Single(one).Ip);
        Assert.Equal("10.0.1.10", Assert.Single(many).Ip);
    }

    [Fact]
    public void A_reservation_in_use_counts_and_an_unused_one_does_not()
    {
        var rows = PowerShellDhcpLeaseReader.Parse(
            """
            [
              {"ip":"10.0.1.10","mac":"00-50-56-b6-a4-09","state":"ActiveReservation"},
              {"ip":"10.0.1.11","mac":"00-11-22-33-44-55","state":"Active"},
              {"ip":"10.0.1.12","mac":"00-11-22-33-44-66","state":"InactiveReservation"},
              {"ip":"10.0.1.13","mac":"00-11-22-33-44-77","state":"Expired"}
            ]
            """);

        Assert.Equal(["10.0.1.10", "10.0.1.11"], rows.Select(r => r.Ip).ToArray());
    }

    [Fact]
    public void Empty_output_is_no_leases()
    {
        Assert.Empty(PowerShellDhcpLeaseReader.Parse(""));
        Assert.Empty(PowerShellDhcpLeaseReader.Parse("[]"));
    }
}

public class DhcpLeaseWorkerTests
{
    [Fact]
    public async Task A_failed_plugin_removal_keeps_the_owner_and_the_session()
    {
        var dir = Path.Combine(Path.GetTempPath(), "adidentity-dhcp-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "dhcp-owners.json");
        await File.WriteAllTextAsync(path, """{"10.0.1.10":"005056B6A409"}""");

        var store = new FakeSessionStore();
        store.Upsert(new Session
        {
            User = "ivanov",
            Domain = "TRAINING",
            Ip = "10.0.1.10",
            Groups = ["Managers"],
            Event = "login",
            Ts = DateTimeOffset.UtcNow
        });
        var plugin = new ThrowingPlugin();
        var reader = new ScriptedReader
        {
            Leases = [new DhcpLease("10.0.1.10", "00-11-22-33-44-55")]
        };
        var worker = NewWorker(reader, store, plugin, path);
        worker.LoadOwners();

        await worker.PollAsync(CancellationToken.None);

        Assert.Empty(plugin.Removals);
        Assert.Equal(1, store.Count);
        Assert.Contains("005056B6A409", await File.ReadAllTextAsync(path));
        Directory.Delete(dir, recursive: true);
    }

    [Fact]
    public async Task A_failed_read_does_not_rewrite_the_owner_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), "adidentity-dhcp-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "dhcp-owners.json");
        const string original = """{"10.0.1.10":"005056B6A409"}""";
        await File.WriteAllTextAsync(path, original);

        var worker = NewWorker(new ScriptedReader { Fail = true }, new FakeSessionStore(), new ThrowingPlugin(), path);
        worker.LoadOwners();

        await Assert.ThrowsAsync<InvalidOperationException>(() => worker.PollAsync(CancellationToken.None));
        Assert.Equal(original, await File.ReadAllTextAsync(path));
        Directory.Delete(dir, recursive: true);
    }

    [Fact]
    public async Task An_unchanged_poll_does_not_rewrite_the_owner_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), "adidentity-dhcp-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "dhcp-owners.json");
        // Compact on purpose: a rewrite would come back indented.
        const string original = """{"10.0.1.10":"005056B6A409"}""";
        await File.WriteAllTextAsync(path, original);

        var store = new FakeSessionStore();
        store.Upsert(new Session
        {
            User = "ivanov",
            Domain = "TRAINING",
            Ip = "10.0.1.10",
            Groups = ["Managers"],
            Event = "login",
            Ts = DateTimeOffset.UtcNow
        });
        var reader = new ScriptedReader { Leases = [new DhcpLease("10.0.1.10", "00-50-56-b6-a4-09")] };
        var worker = NewWorker(reader, store, new ThrowingPlugin(), path);
        worker.LoadOwners();

        await worker.PollAsync(CancellationToken.None);
        await worker.PollAsync(CancellationToken.None);

        Assert.Equal(original, await File.ReadAllTextAsync(path));
        Directory.Delete(dir, recursive: true);
    }

    [Fact]
    public async Task A_corrupt_owner_file_is_replaced_and_leaves_no_temp_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), "adidentity-dhcp-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "dhcp-owners.json");
        // What a power cut left on the lab collector: a file of zero bytes' worth of NULs.
        await File.WriteAllBytesAsync(path, new byte[16]);

        var worker = NewWorker(new ScriptedReader(), new FakeSessionStore(), new ThrowingPlugin(), path);
        worker.LoadOwners();

        await worker.PollAsync(CancellationToken.None);

        Assert.Equal("{}", (await File.ReadAllTextAsync(path)).Trim());
        Assert.False(File.Exists(path + ".tmp"));
        Directory.Delete(dir, recursive: true);
    }

    private static DhcpLeaseWorker NewWorker(
        IDhcpLeaseReader reader, ISessionStore store, IPluginClient plugin, string path) =>
        new(reader, store, plugin, Options.Create(new AgentOptions()), NullLogger<DhcpLeaseWorker>.Instance, path);

    private sealed class ScriptedReader : IDhcpLeaseReader
    {
        public List<DhcpLease> Leases { get; init; } = [];
        public bool Fail { get; init; }

        public Task<IReadOnlyList<DhcpLease>> ReadActiveAsync(CancellationToken cancellationToken)
        {
            if (Fail)
            {
                throw new InvalidOperationException("dhcp unavailable");
            }

            return Task.FromResult<IReadOnlyList<DhcpLease>>(Leases);
        }
    }

    private sealed class ThrowingPlugin : IPluginClient
    {
        public List<string> Removals { get; } = [];

        public Task UpsertAsync(Session session, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task RemoveAsync(string user, string domain, string ip, string reason, CancellationToken cancellationToken)
        {
            throw new HttpRequestException("plugin down");
        }
    }
}
