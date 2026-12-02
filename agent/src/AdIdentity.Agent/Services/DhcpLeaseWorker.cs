using System.Text.Json;
using AdIdentity.Agent.Abstractions;
using AdIdentity.Agent.Models;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AdIdentity.Agent.Services;

/// <summary>
/// Polls the local DHCP server. The MAC of a lease is remembered with the
/// session that holds that address; a different MAC, or a lease that then
/// disappears, removes the session.
/// </summary>
public sealed class DhcpLeaseWorker : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly IDhcpLeaseReader _reader;
    private readonly ISessionStore _store;
    private readonly IPluginClient _plugin;
    private readonly DhcpOptions _options;
    private readonly ILogger<DhcpLeaseWorker> _logger;
    private readonly string _ownerPath;
    private static readonly TimeSpan FailureRepeat = TimeSpan.FromMinutes(15);

    private Dictionary<string, string> _owners = new(StringComparer.OrdinalIgnoreCase);
    private bool _rewriteOwners; // the file on disk could not be read, so replace it
    private string? _lastFailure;
    private DateTimeOffset _lastFailureLogged;

    public DhcpLeaseWorker(
        IDhcpLeaseReader reader,
        ISessionStore store,
        IPluginClient plugin,
        IOptions<AgentOptions> options,
        ILogger<DhcpLeaseWorker> logger)
        : this(reader, store, plugin, options, logger, DefaultOwnerPath())
    {
    }

    internal DhcpLeaseWorker(
        IDhcpLeaseReader reader,
        ISessionStore store,
        IPluginClient plugin,
        IOptions<AgentOptions> options,
        ILogger<DhcpLeaseWorker> logger,
        string ownerPath)
    {
        _reader = reader;
        _store = store;
        _plugin = plugin;
        _options = options.Value.Dhcp;
        _logger = logger;
        _ownerPath = ownerPath;
    }

    private static string DefaultOwnerPath()
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "AdIdentity");
        return Path.Combine(dir, "dhcp-owners.json");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("DHCP lease watch is off (Dhcp.Enabled).");
            return;
        }

        LoadOwners();
        var interval = TimeSpan.FromSeconds(Math.Max(5, _options.PollSeconds));
        _logger.LogInformation("DHCP lease watch every {Seconds}s.", interval.TotalSeconds);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollAsync(stoppingToken);
                if (_lastFailure is not null)
                {
                    _logger.LogInformation("DHCP lease read works again.");
                    _lastFailure = null;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // An unread lease table must not be treated as "everyone left".
                // Poll runs every few seconds, so the same failure is written once
                // and then again only after a quiet period, not on every poll.
                var now = DateTimeOffset.UtcNow;
                if (_lastFailure != ex.Message || now - _lastFailureLogged >= FailureRepeat)
                {
                    _logger.LogWarning(ex, "DHCP poll skipped; sessions were not removed.");
                    _lastFailure = ex.Message;
                    _lastFailureLogged = now;
                }
            }

            try
            {
                await Task.Delay(interval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    internal async Task PollAsync(CancellationToken cancellationToken)
    {
        var leases = await _reader.ReadActiveAsync(cancellationToken);
        var byIp = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var lease in leases)
        {
            byIp[lease.Ip] = lease.Mac;
        }

        var result = DhcpWatch.Evaluate(_store.GetAll(), _owners, byIp);
        var owners = new Dictionary<string, string>(result.Owners, StringComparer.OrdinalIgnoreCase);

        foreach (var removal in result.Removals)
        {
            try
            {
                await _plugin.RemoveAsync(
                    removal.User, removal.Domain, removal.Ip, removal.Reason, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Keep the previous MAC so the next poll tries this removal again.
                if (_owners.TryGetValue(removal.Ip, out var previous))
                {
                    owners[removal.Ip] = previous;
                }

                _logger.LogWarning(ex, "DHCP removal of {Ip} was not accepted; it will be retried.", removal.Ip);
                continue;
            }

            _store.Remove(removal.User, removal.Domain, removal.Ip);
            // Warning, not Information: the Windows Application log keeps warnings
            // and above by default, and an admin needs to see why a user lost access.
            _logger.LogWarning(
                "DHCP: session {Domain}\\{User} removed, address {Ip} ({Reason}).",
                removal.Domain, removal.User, removal.Ip, removal.Reason);
        }

        var changed = _rewriteOwners || !SameOwners(_owners, owners);
        _owners = owners;
        if (changed)
        {
            SaveOwners();
        }
    }

    private static bool SameOwners(Dictionary<string, string> a, Dictionary<string, string> b) =>
        a.Count == b.Count && a.All(kv => b.TryGetValue(kv.Key, out var v) && v == kv.Value);

    internal void LoadOwners()
    {
        try
        {
            if (!File.Exists(_ownerPath))
            {
                return;
            }

            var loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_ownerPath));
            if (loaded is not null)
            {
                _owners = new Dictionary<string, string>(loaded, StringComparer.OrdinalIgnoreCase);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not read {Path}; DHCP owners start empty.", _ownerPath);
            _rewriteOwners = true;
        }
    }

    private void SaveOwners()
    {
        var dir = Path.GetDirectoryName(_ownerPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        // Write beside the file and move it over, so a power cut leaves either the
        // old file or the new one, never an empty or half-written one.
        var tmp = _ownerPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_owners, JsonOptions));
        File.Move(tmp, _ownerPath, overwrite: true);
        _rewriteOwners = false;
    }
}
