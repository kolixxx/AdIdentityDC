using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace AdIdentity.Agent.Services;

public readonly record struct DhcpLease(string Ip, string Mac);

public interface IDhcpLeaseReader
{
    Task<IReadOnlyList<DhcpLease>> ReadActiveAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Active leases from the DHCP server role on this machine. A failure throws
/// and removes nothing: an unread table is not an empty table.
/// </summary>
public sealed class PowerShellDhcpLeaseReader : IDhcpLeaseReader
{
    // ScopeId is mandatory, so a call without it sits at a prompt. Walk every
    // scope instead. ActiveReservation is a reservation the client is using.
    private const string Script = """
        $scopes = @(Get-DhcpServerv4Scope -ErrorAction Stop)
        $leases = foreach ($scope in $scopes) {
            Get-DhcpServerv4Lease -ScopeId $scope.ScopeId -ErrorAction Stop
        }
        $leases = @($leases)
        if ($leases.Count -eq 0) { '[]'; return }
        $leases | ForEach-Object {
            [pscustomobject]@{ ip = [string]$_.IPAddress; mac = [string]$_.ClientId; state = [string]$_.AddressState }
        } | ConvertTo-Json -Compress
        """;

    public async Task<IReadOnlyList<DhcpLease>> ReadActiveAsync(CancellationToken cancellationToken)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(Script));
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = "-NoProfile -NonInteractive -EncodedCommand " + encoded,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        process.Start();
        process.StandardInput.Close();
        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("Reading DHCP leases took longer than 20 seconds.");
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                string.IsNullOrWhiteSpace(stderr) ? "Get-DhcpServerv4Lease failed." : stderr.Trim());
        }

        return Parse(stdout);
    }

    internal static IReadOnlyList<DhcpLease> Parse(string json)
    {
        var text = json.Trim();
        if (text.Length == 0)
        {
            return [];
        }

        using var doc = JsonDocument.Parse(text);
        var rows = doc.RootElement.ValueKind == JsonValueKind.Array
            ? doc.RootElement.EnumerateArray().ToList()
            : [doc.RootElement];

        var leases = new List<DhcpLease>();
        foreach (var row in rows)
        {
            var ip = row.TryGetProperty("ip", out var ipValue) ? ipValue.GetString() : null;
            var mac = row.TryGetProperty("mac", out var macValue) ? macValue.GetString() : null;
            var state = row.TryGetProperty("state", out var stateValue) ? stateValue.GetString() : null;
            if (string.IsNullOrWhiteSpace(ip) || DhcpWatch.NormalizeMac(mac) is null || !IsHeld(state))
            {
                continue;
            }

            leases.Add(new DhcpLease(ip.Trim(), mac!.Trim()));
        }

        return leases;
    }

    /// <summary>
    /// A missing state stays, so a row that only has ip and mac still counts.
    /// InactiveReservation is a reservation nobody is using right now.
    /// </summary>
    private static bool IsHeld(string? state) =>
        string.IsNullOrWhiteSpace(state)
        || state.Equals("Active", StringComparison.OrdinalIgnoreCase)
        || state.Equals("ActiveReservation", StringComparison.OrdinalIgnoreCase);
}
