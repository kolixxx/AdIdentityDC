using AdIdentity.Agent.Models;

namespace AdIdentity.Agent.Services;

/// <summary>
/// Decides which sessions lost their address according to DHCP, without
/// talking to Windows. A session is removed only after a lease was seen for
/// its address: a missing lease on the first look is a static address or a
/// lease that has not been read yet, and neither is evidence that the holder
/// left.
/// </summary>
public static class DhcpWatch
{
    public const string Reassigned = "dhcp_reassigned";
    public const string Released = "dhcp_released";

    public readonly record struct Removal(string User, string Domain, string Ip, string Reason);

    public readonly record struct Result(
        IReadOnlyDictionary<string, string> Owners,
        IReadOnlyList<Removal> Removals);

    public static Result Evaluate(
        IEnumerable<Session> sessions,
        IReadOnlyDictionary<string, string> owners,
        IReadOnlyDictionary<string, string> activeLeases)
    {
        var next = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var removals = new List<Removal>();

        foreach (var session in sessions)
        {
            var ip = session.Ip.Trim();
            owners.TryGetValue(ip, out var knownRaw);
            activeLeases.TryGetValue(ip, out var leaseRaw);
            var known = NormalizeMac(knownRaw);
            var lease = NormalizeMac(leaseRaw);

            if (lease is null)
            {
                if (known is not null)
                {
                    removals.Add(new Removal(session.User, session.Domain, ip, Released));
                }

                continue;
            }

            if (known is null || known == lease)
            {
                next[ip] = lease;
                continue;
            }

            removals.Add(new Removal(session.User, session.Domain, ip, Reassigned));
        }

        return new Result(next, removals);
    }

    /// <summary>
    /// Hex only, upper case. 14 or 16 digits keep the last 12, so a hardware-type
    /// prefix compares equal to the bare MAC.
    /// </summary>
    public static string? NormalizeMac(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var hex = new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length is 14 or 16)
        {
            hex = hex[^12..];
        }

        return hex.Length == 0 ? null : hex;
    }
}
