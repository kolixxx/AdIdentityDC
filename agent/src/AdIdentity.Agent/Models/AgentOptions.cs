namespace AdIdentity.Agent.Models;

/// <summary>
/// Process role for the same published binary. See docs/collector.adoc.
/// </summary>
public enum AgentRole
{
    /// <summary>Pilot: local Security log → LDAP → OPNsense.</summary>
    Standalone = 0,

    /// <summary>DC node: forward raw events to a Collector; no LDAP/push.</summary>
    Sensor = 1,

    /// <summary>Central store: ingest from sensors → LDAP → OPNsense; resync API.</summary>
    Collector = 2
}

public sealed class AgentOptions
{
    public const string SectionName = "AdIdentity";

    /// <summary>
    /// Standalone (default), Sensor (on each DC), or Collector (AdCollector host).
    /// </summary>
    public AgentRole Role { get; set; } = AgentRole.Standalone;

    public string PluginBaseUrl { get; set; } = "https://opnsense.local";

    /// <summary>
    /// Sensor only: base URL of the Collector ingest API
    /// (e.g. http://10.0.1.100:8443). Ignored in Standalone/Collector.
    /// </summary>
    public string CollectorBaseUrl { get; set; } = "";

    public string SharedToken { get; set; } = "";

    /// <summary>
    /// [D9] Permit pushing over plain HTTP to a remote host. The shared token
    /// travels in an Authorization header, so without TLS anyone on the path can
    /// read it and then forge sessions. Off by default: the agent refuses to start
    /// rather than leak the token silently. Loopback needs no flag.
    /// </summary>
    public bool AllowInsecureTransport { get; set; } = false;

    /// <summary>
    /// Accept any TLS certificate from an https:// PluginBaseUrl (OPNsense ships a
    /// self-signed web GUI certificate). The channel stays encrypted, but anyone who
    /// can answer on that address receives the shared token. Prefer trusting the
    /// OPNsense CA on this host; keep false in production.
    /// </summary>
    public bool PluginIgnoreSslErrors { get; set; } = false;

    /// <summary>
    /// HttpListener prefix host. Use "+" for all interfaces; "0.0.0.0" is not a valid prefix.
    /// </summary>
    public string ListenAddr { get; set; } = "+";
    public int ListenPort { get; set; } = 8443;

    /// <summary>
    /// [D9] Serve the Agent API over HTTPS. HttpListener takes the certificate from
    /// the port binding, not from this process, so a certificate must already be
    /// attached with `netsh http add sslcert` — see docs/configuration.adoc.
    /// </summary>
    public bool ApiUseHttps { get; set; } = false;
    public int SessionTtlSec { get; set; } = 43200;

    /// <summary>
    /// Extra attempts when a push to the plugin fails transiently (0 disables retry).
    /// </summary>
    public int PushRetryCount { get; set; } = 3;

    /// <summary>
    /// First backoff step in milliseconds; doubles per attempt.
    /// </summary>
    public int PushRetryDelayMs { get; set; } = 500;

    /// <summary>
    /// Re-push all active sessions this often (seconds); 0 disables.
    /// Recovers state the plugin missed while it was unreachable.
    /// </summary>
    public int ReconcileIntervalSec { get; set; } = 120;

    /// <summary>
    /// Minimum interval between accepted activity refreshes for one session.
    /// Limits disk writes and plugin pushes when 4769 events are frequent.
    /// </summary>
    public int ActivityRefreshMinIntervalSec { get; set; } = 60;

    /// <summary>
    /// [D23 login-memory] Allow an activity event to restore a session that already
    /// timed out, but only for a user and address confirmed by an earlier logon.
    /// Set to false to fall back to plain TTL from logon; see PROJECT_STATE.md.
    /// </summary>
    public bool ActivityRecreateEnabled { get; set; } = true;

    /// <summary>
    /// [D23 login-memory] How long a confirmed logon address stays eligible for
    /// restore (hours). Should exceed SessionTtlSec. 0 disables the memory.
    /// </summary>
    public int LoginMemoryHours { get; set; } = 24;

    public List<string> MonitoredGroups { get; set; } = new();
    public LdapOptions Ldap { get; set; } = new();
    public EventFilterOptions Events { get; set; } = new();
    public DhcpOptions Dhcp { get; set; } = new();
}

public sealed class LdapOptions
{
    /// <summary>
    /// If true, use StubGroupResolver instead of real LDAP (dev/demo only).
    /// </summary>
    public bool UseStubResolver { get; set; } = false;

    public string Host { get; set; } = "localhost";
    public int Port { get; set; } = 636;
    public bool UseSsl { get; set; } = true;

    /// <summary>
    /// Lab-only: accept any LDAP TLS certificate. Keep false in production.
    /// </summary>
    public bool IgnoreSslErrors { get; set; } = false;

    public string BindDn { get; set; } = "";
    public string BindPassword { get; set; } = "";
    public string BaseDn { get; set; } = "";

    /// <summary>
    /// Track only accounts under these DNs (nested OUs included), e.g.
    /// "OU=Office,DC=corp,DC=local". Empty: every account under BaseDn.
    /// Group lookup still searches all of BaseDn.
    /// </summary>
    public List<string> UserSearchBases { get; set; } = new();

    /// <summary>
    /// Resolve nested group membership via LDAP_MATCHING_RULE_IN_CHAIN.
    /// </summary>
    public bool UseNestedGroups { get; set; } = true;

    /// <summary>
    /// Cache user→groups lookups (seconds). 0 disables cache.
    /// </summary>
    public int CacheSeconds { get; set; } = 600;
}

public sealed class DhcpOptions
{
    /// <summary>
    /// Watch the DHCP server on this same machine and drop a session when its
    /// address is given to another MAC, or when that lease disappears.
    /// Off by default. Static addresses have no lease and are left alone.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>How often to read active leases, in seconds. Minimum 5.</summary>
    public int PollSeconds { get; set; } = 15;
}

public sealed class EventFilterOptions
{
    /// <summary>
    /// If true, do not read Security Event Log (dev/demo only).
    /// </summary>
    public bool UseStubCollector { get; set; } = false;

    public bool Accept4768 { get; set; } = true;
    public bool Accept4769 { get; set; } = true;
    public bool Accept4624 { get; set; } = true;
    public List<int> LogonTypes4624 { get; set; } = new() { 10 };

    // No Accept4776: NTLM validation events carry a Workstation name, never a
    // client address, so they cannot produce a session. Support was removed in
    // D27 rather than left as a switch that does nothing.
}
