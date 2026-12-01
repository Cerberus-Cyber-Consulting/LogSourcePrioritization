using System.Text.RegularExpressions;

namespace LogPriority.Core.Inventory;

/// <summary>
/// One way to count the log sources inside a table that aggregates many of them: the distinct, non-empty
/// values of <paramref name="Column"/> (computers in WindowsEvent, subscriptions in AzureActivity, devices in
/// DeviceProcessEvents). Only counts leave the tenant, never the values themselves.
/// </summary>
/// <param name="Table">The table, canonical casing of the Log Baseline.</param>
/// <param name="Id">What applicability.json names (expectedSources.*.dimension): lowercase letters, digits, dashes.</param>
/// <param name="Noun">Singular, for sentences: "computer".</param>
/// <param name="Plural">"computers".</param>
/// <param name="Column">The column counted. A constant of this file, never user input (no other interpolation into KQL).</param>
/// <param name="Description">What one value stands for, shown next to the count.</param>
/// <param name="Check">What to check on the missing ones: ends the "missing sources" recommendation.</param>
/// <param name="Hunting">Counted in Defender XDR advanced hunting (a Defender XDR-native table) instead of the workspace.</param>
public sealed record SourceDimension(string Table, string Id, string Noun, string Plural, string Column, string Description, string Check, bool Hunting = false)
{
    /// <summary>"CommonSecurityLog:devices": stable key for logs and tests.</summary>
    public string Key => $"{Table}:{Id}";
}

/// <summary>
/// The tables whose log sources Log Source Prioritization counts (lsp-inventory stage 7, lsp-assessment
/// "expected sources"), with the column that identifies a source. LSP's own list, not part of the Log Baseline.
/// A table only appears here when one column reliably names the sender; a new entry needs a line in
/// the list of checks to make on a real workspace until it is.
/// </summary>
public static partial class SourceDimensions
{
    private const string WindowsComputer = "Windows computers that send it (the Computer column)";
    private const string Agent = "check the Azure Monitor Agent and the data collection rule association on them";
    private const string Diagnostics = "check their diagnostic settings";
    private const string Forwarding = "check the syslog forwarding to the log collector and the collector's data collection rule";
    private const string Onboarding = "check their Defender for Endpoint onboarding and sensor health";

    public static readonly IReadOnlyList<SourceDimension> All =
    [
        // Windows and Linux agents (Azure Monitor Agent): one source per machine.
        new("SecurityEvent", "computers", "computer", "computers", "Computer", WindowsComputer, Agent),
        new("WindowsEvent", "computers", "computer", "computers", "Computer", WindowsComputer, Agent),
        new("Event", "computers", "computer", "computers", "Computer", WindowsComputer, Agent),
        new("WindowsFirewall", "computers", "computer", "computers", "Computer", WindowsComputer, Agent),
        new("DnsEvents", "servers", "DNS server", "DNS servers", "Computer", "DNS servers that send it (the Computer column)", Agent),
        new("W3CIISLog", "servers", "web server", "web servers", "Computer", "IIS servers that send it (the Computer column)", Agent),
        new("Heartbeat", "computers", "agent", "agents", "Computer", "Machines whose agent sends a heartbeat (the Computer column)", Agent),
        new("Syslog", "hosts", "host", "hosts", "Computer", "Hosts in the syslog header (the Computer column)", Forwarding),

        // CEF: the syslog host, or the device the CEF message names.
        new("CommonSecurityLog", "hosts", "host", "hosts", "Computer", "Hosts in the syslog header (the Computer column)", Forwarding),
        new("CommonSecurityLog", "devices", "device", "devices", "DeviceName", "Devices the CEF message names (DeviceName, from dvchost)", Forwarding),

        // Azure control plane and diagnostics: one source per subscription or resource.
        new("AzureActivity", "subscriptions", "subscription", "subscriptions", "SubscriptionId", "Subscriptions whose activity log is collected", "check that their activity log is sent to this workspace (the Azure Activity connector or a diagnostic setting per subscription)"),
        new("AzureDiagnostics", "subscriptions", "subscription", "subscriptions", "SubscriptionId", "Subscriptions with resources that send diagnostics here", Diagnostics),
        new("AzureDiagnostics", "resources", "resource", "resources", "ResourceId", "Azure resources that send diagnostics here (the ResourceId column)", Diagnostics),
        new("AZFWNetworkRule", "firewalls", "firewall", "firewalls", "_ResourceId", "Azure Firewalls that send it", Diagnostics),
        new("AZFWApplicationRule", "firewalls", "firewall", "firewalls", "_ResourceId", "Azure Firewalls that send it", Diagnostics),
        new("AZFWNatRule", "firewalls", "firewall", "firewalls", "_ResourceId", "Azure Firewalls that send it", Diagnostics),
        new("AZFWDnsQuery", "firewalls", "firewall", "firewalls", "_ResourceId", "Azure Firewalls that send it", Diagnostics),
        new("AZFWThreatIntel", "firewalls", "firewall", "firewalls", "_ResourceId", "Azure Firewalls that send it", Diagnostics),
        new("AZFWIdpsSignature", "firewalls", "firewall", "firewalls", "_ResourceId", "Azure Firewalls that send it", Diagnostics),
        new("AGWFirewallLogs", "gateways", "application gateway", "application gateways", "_ResourceId", "Application Gateways (WAF) that send it", Diagnostics),
        new("AGWAccessLogs", "gateways", "application gateway", "application gateways", "_ResourceId", "Application Gateways that send it", Diagnostics),
        new("AZKVAuditLogs", "vaults", "key vault", "key vaults", "_ResourceId", "Key vaults that send it", Diagnostics),
        new("StorageBlobLogs", "accounts", "storage account", "storage accounts", "_ResourceId", "Storage accounts (blob service) that send it", Diagnostics),
        new("StorageFileLogs", "accounts", "storage account", "storage accounts", "_ResourceId", "Storage accounts (file service) that send it", Diagnostics),
        new("SQLSecurityAuditEvents", "databases", "database", "databases", "_ResourceId", "Azure SQL databases that send it", Diagnostics),

        // Other clouds.
        new("AWSCloudTrail", "accounts", "AWS account", "AWS accounts", "RecipientAccountId", "AWS accounts whose CloudTrail events arrive (RecipientAccountId)", "check the CloudTrail trail, the S3 bucket notifications and the SQS queue the AWS connector reads"),

        // Defender for Endpoint: one source per onboarded device, counted in advanced hunting.
        new("DeviceProcessEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceNetworkEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceFileEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceRegistryEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceLogonEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceImageLoadEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceEvents", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceInfo", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceNetworkInfo", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
        new("DeviceFileCertificateInfo", "devices", "device", "devices", "DeviceId", "Devices onboarded to Defender for Endpoint that report it", Onboarding, Hunting: true),
    ];

    private static readonly ILookup<string, SourceDimension> ByTable = All.ToLookup(d => d.Table, StringComparer.OrdinalIgnoreCase);

    /// <summary>The dimensions of a table, in the order above (the first is the default); empty when it has none.</summary>
    public static IReadOnlyList<SourceDimension> Of(string table) => ByTable[table].ToList();

    public static SourceDimension? Find(string table, string id) =>
        ByTable[table].FirstOrDefault(d => string.Equals(d.Id, id, StringComparison.Ordinal));

    /// <summary>True when every entry has a safe table name, id and column (checked by a test, and before any query).</summary>
    public static bool IsSafe(SourceDimension d) =>
        InventoryQueries.IsSafeTableName(d.Table) && IdPattern().IsMatch(d.Id) && ColumnPattern().IsMatch(d.Column);

    [GeneratedRegex("^[a-z0-9-]{1,40}$")]
    private static partial Regex IdPattern();

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]{0,63}$")]
    private static partial Regex ColumnPattern();
}
