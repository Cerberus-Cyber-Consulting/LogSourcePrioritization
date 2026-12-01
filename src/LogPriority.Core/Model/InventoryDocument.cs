using System.Text.Json.Serialization;

namespace LogPriority.Core.Model;

/// <summary>
/// inventory.json — facts from the tenant only, no baseline judgement (lsp-inventory). Written once,
/// atomically, at the end of a collect job. See schemas/inventory.schema.json.
/// </summary>
public sealed record InventoryDocument
{
    public int SchemaVersion { get; init; } = Documents.SchemaVersion;
    public required string Alias { get; init; }
    public required DateTime CollectedAt { get; init; }
    public InventoryWindow Window { get; init; } = new();
    public List<InventoryWorkspace> Workspaces { get; init; } = new();

    /// <summary>Workspace tables (origin workspace, one entry per workspace) and Defender XDR tables (origin xdr).</summary>
    public List<InventoryTable> Tables { get; init; } = new();

    /// <summary>Rows per source inside CommonSecurityLog / Syslog (stage 4).</summary>
    public List<SharedSourceActivity> SharedSources { get; init; } = new();

    public InventoryCounts Counts { get; init; } = new();
    public List<string> Warnings { get; init; } = new();
}

/// <summary>The windows the activity was measured over (the tenant settings at collection time).</summary>
public sealed record InventoryWindow
{
    public int ActivityDays { get; init; }
    public int RecentDays { get; init; }
    public int XdrActivityDays { get; init; }
}

public sealed record InventoryWorkspace
{
    public required string WorkspaceName { get; init; }
    public required string WorkspaceId { get; init; }
    public required string SubscriptionId { get; init; }
    public required string ResourceGroup { get; init; }

    /// <summary>The workspace's own retention (what tables with retention -1 inherit); null when not read.</summary>
    public int? RetentionInDays { get; init; }
}

public static class TableOrigins
{
    public const string Workspace = "workspace";
    public const string Xdr = "xdr";
}

public static class TableTiers
{
    public const string Analytics = "analytics";
    public const string Basic = "basic";
    public const string DataLake = "datalake";
    public const string XdrDefault = "xdr-default";
}

public static class ActivitySources
{
    public const string Usage = "usage";
    public const string Probe = "probe";
    public const string Hunting = "hunting";
}

public sealed record InventoryTable
{
    public required string Name { get; init; }

    /// <summary><see cref="TableOrigins"/>.</summary>
    public required string Origin { get; init; }

    /// <summary>The workspace name; null for origin xdr.</summary>
    public string? Workspace { get; init; }

    /// <summary>Analytics | Basic | Auxiliary as the ARM tables API reports it; null for origin xdr.</summary>
    public string? Plan { get; init; }

    /// <summary><see cref="TableTiers"/>, from TableTier.TierOf.</summary>
    public required string Tier { get; init; }

    /// <summary>Interactive retention after resolving "inherit from the workspace" (-1).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RetentionInDays { get; init; }

    /// <summary>Total retention (interactive + long-term) after resolving -1.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? TotalRetentionInDays { get; init; }

    /// <summary>True when the API said the table inherits the workspace retention.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? RetentionInherited { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? ArchiveRetentionInDays { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTime? LastPlanModifiedDate { get; init; }

    /// <summary>Microsoft | CustomLog (RestoredLogs and SearchResults are left out and only counted).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TableType { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TableSubType { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? Solutions { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? Categories { get; init; }

    /// <summary>Origin xdr: the column activity is measured on (Timestamp or TimeGenerated).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TimeColumn { get; init; }

    /// <summary>Origin xdr: the workspaces it is streamed to (same name in the workspace, with data).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<StreamedTo>? StreamedTo { get; init; }

    /// <summary>What was measured. Source null = not measured (Error says why when known).</summary>
    public TableActivity Activity { get; init; } = new();

    /// <summary>Stage 7: distinct log sources per dimension (computers, subscriptions, devices); absent when the table has no dimension or no data.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<SourceCount>? Sources { get; init; }
}

/// <summary>
/// How many distinct log sources (non-empty values of a <c>SourceDimensions</c> column) a table or shared-table
/// source had: in the window and in the last recentDays. Counts only; the values are never read out.
/// <c>seen: null</c> = not counted, <see cref="Error"/> says why.
/// </summary>
public sealed record SourceCount
{
    /// <summary>The dimension id (computers, subscriptions, devices, …) of LogPriority.Core.Inventory.SourceDimensions.</summary>
    public required string Dimension { get; init; }

    /// <summary>Distinct sources in the window the count covers (<see cref="Days"/>).</summary>
    public long? Seen { get; init; }

    /// <summary>Distinct sources in the last <see cref="RecentDays"/>.</summary>
    public long? Recent { get; init; }

    /// <summary>The window of <see cref="Seen"/>: the activity window, at most 30 days through /search, the Defender XDR window in advanced hunting.</summary>
    public int Days { get; init; }

    public int RecentDays { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Error { get; init; }
}

public sealed record StreamedTo
{
    public required string Workspace { get; init; }
    public string? Plan { get; init; }
    public required string Tier { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RetentionInDays { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? TotalRetentionInDays { get; init; }
}

/// <summary>
/// Activity of one table in the window. Usage: GB figures and hours; probes and hunting: row counts
/// and timestamps. A probe with <c>rows: 0</c> is confirmed empty; <c>source: null</c> is not measured.
/// </summary>
public sealed record TableActivity
{
    /// <summary><see cref="ActivitySources"/>, or null when the table was not measured.</summary>
    public string? Source { get; init; }

    public long? Rows { get; init; }

    /// <summary>Ingested volume in GB (10^9 bytes, as Azure bills).</summary>
    public double? Gb { get; init; }
    public double? BillableGb { get; init; }

    /// <summary>Volume in the last recentDays.</summary>
    public double? RecentGb { get; init; }

    /// <summary>First hour (usage) or first row (probe) with data in the window.</summary>
    public DateTime? FirstSeen { get; init; }

    /// <summary>Usage: end of the last hour with data. Probes and hunting: the newest row.</summary>
    public DateTime? LastSeen { get; init; }

    /// <summary>Usage: days with data in the window.</summary>
    public int? ActiveDays { get; init; }

    /// <summary>Why it was not measured, or what went wrong measuring it.</summary>
    public string? Error { get; init; }

    /// <summary>True when there was data in the window.</summary>
    [JsonIgnore]
    public bool HasData => (Rows ?? 0) > 0 || (Gb ?? 0) > 0 || (Source == ActivitySources.Usage && LastSeen is not null);
}

/// <summary>
/// Rows of one source inside a shared table (CommonSecurityLog, Syslog) in one workspace. Every source
/// of a scanned table is listed: rows 0 = measured, none; rows null = not measured (Error says why:
/// its filter did not pass vetting, or the table is on a plan that is not scanned). The sourceId
/// "unmatched" counts the rows no source matched, with the biggest groups in TopUnmatched.
/// </summary>
public sealed record SharedSourceActivity
{
    public required string Table { get; init; }
    public required string Workspace { get; init; }
    public required string SourceId { get; init; }

    public long? Rows { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public double? Gb { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTime? LastSeen { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Error { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<UnmatchedGroup>? TopUnmatched { get; init; }

    /// <summary>Stage 7: distinct log sources inside this source's rows, per dimension of its table.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<SourceCount>? Sources { get; init; }
}

/// <summary>Rows no source matched, grouped: CommonSecurityLog by vendor and product, Syslog by facility and process.</summary>
public sealed record UnmatchedGroup
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Vendor { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Product { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Facility { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ProcessName { get; init; }

    public long Rows { get; init; }
}

/// <summary>Counts the UI shows without recomputing anything.</summary>
public sealed record InventoryCounts
{
    /// <summary>Workspace tables over all workspaces (RestoredLogs and SearchResults not included).</summary>
    public int WorkspaceTables { get; init; }

    /// <summary>Of those, the ones with data in the window.</summary>
    public int WorkspaceTablesWithData { get; init; }

    /// <summary>RestoredLogs / SearchResults (_RST, _SRCH) tables, left out of the inventory.</summary>
    public int RestoredOrSearchTables { get; init; }

    /// <summary>Tables in the advanced hunting schema.</summary>
    public int HuntingTables { get; init; }

    /// <summary>Defender XDR-native tables (origin xdr).</summary>
    public int XdrTables { get; init; }

    /// <summary>Of those, the ones with rows in the Defender XDR window.</summary>
    public int XdrTablesWithData { get; init; }
}
