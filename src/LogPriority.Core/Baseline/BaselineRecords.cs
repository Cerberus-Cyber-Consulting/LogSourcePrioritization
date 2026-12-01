using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogPriority.Core.Baseline;

// The records of the vendored Log Baseline (github.com/lnfernux/log-baseline, CC BY 4.0 data by
// Truls @ infernux.no), one C# property per upstream field (schema 1.4.0). Upstream adds fields over
// time: unknown properties land in Unknown instead of failing the load (BaselineLoader logs their
// names once at debug level). Field meanings: lsp-baseline skill and the upstream README.

/// <summary>One table in data/log-classifications.json (also the shape of baselines/*.json and of
/// Log Horizon-compatible custom classifications).</summary>
public sealed record ClassificationRecord
{
    public required string TableName { get; init; }

    /// <summary>The unit people onboard ("Microsoft Entra ID", "Azure Firewall").</summary>
    public required string Connector { get; init; }

    /// <summary>primary | secondary.</summary>
    public required string Classification { get; init; }

    /// <summary>C1–C8 (primary) or C9 (secondary).</summary>
    public string? ValueRule { get; init; }

    public required string Category { get; init; }
    public required string Description { get; init; }
    public IReadOnlyList<string> Keywords { get; init; } = [];

    /// <summary>MITRE ATT&amp;CK "Data source: Data component" names.</summary>
    public IReadOnlyList<string> MitreSources { get; init; } = [];

    /// <summary>analytics | datalake.</summary>
    public required string RecommendedTier { get; init; }

    /// <summary>T1–T5.</summary>
    public string? TierRule { get; init; }

    /// <summary>low | medium | high | very-high.</summary>
    public string? VolumeClass { get; init; }

    public string? VolumeDriver { get; init; }
    public bool IsFree { get; init; }

    /// <summary>90 | 180 | 365.</summary>
    public int RecommendedRetentionDays { get; init; }

    /// <summary>deprecated | legacy | null (current).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Status { get; init; }

    /// <summary>Set together with Status; may be empty.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? ReplacedBy { get; init; }

    /// <summary>A Defender XDR table that can be streamed to Microsoft Sentinel.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? XdrStreamable { get; init; }

    /// <summary>Lives in Defender XDR advanced hunting.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? DefenderNative { get; init; }

    /// <summary>false: never a Log Analytics workspace table.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? LogAnalyticsTable { get; init; }

    /// <summary>A Microsoft Sentinel platform table.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Platform { get; init; }

    /// <summary>Overrides the taxonomy's domain for this table.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DomainId { get; init; }

    /// <summary>Overrides the taxonomy's log type for this table.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LogTypeId { get; init; }

    /// <summary>Provenance: ids in data/sources.json.</summary>
    public IReadOnlyList<string> SourceIds { get; init; } = [];

    /// <summary>Properties this version does not know (newer upstream fields).</summary>
    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>One source inside a shared table (data/shared-table-sources.json).</summary>
public sealed record SharedSource
{
    public required string SourceId { get; init; }
    public required string DisplayName { get; init; }

    /// <summary>CommonSecurityLog or Syslog.</summary>
    public required string Table { get; init; }

    /// <summary>A KQL predicate over the table's columns. Data from a pinned snapshot: vetted before use in a query.</summary>
    public required string Filter { get; init; }

    /// <summary>The Microsoft Sentinel parser function for this source, if any.</summary>
    public string? Parser { get; init; }

    public required string Connector { get; init; }
    public required string Classification { get; init; }
    public string? ValueRule { get; init; }
    public required string Category { get; init; }
    public required string Description { get; init; }
    public IReadOnlyList<string> Keywords { get; init; } = [];
    public IReadOnlyList<string> MitreSources { get; init; } = [];
    public required string RecommendedTier { get; init; }
    public string? TierRule { get; init; }
    public string? VolumeClass { get; init; }
    public string? VolumeDriver { get; init; }
    public int RecommendedRetentionDays { get; init; }
    public IReadOnlyList<SplitHint>? SplitHints { get; init; }
    public IReadOnlyList<string> SourceIds { get; init; } = [];

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>A suggestion to split a table: rows matching <see cref="Kql"/> stay in Analytics.</summary>
public sealed record SplitHint
{
    public required string Description { get; init; }
    public required string Kql { get; init; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>One table in data/high-value-fields.json (keyed by table name): fields mined from public rules and split suggestions.</summary>
public sealed record HighValueFieldsRecord
{
    public string? Description { get; init; }
    public IReadOnlyList<string> HighValueFields { get; init; } = [];
    public IReadOnlyList<SplitHint>? SplitHints { get; init; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>data/taxonomy.json: domains, log types and how categories (and single tables) map to them.</summary>
public sealed record Taxonomy
{
    /// <summary>A table whose category has no mapping (only possible with a newer upstream category).</summary>
    public const string Unmapped = "unmapped";

    public string? SchemaVersion { get; init; }
    public IReadOnlyList<TaxonomyEntry> Domains { get; init; } = [];
    public IReadOnlyList<TaxonomyEntry> LogTypes { get; init; } = [];

    /// <summary>Category → domain and log type.</summary>
    public IReadOnlyDictionary<string, TaxonomyAssignment> CategoryMappings { get; init; } = new Dictionary<string, TaxonomyAssignment>();

    /// <summary>Table name → domain and log type, overriding the category mapping.</summary>
    public IReadOnlyDictionary<string, TaxonomyAssignment> TableOverrides { get; init; } = new Dictionary<string, TaxonomyAssignment>();

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }

    /// <summary>
    /// The domain and log type of a record, each resolved on its own: the record's own
    /// <c>domainId</c>/<c>logTypeId</c>, else <c>tableOverrides[tableName]</c>, else
    /// <c>categoryMappings[category]</c>, else <see cref="Unmapped"/>.
    /// </summary>
    public (string DomainId, string LogTypeId) Resolve(string tableName, string category, string? domainId, string? logTypeId)
    {
        var tableOverride = Find(TableOverrides, tableName);
        var mapping = Find(CategoryMappings, category);
        return (domainId ?? tableOverride?.DomainId ?? mapping?.DomainId ?? Unmapped,
                logTypeId ?? tableOverride?.LogTypeId ?? mapping?.LogTypeId ?? Unmapped);
    }

    public (string DomainId, string LogTypeId) Resolve(ClassificationRecord record) =>
        Resolve(record.TableName, record.Category, record.DomainId, record.LogTypeId);

    // Table names are case-insensitive in Log Analytics; categories are matched as written.
    private static TaxonomyAssignment? Find(IReadOnlyDictionary<string, TaxonomyAssignment> map, string key) =>
        map.TryGetValue(key, out var exact) ? exact
            : map.FirstOrDefault(p => string.Equals(p.Key, key, StringComparison.OrdinalIgnoreCase)).Value;
}

public sealed record TaxonomyEntry
{
    public required string Id { get; init; }
    public required string Label { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

public sealed record TaxonomyAssignment
{
    public string? DomainId { get; init; }
    public string? LogTypeId { get; init; }
}

/// <summary>data/basic-plan-tables.json and data/auxiliary-plan-tables.json.</summary>
public sealed record PlanTables
{
    public string? Source { get; init; }
    public string? GeneratedOn { get; init; }
    public IReadOnlyList<string> Tables { get; init; } = [];
}

/// <summary>data/implicit-consumers.json: tables Sentinel features read without KQL, and platform tables.</summary>
public sealed record ImplicitConsumers
{
    public string? Description { get; init; }

    /// <summary>Rule kind (ThreatIntelligence, Fusion, …) → tables it consumes.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> RuleKinds { get; init; } = new Dictionary<string, IReadOnlyList<string>>();

    /// <summary>Platform tables: never "missing coverage".</summary>
    public IReadOnlyList<string> PlatformTables { get; init; } = [];

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>data/sources.json.</summary>
public sealed record SourcesFile
{
    public string? SchemaVersion { get; init; }
    public IReadOnlyList<SourceRecord> Sources { get; init; } = [];
}

/// <summary>A provenance record, referenced by <c>sourceIds</c>.</summary>
public sealed record SourceRecord
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required string Url { get; init; }
    public string? Revision { get; init; }
    public string? ObservedOn { get; init; }
    public IReadOnlyList<string> AppliesTo { get; init; } = [];
    public string? Scope { get; init; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>data/manifest.json: versions and the SHA-256 of every data and baseline file.</summary>
public sealed record BaselineManifest
{
    public required string SchemaVersion { get; init; }
    public required string DataVersion { get; init; }
    public string? ImportedOn { get; init; }
    public ManifestSource? Source { get; init; }

    /// <summary>File name in data/ → SHA-256 (uppercase hex).</summary>
    public IReadOnlyDictionary<string, string> Files { get; init; } = new Dictionary<string, string>();

    /// <summary>File name in baselines/ → SHA-256 (uppercase hex).</summary>
    public IReadOnlyDictionary<string, string> Baselines { get; init; } = new Dictionary<string, string>();
}

public sealed record ManifestSource
{
    public string? Repository { get; init; }
    public string? Revision { get; init; }
    public string? MinimumLogHorizonVersion { get; init; }
}

/// <summary>SNAPSHOT.json, written by tools/Update-Baseline.ps1: which upstream commit is vendored.</summary>
public sealed record SnapshotFile
{
    public required string Repository { get; init; }
    public required string Revision { get; init; }
    public string? CommitDate { get; init; }
    public required string DataVersion { get; init; }
    public required string SchemaVersion { get; init; }
    public string? ImportedOn { get; init; }
}
