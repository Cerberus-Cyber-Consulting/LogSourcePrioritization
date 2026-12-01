namespace LogPriority.Core.Baseline;

/// <summary>Which snapshot is loaded: SNAPSHOT.json, checked against the manifest's versions.</summary>
/// <param name="Directory">The folder it was loaded from (baseline/log-baseline, or LOGPRIORITY_BASELINE).</param>
public sealed record SnapshotInfo(
    string Repository, string Revision, string? CommitDate, string DataVersion, string SchemaVersion, string? ImportedOn, string Directory)
{
    public string ShortRevision => Revision.Length > 7 ? Revision[..7] : Revision;
}

/// <summary>
/// A catalog table with what LSP derives from the baseline files: its domain and log type (taxonomy),
/// the lowest layer it belongs to, and whether it may live in the data lake tier.
/// </summary>
/// <param name="InLayer">minimum | recommended | plus, or null when it is in no layer.</param>
/// <param name="SupportsLake">A custom (_CL) table, or listed in auxiliary-plan-tables.json.</param>
public sealed record BaselineTable(ClassificationRecord Record, string DomainId, string LogTypeId, string? InLayer, bool SupportsLake)
{
    public string TableName => Record.TableName;
    public bool IsLegacy => Record.Status == "legacy";
    public bool IsDeprecated => Record.Status == "deprecated";
}

/// <summary>
/// The vendored Log Baseline, loaded and verified (<see cref="BaselineLoader"/>). Immutable; one
/// instance per process. Every lookup by table name is case-insensitive; the canonical casing of
/// the baseline is kept in the records.
/// </summary>
public sealed record BaselineSnapshot(
    SnapshotInfo Info,
    IReadOnlyDictionary<string, BaselineTable> Tables,
    IReadOnlyList<SharedSource> SharedSources,
    IReadOnlyDictionary<string, IReadOnlySet<string>> Layers,
    Taxonomy Taxonomy,
    IReadOnlySet<string> BasicPlanTables,
    IReadOnlySet<string> AuxiliaryPlanTables,
    ImplicitConsumers ImplicitConsumers,
    IReadOnlyDictionary<string, SourceRecord> Sources)
{
    /// <summary>Things that loaded but look wrong (a layer table not in the catalog, an unmapped category).</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];

    /// <summary>Upstream properties this version does not model, per file (logged once at debug level).</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> UnknownProperties { get; init; } = new Dictionary<string, IReadOnlyList<string>>();

    /// <summary>Table → split suggestions from data/high-value-fields.json (only tables that have any; case-insensitive).</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<SplitHint>> SplitHints { get; init; } = new Dictionary<string, IReadOnlyList<SplitHint>>();

    /// <summary>"Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0": the attribution line for the UI and the CLI.</summary>
    public string AttributionLine => BaselineAttribution.Line(Info.DataVersion);
}

/// <summary>Attribution of the Log Baseline (CC BY 4.0): the same words everywhere it is shown.</summary>
public static class BaselineAttribution
{
    public const string Name = "Log Baseline";
    public const string Author = "Truls (infernux.no)";
    public const string License = "CC BY 4.0";
    public const string LicenseUrl = "https://creativecommons.org/licenses/by/4.0/";
    public const string RepositoryUrl = "https://github.com/lnfernux/log-baseline";
    public const string SiteUrl = "https://baseline.infernux.no";
    public const string Changes = "None to the data: the files are vendored unmodified and read at runtime.";

    /// <summary>The author's caveat, paraphrased (lsp-baseline).</summary>
    public const string Caveat =
        "The classification is generic and AI-assisted with partial human review. The context of your " +
        "environment takes precedence: check it against your own detections, obligations and threat model.";

    public static string Line(string dataVersion) => $"{Name} v{dataVersion} by {Author}, {License}";
}
