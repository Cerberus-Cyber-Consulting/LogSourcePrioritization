using System.Text.Json.Serialization;

namespace LogPriority.Core.Model;

/// <summary>
/// assessment.json — coverage and recommendations, computed by the assessment engine from the vendored
/// Log Baseline, inventory.json, applicability.json and the tenant defaults (lsp-assessment §8). See
/// schemas/assessment.schema.json. Deterministic: lists are sorted and nothing depends on the clock
/// except <see cref="AssessedAt"/>.
///
/// Every table carries what the baseline says (classification, valueRule, tierRule, recommendedTier,
/// recommendedRetentionDays) apart from what Log Source Prioritization concludes (applicability, status,
/// findings, recommendations).
/// </summary>
public sealed record AssessmentDocument
{
    public int SchemaVersion { get; init; } = Documents.SchemaVersion;
    public required string Alias { get; init; }
    public required DateTime AssessedAt { get; init; }
    public required AssessmentBaseline Baseline { get; init; }
    public required AssessmentInputs Inputs { get; init; }
    public required AssessmentSummary Summary { get; init; }
    public List<AssessedConnector> Connectors { get; init; } = new();
    public List<AssessedTable> Tables { get; init; } = new();
    public List<AssessedSharedSource> SharedSources { get; init; } = new();

    /// <summary>Rows in CommonSecurityLog / Syslog that no source of the baseline matched, per workspace.</summary>
    public List<UnmatchedRows> Unmatched { get; init; } = new();

    /// <summary>Security recommendations, ranked (score, then the tie-breaks of lsp-assessment §6).</summary>
    public List<Recommendation> Recommendations { get; init; } = new();

    /// <summary>Data lake candidates, by billable GB. Never ranked together with the security recommendations.</summary>
    public List<CostCandidate> CostCandidates { get; init; } = new();

    /// <summary>Connectors only the user can decide on.</summary>
    public List<ApplicabilityQuestion> Questions { get; init; } = new();

    /// <summary>Tables with data that are neither in the baseline nor in the custom classifications.</summary>
    public List<UnclassifiedTable> Unclassified { get; init; } = new();

    public List<string> Warnings { get; init; } = new();

    /// <summary>
    /// Theoretical ATT&amp;CK technique coverage: which techniques the covered data components could
    /// observe, by MITRE's own mapping (detection strategies). Absent when no ATT&amp;CK extract is installed.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AttackTechniques? Techniques { get; init; }

    /// <summary>
    /// Every profile the tenant is assessed against: the main one first (the rest of this document is about it),
    /// then the compared ones in the order of the settings, each assessed as if it were the main profile.
    /// Absent when no profile is used.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<ProfileCoverage>? Profiles { get; init; }
}

/// <summary>One profile's figures: its own layer and the coverage index, with the attribution (CC BY 4.0: it changes the Log Baseline).</summary>
public sealed record ProfileCoverage
{
    public required string Id { get; init; }
    public required string Name { get; init; }

    /// <summary>The main profile: the headline, tables and recommendations use it. The others are compared only.</summary>
    public bool Main { get; init; }

    public required string Sha256 { get; init; }

    /// <summary>"Profile 'X', adapted from the Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0: 3 tables changed, …".</summary>
    public required string Attribution { get; init; }

    public int LayerTables { get; init; }
    public int ChangedTables { get; init; }
    public int AddedTables { get; init; }

    /// <summary>The profile's own layer; absent when its layer is empty.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public LayerCoverage? Layer { get; init; }

    /// <summary>The coverage index with the profile's value rules.</summary>
    public required CoverageIndex Index { get; init; }

    /// <summary>Security recommendations (not dismissed) with this profile.</summary>
    public required RecommendationCounts Recommendations { get; init; }

    /// <summary>
    /// A compared profile's layer tables as that profile's own run assessed them (status, applicability and
    /// fields can differ from the main profile's), for the Tables view. Absent for the main profile: its
    /// tables are the document's <c>tables</c>.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<AssessedTable>? Tables { get; init; }
}

/// <summary>
/// Techniques by the data components the tenant's applicable sources provide (connectors in use or
/// expected). Since ATT&amp;CK v18 each technique has analytics, each needing a set of data components.
/// A technique is <c>in scope</c> when one analytic can be served entirely by the applicable tables
/// (collected or not); <c>covered</c> in theory when one analytic has every data component covered by a
/// table that receives data. Techniques out of scope are left out of the figures: they need data none of
/// the tenant's sources provide. Covered in theory means the data such a detection needs exists, not that
/// a detection does. Names, tactics and analytics are in the ATT&amp;CK extract (GET /api/attack).
/// </summary>
public sealed record AttackTechniques
{
    /// <summary>"20.1".</summary>
    public required string Version { get; init; }

    /// <summary>MITRE's copyright designation, shown wherever the view is.</summary>
    public required string Notice { get; init; }

    /// <summary>"all" first (every applicable table), then one per Log Baseline domain (only that domain's tables).</summary>
    public List<AttackScope> Scopes { get; init; } = new();

    /// <summary>Component names of the Log Baseline that match no ATT&amp;CK data component of this version (none expected).</summary>
    public List<string> UnmatchedBaselineComponents { get; init; } = new();
}

/// <summary>The technique figures for one set of tables: all applicable tables, or one domain's.</summary>
public sealed record AttackScope
{
    /// <summary>"all", or a domain id of the Log Baseline taxonomy.</summary>
    public required string Id { get; init; }

    public required string Label { get; init; }

    /// <summary>Parent techniques (not sub-techniques).</summary>
    public required AttackTechniqueCounts Techniques { get; init; }

    public required AttackTechniqueCounts SubTechniques { get; init; }

    /// <summary>Per tactic, in matrix order; counts parent techniques.</summary>
    public List<AttackTacticCoverage> Tactics { get; init; } = new();

    /// <summary>
    /// ATT&amp;CK data components with their state over this scope's tables and the tables behind them. "all":
    /// every component an analytic uses; a domain: only those its applicable tables provide.
    /// </summary>
    public List<AttackComponentState> Components { get; init; } = new();

    /// <summary>In scope and covered in theory (technique and sub-technique ids).</summary>
    public List<string> Covered { get; init; } = new();

    /// <summary>In scope, not covered, but some of its data components are.</summary>
    public List<string> Partial { get; init; } = new();

    /// <summary>In scope, none of its data components covered. Every other technique with analytics is out of scope.</summary>
    public List<string> NotCovered { get; init; } = new();
}

/// <summary>
/// <c>applicable</c> = in scope = <c>covered + partial + notCovered</c>: every one of them is within reach once
/// the applicable tables that are not collected are. <c>outOfScope</c>: no analytic can be served by the
/// scope's tables; <c>noAnalytics</c>: ATT&amp;CK has none with data components. Counts, never a percentage alone.
/// </summary>
public sealed record AttackTechniqueCounts
{
    public int Total { get; init; }
    public int NoAnalytics { get; init; }
    public int OutOfScope { get; init; }
    public int Applicable { get; init; }
    public int Covered { get; init; }
    public int Partial { get; init; }
}

public sealed record AttackTacticCoverage
{
    public required string Id { get; init; }
    public required string ShortName { get; init; }
    public required string Name { get; init; }
    public int Total { get; init; }
    public int Applicable { get; init; }
    public int Covered { get; init; }
    public int Partial { get; init; }
}

public sealed record AttackComponentState
{
    /// <summary>ATT&amp;CK's name ("Process Creation").</summary>
    public required string Name { get; init; }

    /// <summary><see cref="AttackStates"/>, or <c>not-in-baseline</c>: no Log Baseline table maps to it.</summary>
    public required string Status { get; init; }

    /// <summary>The Log Baseline's names that map to it ("Process: Process Creation").</summary>
    public List<string> BaselineNames { get; init; } = new();

    public List<string> CoveredBy { get; init; } = new();
    public List<string> Missing { get; init; } = new();
    public List<string> NotMeasured { get; init; } = new();

    /// <summary>How many techniques and sub-techniques use it.</summary>
    public int Techniques { get; init; }
}

public static class TechniqueStates
{
    /// <summary>At least one of its analytics has every data component it needs covered.</summary>
    public const string Covered = "covered";

    /// <summary>In scope; some data components are covered, but no analytic is complete.</summary>
    public const string Partial = "partial";

    /// <summary>In scope; none of its data components is covered.</summary>
    public const string NotCovered = "not-covered";

    /// <summary>No analytic can be served by the scope's applicable tables.</summary>
    public const string OutOfScope = "out-of-scope";

    /// <summary>ATT&amp;CK has no analytic with data components for it (for example most of Reconnaissance).</summary>
    public const string NoDataComponents = "no-data-components";
}

public sealed record AssessmentBaseline
{
    public required string Repository { get; init; }
    public required string Revision { get; init; }
    public required string DataVersion { get; init; }
    public required string SchemaVersion { get; init; }

    /// <summary>"Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0".</summary>
    public required string Attribution { get; init; }
}

public sealed record AssessmentInputs
{
    public required DateTime InventoryCollectedAt { get; init; }
    public DateTime? ApplicabilityUpdatedAt { get; init; }

    /// <summary><see cref="BaselineLayers"/>: the layer the headline coverage and the "expected" connectors use.</summary>
    public required string Layer { get; init; }

    public int ActivityDays { get; init; }
    public int RecentDays { get; init; }
    public int XdrActivityDays { get; init; }

    /// <summary>Billable GB in the activity window from which a table is a data lake candidate.</summary>
    public double CostThresholdGb { get; init; }

    /// <summary>The baseline profile the tenant selected; absent when it is assessed against the Log Baseline as published.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AssessmentProfile? Profile { get; init; }
}

/// <summary>Which profile an assessment used, and how it changes the Log Baseline (CC BY 4.0: say that it was changed).</summary>
public sealed record AssessmentProfile
{
    public required string Id { get; init; }
    public required string Name { get; init; }

    /// <summary>SHA-256 of the profile file's content: which version of the profile was used.</summary>
    public required string Sha256 { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ProfileBasedOn? BasedOn { get; init; }

    /// <summary>"Profile 'X', adapted from the Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0: 3 tables changed, …".</summary>
    public required string Attribution { get; init; }

    public int LayerTables { get; init; }
    public int ChangedTables { get; init; }
    public int AddedTables { get; init; }

    /// <summary>Changes the Log Baseline has caught up with or moved away from since (see the Profiles view).</summary>
    public int Drift { get; init; }
}

// ---------------------------------------------------------------------- summary

public sealed record AssessmentSummary
{
    /// <summary>minimum, recommended, plus (in that order).</summary>
    public required LayerSummaries Layers { get; init; }
    public List<DomainCoverage> Domains { get; init; } = new();
    public List<ValueRuleCoverage> ValueRules { get; init; } = new();
    public required AttackCoverage Attack { get; init; }
    public required CoverageIndex Index { get; init; }

    /// <summary>Statuses of the tables in <see cref="AssessmentDocument.Tables"/>.</summary>
    public required StatusCounts StatusCounts { get; init; }
    public required ConnectorCounts Connectors { get; init; }
    public required RecommendationCounts Recommendations { get; init; }

    /// <summary>The users expected log source numbers and how many tables meet them.</summary>
    public SourceSummary Sources { get; init; } = new();
}

/// <summary>Expectations in applicability.json, by state (<see cref="SourceStates"/>) of the table or source they are for.</summary>
public sealed record SourceSummary
{
    public int Expectations { get; init; }
    public int Complete { get; init; }
    public int Partial { get; init; }
    public int MoreThanExpected { get; init; }
    public int NotMeasured { get; init; }
    public int NotCollected { get; init; }
}

public sealed record LayerSummaries
{
    public required LayerCoverage Minimum { get; init; }
    public required LayerCoverage Recommended { get; init; }
    public required LayerCoverage Plus { get; init; }

    /// <summary>The selected profile's own layer; absent without a profile or when its layer is empty.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public LayerCoverage? Profile { get; init; }

    public LayerCoverage this[string layer] => layer switch
    {
        BaselineLayers.Minimum => Minimum,
        BaselineLayers.Plus => Plus,
        BaselineLayers.Profile when Profile is not null => Profile,
        _ => Recommended,
    };
}

/// <summary>
/// The tables of one layer. <c>applicable = covered + notCollected</c> (covered includes stale and configured);
/// <c>total = applicable + notMeasured + needsConfirmation + notApplicable + unknown</c>.
/// Not-measured tables are never counted as a gap; platform tables without data count as not applicable.
/// </summary>
public sealed record LayerCoverage
{
    public int Covered { get; init; }
    public int Stale { get; init; }

    /// <summary>Covered only because you marked ingestion as configured: no data in the window (part of covered, like stale).</summary>
    public int Configured { get; init; }
    public int NotCollected { get; init; }
    public int Applicable { get; init; }

    /// <summary>Covered tables weighed by their expected-sources share (1 each without an expectation); one decimal. <c>percent</c> is effective / applicable.</summary>
    public double Effective { get; init; }

    /// <summary>Covered tables with fewer log sources than expected (share below 1).</summary>
    public int PartialSources { get; init; }
    /// <summary>effective / applicable × 100, one decimal; null when nothing applies. Always next to its counts.</summary>
    public double? Percent { get; init; }

    public int NotMeasured { get; init; }
    public int NeedsConfirmation { get; init; }
    public int NotApplicable { get; init; }
    public int Unknown { get; init; }
    public int Total { get; init; }
}

/// <summary>Primary tables (and shared-table sources) of in-use and expected connectors in one taxonomy domain.</summary>
public sealed record DomainCoverage
{
    public required string Id { get; init; }
    public required string Label { get; init; }
    public int Covered { get; init; }
    public int Stale { get; init; }

    /// <summary>Covered only because you marked ingestion as configured: no data in the window (part of covered, like stale).</summary>
    public int Configured { get; init; }
    public int NotCollected { get; init; }
    public int Applicable { get; init; }

    /// <summary>Covered tables weighed by their expected-sources share (1 each without an expectation); one decimal. <c>percent</c> is effective / applicable.</summary>
    public double Effective { get; init; }

    /// <summary>Covered tables with fewer log sources than expected (share below 1).</summary>
    public int PartialSources { get; init; }
    /// <summary>effective / applicable × 100; null when the domain has no applicable sources (shown as such, not as 0 %).</summary>
    public double? Percent { get; init; }

    public int NotMeasured { get; init; }

    /// <summary>Applicable connectors with at least one stale or not-collected primary table in this domain.</summary>
    public int ConnectorsWithGaps { get; init; }
}

public sealed record ValueRuleCoverage
{
    public required string Rule { get; init; }
    public int Covered { get; init; }
    public int Stale { get; init; }

    /// <summary>Covered only because you marked ingestion as configured: no data in the window (part of covered, like stale).</summary>
    public int Configured { get; init; }
    public int NotCollected { get; init; }
    public int Applicable { get; init; }

    /// <summary>Covered tables weighed by their expected-sources share (1 each without an expectation); one decimal. <c>percent</c> is effective / applicable.</summary>
    public double Effective { get; init; }

    /// <summary>Covered tables with fewer log sources than expected (share below 1).</summary>
    public int PartialSources { get; init; }
    public double? Percent { get; init; }
    public int NotMeasured { get; init; }
}

/// <summary>ATT&amp;CK data components ("Data source: Data component") of covered vs applicable primary tables.</summary>
public sealed record AttackCoverage
{
    public int Covered { get; init; }
    public int Applicable { get; init; }
    public double? Percent { get; init; }

    /// <summary>Distinct components over every current primary table of the effective catalog.</summary>
    public int Total { get; init; }

    /// <summary>Applicable components no covered table provides, with the applicable tables that would.</summary>
    public List<UncoveredComponent> Uncovered { get; init; } = new();

    /// <summary>Every component the effective catalog names (<see cref="Total"/>), with its state and tables, by data source.</summary>
    public List<AttackComponent> Components { get; init; } = new();
}

/// <summary>One ATT&amp;CK data component: whether the tenant's counted tables provide it, and which tables do or would.</summary>
public sealed record AttackComponent
{
    /// <summary>"Process: Process Creation", as the Log Baseline names it.</summary>
    public required string Component { get; init; }

    /// <summary>The part before the colon ("Process"): the ATT&amp;CK data source.</summary>
    public required string DataSource { get; init; }

    /// <summary><see cref="AttackStates"/>.</summary>
    public required string Status { get; init; }

    /// <summary>Counted tables that provide it (active or stale).</summary>
    public List<string> CoveredBy { get; init; } = new();

    /// <summary>Counted tables that would provide it but are not collected.</summary>
    public List<string> Missing { get; init; } = new();

    /// <summary>Counted tables that would provide it but could not be measured.</summary>
    public List<string> NotMeasured { get; init; } = new();

    /// <summary>Current primary tables (and shared-table sources) of the catalog that provide it, applicable or not.</summary>
    public int CatalogTables { get; init; }

    /// <summary>Not applicable only: up to five catalog tables that would provide it (Microsoft connectors first).</summary>
    public List<string> Candidates { get; init; } = new();
}

public static class AttackStates
{
    /// <summary>At least one counted table provides it.</summary>
    public const string Covered = "covered";

    /// <summary>Counted tables would provide it, none is collected.</summary>
    public const string NotCovered = "not-covered";

    /// <summary>Counted tables would provide it, but none could be measured.</summary>
    public const string NotMeasured = "not-measured";

    /// <summary>No table of a connector in use or expected provides it.</summary>
    public const string NotApplicable = "not-applicable";
}

public sealed record UncoveredComponent
{
    public required string Component { get; init; }
    public List<string> Tables { get; init; } = new();
}

/// <summary>Σ weight(covered) × share / Σ weight(applicable), weight by value rule (<c>PriorityWeights.Value</c>), share = the expected-sources share (1 without an expectation). An index, not a score out of 100.</summary>
public sealed record CoverageIndex
{
    /// <summary>0–1, two decimals; null when nothing applies.</summary>
    public double? Value { get; init; }
    /// <summary>One decimal: a table with half its expected sources adds half its weight.</summary>
    public double CoveredWeight { get; init; }
    public int ApplicableWeight { get; init; }
}

public sealed record StatusCounts
{
    public int Active { get; init; }
    public int Stale { get; init; }

    /// <summary>Covered only because you marked ingestion as configured: no data in the window (part of covered, like stale).</summary>
    public int Configured { get; init; }

    [JsonPropertyName("not-collected")]
    public int NotCollected { get; init; }

    [JsonPropertyName("not-measured")]
    public int NotMeasured { get; init; }

    [JsonPropertyName("not-applicable")]
    public int NotApplicable { get; init; }
}

public sealed record ConnectorCounts
{
    public int Detected { get; init; }
    public int Confirmed { get; init; }
    public int Expected { get; init; }
    public int NeedsConfirmation { get; init; }
    public int NotInUse { get; init; }
    public int Unknown { get; init; }
}

public sealed record RecommendationCounts
{
    public int P1 { get; init; }
    public int P2 { get; init; }
    public int P3 { get; init; }
    public int Dismissed { get; init; }
    public int CostCandidates { get; init; }
    public int Questions { get; init; }
}

// ---------------------------------------------------------------------- connectors

public sealed record AssessedConnector
{
    public required string Name { get; init; }

    /// <summary><see cref="ApplicabilityStates"/>.</summary>
    public required string Applicability { get; init; }

    /// <summary><see cref="ApplicabilitySources"/>: who decided; null for unknown.</summary>
    public string? By { get; init; }

    /// <summary>Why, in one sentence.</summary>
    public required string Reason { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; init; }

    public List<string> DomainIds { get; init; } = new();

    /// <summary>The smallest baseline layer one of its tables belongs to.</summary>
    public string? Layer { get; init; }

    /// <summary>Azure resource types it depends on (LSP's baseline-extensions/resource-dependence.json).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? ResourceTypes { get; init; }

    /// <summary>Current tables (and shared-table sources) of this connector in the effective catalog.</summary>
    public int CatalogTables { get; init; }

    /// <summary>Statuses of its entries in <see cref="AssessmentDocument.Tables"/> and <see cref="AssessmentDocument.SharedSources"/>.</summary>
    public required StatusCounts Tables { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Warning { get; init; }
}

public static class ApplicabilityStates
{
    public const string InUse = "in-use";
    public const string NotInUse = "not-in-use";
    public const string Expected = "expected";
    public const string NeedsConfirmation = "needs-confirmation";
    public const string Unknown = "unknown";

    /// <summary>States whose tables count in the coverage percentages and get onboard/fix recommendations.</summary>
    public static bool Applies(string state) => state is InUse or Expected;
}

public static class ApplicabilitySources
{
    public const string Detected = "detected";
    public const string User = "user";
    public const string Layer = "layer";
}

// ---------------------------------------------------------------------- tables

public sealed record AssessedTable
{
    public required string Name { get; init; }
    public required string Connector { get; init; }

    // What the Log Baseline says (or the user's custom classification, overridden: true).
    public required string Classification { get; init; }
    public string? ValueRule { get; init; }
    public string? TierRule { get; init; }
    public required string RecommendedTier { get; init; }
    public int RecommendedRetentionDays { get; init; }

    /// <summary>The baseline's expected volume: low | medium | high | very-high, or null when it gives none.</summary>
    public string? VolumeClass { get; init; }

    /// <summary>What drives the volume in the baseline (sign-in, alert, snapshot, …), or null.</summary>
    public string? VolumeDriver { get; init; }

    public required string DomainId { get; init; }
    public required string LogTypeId { get; init; }

    /// <summary>The smallest baseline layer the table is in; null outside the layers.</summary>
    public string? Layer { get; init; }

    /// <summary>true when the table is in the selected profile's own layer; absent otherwise.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? InProfileLayer { get; init; }

    /// <summary>The fields the profile changed on the Log Baseline's record (the values above are the changed ones); absent when untouched.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? ProfileChanges { get; init; }

    /// <summary>true for a table the profile adds (not in the Log Baseline); absent otherwise.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ProfileAdded { get; init; }

    /// <summary>legacy | deprecated | null.</summary>
    public string? BaselineStatus { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? ReplacedBy { get; init; }

    /// <summary>A custom classification from applicability.json replaces or adds this record.</summary>
    public bool Overridden { get; init; }

    /// <summary>A Microsoft Sentinel platform table: never counted as missing coverage.</summary>
    public bool Platform { get; init; }

    /// <summary>Lives in Defender XDR advanced hunting; its status comes from advanced hunting.</summary>
    public bool XdrNative { get; init; }

    // What Log Source Prioritization concludes.
    public required string Applicability { get; init; }

    /// <summary><see cref="TableStatuses"/>.</summary>
    public required string Status { get; init; }

    /// <summary>Why a table is not measured or not collected, when there is more to say.</summary>
    public string? StatusReason { get; init; }

    /// <summary><see cref="TableTiers"/>: where its data lives (the best tier of the copies with data); null when nowhere.</summary>
    public string? Tier { get; init; }

    /// <summary>Total retention (interactive + long-term) in days, resolved through the -1 chain.</summary>
    public int? EffectiveRetentionDays { get; init; }

    public double? Gb { get; init; }
    public double? BillableGb { get; init; }
    public long? Rows { get; init; }
    public DateTime? LastSeen { get; init; }

    /// <summary>
    /// Workspaces with data (else the workspaces that define it; for a Defender XDR table only the
    /// workspaces it is streamed to with data, since ARM defines those tables in every Sentinel workspace).
    /// </summary>
    public List<string> Workspaces { get; init; } = new();

    /// <summary><see cref="Findings"/>.</summary>
    public List<string> Findings { get; init; } = new();

    /// <summary>Distinct log sources (computers, subscriptions, devices) and the expected number; absent for tables with none to count.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AssessedSources? Sources { get; init; }

    /// <summary>true when you marked ingestion as configured (applicability.json configuredTables); absent otherwise.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? MarkedConfigured { get; init; }
}

public static class TableStatuses
{
    public const string Active = "active";
    public const string Stale = "stale";
    public const string NotCollected = "not-collected";
    public const string NotMeasured = "not-measured";
    public const string NotApplicable = "not-applicable";

    /// <summary>No data in the window (or not measured), but the user marked ingestion as configured: covered, counted apart.</summary>
    public const string Configured = "configured";

    public static bool IsCovered(string status) => status is Active or Stale or Configured;
}

public static class Findings
{
    public const string DetectionGap = "detection-gap";
    public const string CostCandidate = "cost-candidate";
    public const string RetentionGap = "retention-gap";
    public const string XdrRetentionGap = "xdr-retention-gap";
    public const string LegacyInUse = "legacy-in-use";

    /// <summary>Fewer log sources than you expect send data to it.</summary>
    public const string PartialSources = "partial-sources";
}

// ---------------------------------------------------------------------- shared-table sources

public sealed record AssessedSharedSource
{
    /// <summary>"CommonSecurityLog:fortigate": how recommendations name the source.</summary>
    public required string Key { get; init; }
    public required string Table { get; init; }
    public required string SourceId { get; init; }
    public required string DisplayName { get; init; }
    public required string Connector { get; init; }
    public required string Classification { get; init; }
    public string? ValueRule { get; init; }
    public string? TierRule { get; init; }
    public required string RecommendedTier { get; init; }
    public int RecommendedRetentionDays { get; init; }
    public required string DomainId { get; init; }
    public required string Applicability { get; init; }
    public required string Status { get; init; }
    public string? StatusReason { get; init; }
    public long? Rows { get; init; }
    public double? Gb { get; init; }
    public DateTime? LastSeen { get; init; }
    public List<string> Workspaces { get; init; } = new();

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AssessedSources? Sources { get; init; }

    /// <summary>true when you marked ingestion as configured (applicability.json configuredTables); absent otherwise.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? MarkedConfigured { get; init; }
}

public sealed record UnmatchedRows
{
    public required string Table { get; init; }
    public required string Workspace { get; init; }
    public long? Rows { get; init; }
    public double? Gb { get; init; }
    public DateTime? LastSeen { get; init; }
    public List<UnmatchedGroup> Top { get; init; } = new();
}

// ---------------------------------------------------------------------- recommendations

public sealed record Recommendation
{
    /// <summary>First 16 hex characters of SHA-256 over "kind|connector|table,table": stable, so dismissals stick.</summary>
    public required string Id { get; init; }

    /// <summary><see cref="RecommendationKinds"/>.</summary>
    public required string Kind { get; init; }

    /// <summary>P1 | P2 | P3.</summary>
    public required string Priority { get; init; }
    public int Score { get; init; }
    public required string Connector { get; init; }

    /// <summary>Table names; shared-table sources as "CommonSecurityLog:fortigate".</summary>
    public List<string> Tables { get; init; } = new();

    public required string DomainId { get; init; }
    public string? ValueRule { get; init; }
    public string? Layer { get; init; }

    /// <summary>Every factor of the score ("why this rank"); factors worth 0 points are left out.</summary>
    public List<ScoreFactor> Factors { get; init; } = new();

    public required string Action { get; init; }
    public string? Tier { get; init; }
    public int? RetentionDays { get; init; }
    public DismissedState? Dismissed { get; init; }
}

public sealed record ScoreFactor(string Label, int Points);

public sealed record DismissedState(string Reason, DateTime At);

public static class RecommendationKinds
{
    public const string Fix = "fix";
    public const string Onboard = "onboard";
    public const string TierDetectionGap = "tier-detection-gap";
    public const string Retention = "retention";
    public const string Migrate = "migrate";

    /// <summary>Fewer log sources than expected send data to an active table.</summary>
    public const string Sources = "sources";
}

public sealed record CostCandidate
{
    public required string Table { get; init; }
    public required string Connector { get; init; }
    public List<string> Workspaces { get; init; } = new();
    public double BillableGb { get; init; }
    public required string Tier { get; init; }
    public required string RecommendedTier { get; init; }
    public string? TierRule { get; init; }

    /// <summary>Split suggestions in the baseline's high-value-fields.json for this table.</summary>
    public int SplitHints { get; init; }
    public required string Action { get; init; }
}

public sealed record ApplicabilityQuestion
{
    public required string Connector { get; init; }

    /// <summary>resource (a layer connector that needs an Azure resource) | unmatched-rows (a vendor in the unmatched rows).</summary>
    public required string Kind { get; init; }
    public required string Reason { get; init; }
    public List<string> Tables { get; init; } = new();

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? ResourceTypes { get; init; }
}

public static class QuestionKinds
{
    public const string Resource = "resource";
    public const string UnmatchedRows = "unmatched-rows";
}

public sealed record UnclassifiedTable
{
    public required string Name { get; init; }

    /// <summary><see cref="TableOrigins"/>.</summary>
    public required string Origin { get; init; }
    public string? Workspace { get; init; }
    public string? Tier { get; init; }
    public double? Gb { get; init; }
    public double? BillableGb { get; init; }
    public long? Rows { get; init; }
    public DateTime? LastSeen { get; init; }
}

// ---------------------------------------------------------------------- log sources

/// <summary>
/// The log sources of a table that collects from many (computers, subscriptions, devices): what collect counted
/// per dimension, summed over the workspaces, and the user's expected number with the share that counts.
/// </summary>
public sealed record AssessedSources
{
    /// <summary>Every dimension of the table, counted or not (the UI offers them when you set an expected number).</summary>
    public List<SourceTally> Counts { get; init; } = new();

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public SourceExpectationResult? Expected { get; init; }
}

public sealed record SourceTally
{
    public required string Dimension { get; init; }

    /// <summary>"computers": for sentences.</summary>
    public required string Label { get; init; }

    /// <summary>What one value stands for.</summary>
    public required string Description { get; init; }

    /// <summary>The column counted (distinct non-empty values).</summary>
    public required string Column { get; init; }

    /// <summary>Distinct sources in the window (<see cref="Days"/>); null when not counted (<see cref="Reason"/>).</summary>
    public long? Seen { get; init; }

    /// <summary>Distinct sources in the last <see cref="RecentDays"/>.</summary>
    public long? Recent { get; init; }

    public int Days { get; init; }
    public int RecentDays { get; init; }

    /// <summary>Workspaces (or advanced hunting) the counts are summed over: a source that sends to two counts twice.</summary>
    public int Workspaces { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Reason { get; init; }
}

/// <summary>The user's expectation, compared with what was counted.</summary>
public sealed record SourceExpectationResult
{
    public required string Dimension { get; init; }

    /// <summary>The expected number (applicability.json).</summary>
    public int Count { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; init; }

    /// <summary>The count compared: sources in the last recentDays; for a stale or low-cadence table, in the whole window.</summary>
    public long? Reporting { get; init; }

    /// <summary>The days <see cref="Reporting"/> covers.</summary>
    public int Days { get; init; }

    /// <summary>reporting / count, at most 1, three decimals: the part of the table's points it earns. Null when not counted or not collected.</summary>
    public double? Share { get; init; }

    /// <summary><see cref="SourceStates"/>.</summary>
    public required string State { get; init; }
}

public static class SourceStates
{
    /// <summary>As many sources as expected.</summary>
    public const string Complete = "complete";

    /// <summary>Fewer sources than expected: the table earns that share of its points.</summary>
    public const string Partial = "partial";

    /// <summary>More sources than expected: full points; the expected number is probably out of date.</summary>
    public const string MoreThanExpected = "more-than-expected";

    /// <summary>Not counted (plan not probed, a stage failed, collected before counting existed): never a gap, full points.</summary>
    public const string NotMeasured = "not-measured";

    /// <summary>The table receives no data at all: the usual onboard recommendation applies.</summary>
    public const string NotCollected = "not-collected";
}
