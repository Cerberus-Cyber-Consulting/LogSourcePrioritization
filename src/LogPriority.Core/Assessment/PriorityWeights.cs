using LogPriority.Core.Model;

namespace LogPriority.Core.Assessment;

/// <summary>
/// Every constant of the prioritisation and of the coverage index (lsp-assessment §5 and §6), in one
/// place. These are Log Source Prioritization's own starting values, to be calibrated with Robbe on real
/// tenants (milestone M6): they are not a standard and not part of the Log Baseline. Any change needs
/// its reason on the docs methodology page and a deliberate update of the golden files.
/// </summary>
public static class PriorityWeights
{
    // ------------------------------------------------------------------ value of the most valuable affected table

    /// <summary>Points for the value rule of the most valuable affected table; also the weight of a table in the coverage index.</summary>
    public static int Value(string? valueRule) => valueRule switch
    {
        "C1" => 30, // detections, alerts, incidents: what analysts act on first
        "C2" => 30, // authentication and credential use: the start of most intrusions
        "C3" => 25, // identity, privilege and configuration changes: persistence and escalation
        "C4" => 25, // endpoint and OS activity: execution on hosts
        "C5" => 20, // network activity: wide but noisier evidence
        "C6" => 15, // collaboration and SaaS activity
        "C7" => 15, // data access
        "C8" => 15, // behaviour analytics, threat intelligence, identity inventory (enrichment)
        "C9" => 5,  // secondary: health, metrics, inventory
        _ => PrimaryWithoutRule,
    };

    /// <summary>A custom primary classification without a value rule (Log Horizon records may omit it): weighed like C6–C8.</summary>
    public const int PrimaryWithoutRule = 15;

    // ------------------------------------------------------------------ lowest baseline layer of an affected table

    /// <summary>Points for the smallest layer an affected table belongs to; 0 outside the layers.</summary>
    public static int Layer(string? layer) => layer switch
    {
        BaselineLayers.Minimum => 25,     // the baseline's first eight tables
        BaselineLayers.Recommended => 15,
        BaselineLayers.Plus => 8,
        _ => 0,
    };

    /// <summary>
    /// Points when an affected table is in the selected profile's own layer. Between Minimum and Recommended:
    /// you chose these tables yourself, so they rank above the baseline's broader layers, but not above its
    /// smallest common set. The layer factor takes the higher of this and the baseline layer, never both.
    /// </summary>
    public const int ProfileLayer = 20;

    // ------------------------------------------------------------------ breadth

    /// <summary>Points per affected primary table beyond the first.</summary>
    public const int PerExtraTable = 3;

    /// <summary>Cap of <see cref="PerExtraTable"/>: one connector with many tables must not outrank a single critical table.</summary>
    public const int ExtraTablesMax = 9;

    /// <summary>Points per ATT&amp;CK data component the recommendation would add to the covered set.</summary>
    public const int PerAttackComponent = 2;

    /// <summary>Cap of <see cref="PerAttackComponent"/>.</summary>
    public const int AttackMax = 10;

    // ------------------------------------------------------------------ domain coverage of the recommendation's domain

    /// <summary>Domain coverage below this percentage gives <see cref="DomainLowPoints"/>.</summary>
    public const double DomainLowPercent = 50;
    public const int DomainLowPoints = 10;

    /// <summary>Domain coverage below this percentage (and not below <see cref="DomainLowPercent"/>) gives <see cref="DomainMediumPoints"/>.</summary>
    public const double DomainMediumPercent = 75;
    public const int DomainMediumPoints = 5;

    // ------------------------------------------------------------------ kind

    /// <summary>Points for the kind of recommendation.</summary>
    public static int Kind(string kind) => kind switch
    {
        RecommendationKinds.Fix => 15,              // already paid for and set up, probably broken: cheap to restore
        RecommendationKinds.TierDetectionGap => 10, // data is there, but near-real-time rules cannot use it
        RecommendationKinds.Onboard => 0,
        RecommendationKinds.Retention => -5,        // the data is collected; only the look-back is short
        RecommendationKinds.Migrate => -5,          // the data is collected; the source is on its way out
        RecommendationKinds.Sources => 15,          // set up and partly working, like fix: the missing sources are usually a broken agent or setting
        _ => 0,
    };

    // ------------------------------------------------------------------ buckets

    /// <summary>Score at or above which a recommendation is P1.</summary>
    public const int P1 = 70;

    /// <summary>Score at or above which a recommendation is P2 (below <see cref="P1"/>); everything lower is P3.</summary>
    public const int P2 = 45;

    public static string Bucket(int score) => score >= P1 ? "P1" : score >= P2 ? "P2" : "P3";

    // ------------------------------------------------------------------ thresholds of the findings

    /// <summary>
    /// A table on the analytics tier that the baseline puts in the data lake is a cost candidate from this
    /// many billable GB per 30 days (scaled to the activity window). Below it, moving is not worth the work.
    /// </summary>
    public const double CostCandidateGbPer30Days = 10;

    /// <summary>What advanced hunting keeps of a Defender XDR table that is not streamed to a workspace.</summary>
    public const int XdrDefaultRetentionDays = 30;
}

/// <summary>Short names of the baseline's value rules, for factor labels (the full meaning is in the Log Baseline).</summary>
public static class ValueRules
{
    /// <summary>C1–C8: the primary rules coverage is split by.</summary>
    public static readonly IReadOnlyList<string> Primary = ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"];

    public static string Short(string? rule) => rule switch
    {
        "C1" => "detections and alerts",
        "C2" => "authentication",
        "C3" => "identity and configuration changes",
        "C4" => "endpoint and OS activity",
        "C5" => "network activity",
        "C6" => "collaboration and SaaS",
        "C7" => "data access",
        "C8" => "behaviour analytics and threat intelligence",
        "C9" => "secondary",
        _ => "no value rule",
    };

    /// <summary>Sort key: C1 first, C9 after C8, no rule last.</summary>
    public static int Order(string? rule) =>
        rule is { Length: 2 } && rule[0] == 'C' && char.IsDigit(rule[1]) ? rule[1] - '0' : 99;
}
