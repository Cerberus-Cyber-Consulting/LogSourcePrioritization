using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;

namespace LogPriority.Core.Assessment;

/// <summary>
/// Ranked security recommendations (lsp-assessment §6). Onboard and fix are per connector (what people
/// onboard or repair); tier, retention and migrate are per table. Score = sum of the factors in
/// <see cref="PriorityWeights"/>, each one stored. Cost candidates are a separate list, never ranked here.
/// </summary>
internal sealed class Recommendations(
    Coverage coverage,
    List<DomainCoverage> domains,
    List<AssessedTable> tables,
    Dictionary<string, Dismissal> dismissed,
    string profileName)
{
    private sealed record Draft(string Kind, string Connector, List<CoverageItem> Affected, string Action, string? Tier, int? RetentionDays);

    public List<Recommendation> Build(List<CoverageItem> tableItems, List<CoverageItem> sourceItems)
    {
        var drafts = new List<Draft>();

        // fix and onboard: per applicable connector, over its current primary tables and sources.
        var perConnector = tableItems.Concat(sourceItems)
            .Where(i => i.CountsForCoverage)
            .GroupBy(i => i.Connector, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal);
        foreach (var group in perConnector)
        {
            var stale = group.Where(i => i.Status == TableStatuses.Stale).OrderBy(i => i.Key, StringComparer.Ordinal).ToList();
            if (stale.Count > 0)
                drafts.Add(Fix(group.Key, stale));
            var missing = group.Where(i => i.Status == TableStatuses.NotCollected).OrderBy(i => i.Key, StringComparer.Ordinal).ToList();
            if (missing.Count > 0)
                drafts.Add(Onboard(group.Key, missing));
        }

        // sources: an active table (or shared-table source) with fewer log sources than you expect. Per table: each
        // has its own expected number. A stale one gets "fix" instead: nothing arrives recently at all.
        foreach (var item in tableItems.Concat(sourceItems)
                     .Where(i => i.CountsForCoverage && i.Status == TableStatuses.Active && i.Sources?.Expected?.State == SourceStates.Partial)
                     .OrderBy(i => i.Key, StringComparer.Ordinal))
            drafts.Add(MissingSources(item));

        // tier, retention and migrate: per table, from its findings.
        var items = tableItems.ToDictionary(i => i.Key, StringComparer.OrdinalIgnoreCase);
        foreach (var table in tables.Where(t => t.Findings.Count > 0))
        {
            var item = items[table.Name];
            if (table.Findings.Contains(Findings.DetectionGap))
                drafts.Add(new Draft(RecommendationKinds.TierDetectionGap, table.Connector, [item],
                    $"Move {table.Name} from {TierLabel(table.Tier)} to the analytics tier: the baseline expects near-real-time detection ({table.TierRule ?? "no tier rule"}).",
                    TableTiers.Analytics, table.RecommendedRetentionDays));
            if (table.Findings.Contains(Findings.RetentionGap))
                drafts.Add(new Draft(RecommendationKinds.Retention, table.Connector, [item],
                    $"Raise total retention of {table.Name} from {table.EffectiveRetentionDays} to {table.RecommendedRetentionDays} days.",
                    table.Tier, table.RecommendedRetentionDays));
            if (table.Findings.Contains(Findings.LegacyInUse))
            {
                var replacements = table.ReplacedBy ?? [];
                drafts.Add(new Draft(RecommendationKinds.Migrate, table.Connector, [item],
                    replacements.Count > 0
                        ? $"{table.Name} is {table.BaselineStatus}; move to {AssessmentRun.Join(replacements)}."
                        : $"{table.Name} is {table.BaselineStatus} and the baseline names no replacement; retire it.",
                    null, null));
            }
        }

        // Defender XDR tables kept only 30 days: one "stream to Sentinel" per connector and target tier, since
        // that is one setting in the Defender XDR connector (per table it would be dozens of near-identical items).
        var xdrGaps = tables.Where(t => t.Findings.Contains(Findings.XdrRetentionGap))
            .GroupBy(t => (t.Connector, t.RecommendedTier))
            .OrderBy(g => g.Key.Connector, StringComparer.Ordinal).ThenBy(g => g.Key.RecommendedTier, StringComparer.Ordinal);
        foreach (var group in xdrGaps)
        {
            var affected = group.OrderBy(t => t.Name, StringComparer.Ordinal).Select(t => items[t.Name]).ToList();
            var days = affected.Select(i => i.RecommendedRetentionDays).Distinct().Order().ToList();
            var names = AssessmentRun.Join(affected.Select(i => i.Key).ToList());
            drafts.Add(new Draft(RecommendationKinds.Retention, group.Key.Connector, affected,
                $"Stream {names} to Sentinel ({TierLabel(group.Key.RecommendedTier)} tier) to keep {(affected.Count == 1 ? "it" : "them")} longer than " +
                $"{PriorityWeights.XdrDefaultRetentionDays} days; the baseline recommends {(days.Count == 1 ? $"{days[0]}" : $"{days[0]}–{days[^1]}")} days.",
                group.Key.RecommendedTier, days[^1]));
        }

        return drafts.Select(Score)
            .OrderByDescending(r => r.Score)
            .ThenBy(r => ValueRules.Order(r.ValueRule))
            .ThenBy(r => LayerOrder(r.Layer))
            .ThenBy(r => r.Connector, StringComparer.Ordinal)
            .ThenBy(r => r.Kind, StringComparer.Ordinal)
            .ThenBy(r => string.Join(",", r.Tables), StringComparer.Ordinal)
            .ToList();
    }

    private static Draft Fix(string connector, List<CoverageItem> stale)
    {
        var lastSeen = stale.Max(i => i.Measurement.LastSeen);
        var top = Top(stale);
        return new Draft(RecommendationKinds.Fix, connector, stale,
            $"{connector}: {AssessmentRun.Plural(stale.Count, "table")} stopped receiving data. Last data {Date(lastSeen)}. " +
            "Check the connector / diagnostic setting / DCR.",
            top.RecommendedTier, stale.Max(i => i.RecommendedRetentionDays));
    }

    private static Draft Onboard(string connector, List<CoverageItem> missing)
    {
        var top = Top(missing);
        var byTier = missing.GroupBy(i => i.RecommendedTier, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
        var tier = byTier.Count == 1
            ? $"Baseline tier {TierLabel(byTier[0].Key)}"
            : "Baseline tiers: " + string.Join("; ", byTier.Select(g => $"{TierLabel(g.Key)} for {AssessmentRun.Join(g.Select(i => i.Display).ToList())}"));
        var days = missing.Select(i => i.RecommendedRetentionDays).Distinct().Order().ToList();
        var retention = days.Count == 1 ? $"retention {days[0]} days" : $"retention {days[0]}–{days[^1]} days";
        return new Draft(RecommendationKinds.Onboard, connector, missing,
            $"Collect {AssessmentRun.Join(missing.Select(i => i.Display).ToList())} from {connector}. {tier}, {retention}.",
            top.RecommendedTier, days[^1]);
    }

    private static Draft MissingSources(CoverageItem item)
    {
        var expected = item.Sources!.Expected!;
        var label = item.Sources.Counts.First(c => c.Dimension == expected.Dimension).Label;
        var reporting = expected.Reporting ?? 0;
        var percent = Coverage.Percent(reporting, expected.Count) ?? 0;
        var dimension = Inventory.SourceDimensions.Find(item.Key.Split(':')[0], expected.Dimension);
        return new Draft(RecommendationKinds.Sources, item.Connector, [item],
            $"{item.Display}: {reporting} of {expected.Count} expected {label} sent data in the last {expected.Days} days " +
            $"({percent.ToString("0.#", CultureInfo.InvariantCulture)} %). Find the {expected.Count - reporting} missing " +
            $"{(expected.Count - reporting == 1 ? dimension?.Noun ?? label : label)} and {dimension?.Check ?? "check how they send their logs"}.",
            item.RecommendedTier, item.RecommendedRetentionDays);
    }

    /// <summary>The most valuable affected item: value rule, then smallest layer, then name.</summary>
    private static CoverageItem Top(IEnumerable<CoverageItem> items) =>
        items.OrderBy(i => ValueRules.Order(RuleOf(i))).ThenBy(i => LayerOrder(i.InLayer)).ThenBy(i => i.Key, StringComparer.Ordinal).First();

    /// <summary>A secondary record without a value rule weighs as C9.</summary>
    private static string? RuleOf(CoverageItem item) => item.ValueRule ?? (item.IsPrimary ? null : "C9");

    private Recommendation Score(Draft draft)
    {
        var top = Top(draft.Affected);
        var factors = new List<ScoreFactor>();
        void Add(string label, int points)
        {
            if (points != 0)
                factors.Add(new ScoreFactor(label, points));
        }

        // Missing sources: the table earns its share of its points, so the gap is worth the missing part of its
        // value and layer points (half the computers missing: half the points).
        var missingShare = draft.Kind == RecommendationKinds.Sources ? Math.Round(1.0 - top.Share, 3) : 1.0;
        var missingText = draft.Kind == RecommendationKinds.Sources
            ? $" × {(100 * missingShare).ToString("0.#", CultureInfo.InvariantCulture)} % of the expected {top.Sources!.Counts.First(c => c.Dimension == top.Sources.Expected!.Dimension).Label} missing"
            : "";
        int Scaled(int points) => (int)Math.Round(points * missingShare, MidpointRounding.AwayFromZero);

        var rule = RuleOf(top);
        Add($"Value {rule ?? "primary"} ({ValueRules.Short(rule)}){missingText}", Scaled(PriorityWeights.Value(rule)));

        var layer = draft.Affected.Select(i => i.InLayer).OfType<string>().OrderBy(LayerOrder).FirstOrDefault();
        // One layer factor: the baseline's layer or the profile's own layer, whichever weighs more.
        if (draft.Affected.Any(i => i.InProfileLayer) && PriorityWeights.ProfileLayer > PriorityWeights.Layer(layer))
            Add($"Layer of {profileName}{missingText}", Scaled(PriorityWeights.ProfileLayer));
        else
            Add($"{AssessmentRun.LayerLabel(layer)} layer{missingText}", Scaled(PriorityWeights.Layer(layer)));

        var primaries = draft.Affected.Count(i => i.IsPrimary);
        if (primaries > 1)
            Add($"{AssessmentRun.Plural(primaries - 1, "more primary table")}",
                Math.Min(PriorityWeights.PerExtraTable * (primaries - 1), PriorityWeights.ExtraTablesMax));

        var known = draft.Kind switch
        {
            RecommendationKinds.Onboard => coverage.CoveredComponents,
            RecommendationKinds.Fix => coverage.ActiveComponents,
            _ => null,
        };
        if (known is not null)
        {
            var added = draft.Affected.SelectMany(i => i.Mitre).Where(c => !known.Contains(c)).Distinct(StringComparer.Ordinal).Count();
            if (added > 0)
                Add($"{AssessmentRun.Plural(added, "ATT&CK data component")} not covered by other tables",
                    Math.Min(PriorityWeights.PerAttackComponent * added, PriorityWeights.AttackMax));
        }

        if (domains.FirstOrDefault(d => d.Id == top.DomainId) is { Percent: { } percent } domain)
        {
            var text = $"{domain.Label} domain coverage {percent.ToString("0.#", CultureInfo.InvariantCulture)} % ({domain.Effective.ToString("0.#", CultureInfo.InvariantCulture)} of {domain.Applicable})";
            if (percent < PriorityWeights.DomainLowPercent)
                Add($"{text}, below {PriorityWeights.DomainLowPercent} %", PriorityWeights.DomainLowPoints);
            else if (percent < PriorityWeights.DomainMediumPercent)
                Add($"{text}, below {PriorityWeights.DomainMediumPercent} %", PriorityWeights.DomainMediumPoints);
        }

        Add($"Kind: {KindLabel(draft.Kind)}", PriorityWeights.Kind(draft.Kind));

        var score = factors.Sum(f => f.Points);
        var tableNames = draft.Affected.Select(i => i.Key).Order(StringComparer.Ordinal).ToList();
        var id = RecommendationIds.Of(draft.Kind, draft.Connector, tableNames);
        return new Recommendation
        {
            Id = id,
            Kind = draft.Kind,
            Priority = PriorityWeights.Bucket(score),
            Score = score,
            Connector = draft.Connector,
            Tables = tableNames,
            DomainId = top.DomainId,
            ValueRule = rule,
            Layer = layer,
            Factors = factors,
            Action = draft.Action,
            Tier = draft.Tier,
            RetentionDays = draft.RetentionDays,
            Dismissed = dismissed.TryGetValue(id, out var d) ? new DismissedState(d.Reason, d.At) : null,
        };
    }

    /// <summary>minimum 0, recommended 1, plus 2, none 9.</summary>
    private static int LayerOrder(string? layer) => layer is null ? 9 : BaselineLayers.All.ToList().IndexOf(layer) is var i and >= 0 ? i : 9;

    private static string KindLabel(string kind) => kind switch
    {
        RecommendationKinds.Fix => "fix (collected before, probably broken)",
        RecommendationKinds.TierDetectionGap => "tier detection gap",
        RecommendationKinds.Retention => "retention (the data is collected)",
        RecommendationKinds.Migrate => "migrate (the data is collected)",
        RecommendationKinds.Sources => "missing sources (set up, but not every source sends)",
        _ => kind,
    };

    internal static string TierLabel(string? tier) => tier switch
    {
        TableTiers.Analytics => "analytics",
        TableTiers.Basic => "Basic",
        TableTiers.DataLake => "data lake",
        TableTiers.XdrDefault => "Defender XDR default",
        null => "no tier",
        _ => tier,
    };

    private static string Date(DateTime? value) =>
        value is { } d ? d.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : "unknown";
}

/// <summary>Recommendation ids: stable across runs, so a dismissal keeps matching while the recommendation exists.</summary>
public static class RecommendationIds
{
    /// <summary>First 16 lowercase hex characters of SHA-256 over "kind|connector|table,table" (tables sorted ordinal, UTF-8).</summary>
    public static string Of(string kind, string connector, IEnumerable<string> tableNames)
    {
        var text = $"{kind}|{connector}|{string.Join(",", tableNames.Order(StringComparer.Ordinal))}";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
    }
}
