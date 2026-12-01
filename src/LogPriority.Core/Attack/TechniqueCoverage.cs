using LogPriority.Core.Model;

namespace LogPriority.Core.Attack;

/// <summary>
/// Theoretical ATT&amp;CK technique coverage from the data component coverage, for all applicable tables and
/// per Log Baseline domain. Since ATT&amp;CK v18 a technique has detection strategies whose analytics each
/// need a set of data components. For a scope (a set of tables):
/// <list type="bullet">
/// <item><c>out-of-scope</c>: no analytic can be served entirely by the scope's applicable tables (connectors in
///   use or expected): the tenant has no source for some data each analytic needs. Left out of the figures.</item>
/// <item><c>covered</c> in theory: one analytic has every data component covered by a table that receives data.</item>
/// <item><c>partial</c> / <c>not-covered</c>: in scope, not covered, with or without some of its data. Both are
///   within reach once the applicable tables that are not collected (or not measured) are.</item>
/// </list>
/// It says the data such a detection needs exists, not that a detection does. Pure and deterministic.
/// </summary>
public static class TechniqueCoverage
{
    public const string NotInBaseline = "not-in-baseline";
    public const string AllScope = "all";

    /// <summary>Strongest first: when two baseline names map to one ATT&amp;CK component, the better state wins.</summary>
    private static readonly string[] StateOrder =
        [AttackStates.Covered, AttackStates.NotCovered, AttackStates.NotMeasured, AttackStates.NotApplicable, NotInBaseline];

    /// <param name="all">summary.attack.components: the components over every counted table.</param>
    /// <param name="domains">Per domain of the taxonomy, the same over that domain's counted tables only.</param>
    public static AttackTechniques Build(AttackCatalog catalog, IReadOnlyList<AttackComponent> all,
        IReadOnlyList<(string Id, string Label, IReadOnlyList<AttackComponent> Components)> domains)
    {
        var known = catalog.File.DataComponents.Select(c => c.Name).ToHashSet(StringComparer.Ordinal);
        var unmatched = all.Select(c => c.Component).Where(c => !known.Contains(catalog.AttackName(c))).Order(StringComparer.Ordinal).ToList();
        return new AttackTechniques
        {
            Version = catalog.File.Source.Version,
            Notice = catalog.File.Notice,
            Scopes = [Scope(catalog, AllScope, "All domains", all, everyComponent: true),
                      .. domains.Select(d => Scope(catalog, d.Id, d.Label, d.Components, everyComponent: false))],
            UnmatchedBaselineComponents = unmatched,
        };
    }

    private static AttackScope Scope(AttackCatalog catalog, string id, string label, IReadOnlyList<AttackComponent> baselineComponents, bool everyComponent)
    {
        var file = catalog.File;
        var components = ComponentStates(catalog, baselineComponents);
        var status = components.ToDictionary(c => c.Name, c => c.Status, StringComparer.Ordinal);

        var states = file.Techniques.ToDictionary(
            t => t.Id,
            t => StateOf(t.Analytics.Select(a => (IReadOnlyList<string>)a.DataComponents.Select(n => status[n]).ToList()).ToList()),
            StringComparer.Ordinal);
        List<string> Ids(string state) => states.Where(s => s.Value == state).Select(s => s.Key).Order(StringComparer.Ordinal).ToList();

        var parents = file.Techniques.Where(t => t.Parent is null).ToList();
        return new AttackScope
        {
            Id = id,
            Label = label,
            Techniques = Count(parents.Select(t => states[t.Id]).ToList()),
            SubTechniques = Count(file.Techniques.Where(t => t.Parent is not null).Select(t => states[t.Id]).ToList()),
            Tactics = file.Tactics.Select(tactic =>
            {
                var c = Count(parents.Where(p => p.Tactics.Contains(tactic.ShortName)).Select(p => states[p.Id]).ToList());
                return new AttackTacticCoverage
                {
                    Id = tactic.Id, ShortName = tactic.ShortName, Name = tactic.Name,
                    Total = c.Total, Applicable = c.Applicable, Covered = c.Covered, Partial = c.Partial,
                };
            }).ToList(),
            // A domain lists only what its own tables provide; "all" lists every component (the gaps too).
            Components = everyComponent ? components : components.Where(c => Provided(c.Status)).ToList(),
            Covered = Ids(TechniqueStates.Covered),
            Partial = Ids(TechniqueStates.Partial),
            NotCovered = Ids(TechniqueStates.NotCovered),
        };
    }

    /// <summary>Every ATT&amp;CK component an analytic uses, with the state of the baseline components that map to it.</summary>
    private static List<AttackComponentState> ComponentStates(AttackCatalog catalog, IReadOnlyList<AttackComponent> baselineComponents)
    {
        var byAttackName = baselineComponents
            .GroupBy(c => catalog.AttackName(c.Component), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        var uses = catalog.File.Techniques.SelectMany(t => t.DataComponents()).GroupBy(n => n, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        return uses.Keys.Order(StringComparer.Ordinal).Select(name =>
        {
            static List<string> Union(IEnumerable<List<string>> lists) => lists.SelectMany(l => l).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var baseline = byAttackName.TryGetValue(name, out var list) ? list : [];
            return new AttackComponentState
            {
                Name = name,
                Status = baseline.Count == 0 ? NotInBaseline : baseline.Select(b => b.Status).OrderBy(s => Array.IndexOf(StateOrder, s)).First(),
                BaselineNames = baseline.Select(b => b.Component).Order(StringComparer.Ordinal).ToList(),
                CoveredBy = Union(baseline.Select(b => b.CoveredBy)),
                Missing = Union(baseline.Select(b => b.Missing)),
                NotMeasured = Union(baseline.Select(b => b.NotMeasured)),
                Techniques = uses[name],
            };
        }).ToList();
    }

    /// <summary>An applicable table provides it: collected, not collected or not measured.</summary>
    public static bool Provided(string componentState) =>
        componentState is AttackStates.Covered or AttackStates.NotCovered or AttackStates.NotMeasured;

    /// <summary>The state from the component states of each analytic (one list per analytic).</summary>
    public static string StateOf(IReadOnlyList<IReadOnlyList<string>> analytics) =>
        analytics.Count == 0 ? TechniqueStates.NoDataComponents
        : analytics.Any(Complete) ? TechniqueStates.Covered
        : !analytics.Any(InReach) ? TechniqueStates.OutOfScope
        : analytics.Any(a => a.Contains(AttackStates.Covered)) ? TechniqueStates.Partial
        : TechniqueStates.NotCovered;

    /// <summary>Every data component the analytic needs is covered.</summary>
    public static bool Complete(IReadOnlyList<string> analytic) => analytic.Count > 0 && analytic.All(s => s == AttackStates.Covered);

    /// <summary>Every data component the analytic needs is provided by an applicable table (collected or not).</summary>
    public static bool InReach(IReadOnlyList<string> analytic) => analytic.Count > 0 && analytic.All(Provided);

    private static AttackTechniqueCounts Count(List<string> states) => new()
    {
        Total = states.Count,
        NoAnalytics = states.Count(s => s == TechniqueStates.NoDataComponents),
        OutOfScope = states.Count(s => s == TechniqueStates.OutOfScope),
        Applicable = states.Count(s => s is TechniqueStates.Covered or TechniqueStates.Partial or TechniqueStates.NotCovered),
        Covered = states.Count(s => s == TechniqueStates.Covered),
        Partial = states.Count(s => s == TechniqueStates.Partial),
    };
}
