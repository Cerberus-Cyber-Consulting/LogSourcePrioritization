using LogPriority.Core.Baseline;
using LogPriority.Core.Model;

namespace LogPriority.Core.Assessment;

/// <summary>
/// Coverage metrics (lsp-assessment §5). Every percentage comes with the counts it is made of; a
/// percentage over nothing is null ("no applicable sources"), never 0 %. Not-measured tables are never
/// counted as a gap: they are left out of <c>applicable</c> and counted on their own.
/// </summary>
internal sealed class Coverage
{
    private readonly BaselineSnapshot _baseline;
    private readonly List<CoverageItem> _tables;

    /// <summary>Tables and shared-table sources that count in the domain, value-rule, ATT&amp;CK and index figures.</summary>
    private readonly List<CoverageItem> _counted;

    private readonly List<CoverageItem> _catalogPrimary;

    public Coverage(BaselineSnapshot baseline, List<CoverageItem> tables, List<CoverageItem> sources)
    {
        _baseline = baseline;
        _tables = tables;
        _counted = tables.Concat(sources).Where(i => i.CountsForCoverage).ToList();
        _catalogPrimary = tables.Concat(sources).Where(i => i.IsPrimary && !i.IsLegacy).ToList();
        CoveredComponents = Components(_counted.Where(i => i.Covered));
        ActiveComponents = Components(_counted.Where(i => i.Status == TableStatuses.Active));
    }

    /// <summary>ATT&amp;CK data components of covered (active, stale or configured) counted items.</summary>
    public IReadOnlySet<string> CoveredComponents { get; }

    /// <summary>ATT&amp;CK data components of active counted items (what is left when stale sources stay broken).</summary>
    public IReadOnlySet<string> ActiveComponents { get; }

    public static double? Percent(double covered, int applicable) =>
        applicable == 0 ? null : Math.Round(100.0 * covered / applicable, 1, MidpointRounding.AwayFromZero);

    /// <summary>Σ share of the covered items (1 each without an expected number of log sources), one decimal.</summary>
    private static double Effective(IEnumerable<CoverageItem> items) =>
        Math.Round(items.Where(i => i.Covered).Sum(i => i.Share), 1, MidpointRounding.AwayFromZero);

    private static HashSet<string> Components(IEnumerable<CoverageItem> items) =>
        items.SelectMany(i => i.Mitre).ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// The split of a set of items. <c>Effective</c> weighs each covered item by its expected-sources share, so a
    /// table with half its computers counts as half covered; the percentage is effective / applicable.
    /// </summary>
    private sealed record Split(int Covered, int Stale, int Configured, int NotCollected, int NotMeasured, double Effective, int PartialSources)
    {
        public int Applicable => Covered + NotCollected;
        public double? Percent => Coverage.Percent(Effective, Applicable);

        public static Split Of(IEnumerable<CoverageItem> items)
        {
            var list = items.ToList();
            return new Split(
                list.Count(i => i.Covered),
                list.Count(i => i.Status == TableStatuses.Stale),
                list.Count(i => i.Status == TableStatuses.Configured),
                list.Count(i => i.Status == TableStatuses.NotCollected),
                list.Count(i => i.Status == TableStatuses.NotMeasured),
                Coverage.Effective(list),
                list.Count(i => i.PartialSources));
        }
    }

    /// <summary>1. Layer coverage: every table of the layer, by its connector's applicability.</summary>
    public LayerCoverage Layer(string layer)
    {
        var names = _baseline.Layers[layer];
        return LayerOf(_tables.Where(i => names.Contains(i.Key)).ToList());
    }

    /// <summary>The same figures for the selected profile's own layer.</summary>
    public LayerCoverage ProfileLayer() => LayerOf(_tables.Where(i => i.InProfileLayer).ToList());

    private static LayerCoverage LayerOf(List<CoverageItem> items)
    {
        var counted = items.Where(i => ApplicabilityStates.Applies(i.Applicability) && !(i.Platform && !i.Covered)).ToList();
        var split = Split.Of(counted);
        return new LayerCoverage
        {
            Covered = split.Covered,
            Stale = split.Stale,
            Configured = split.Configured,
            NotCollected = split.NotCollected,
            Applicable = split.Applicable,
            Effective = split.Effective,
            PartialSources = split.PartialSources,
            Percent = split.Percent,
            NotMeasured = split.NotMeasured,
            NeedsConfirmation = items.Count(i => i.Applicability == ApplicabilityStates.NeedsConfirmation),
            // Connector marked not in use, or a platform table without data (never missing coverage).
            NotApplicable = items.Count(i => i.Applicability == ApplicabilityStates.NotInUse
                                             || (ApplicabilityStates.Applies(i.Applicability) && i.Platform && !i.Covered)),
            Unknown = items.Count(i => i.Applicability == ApplicabilityStates.Unknown),
            Total = items.Count,
        };
    }

    /// <summary>2. Domain coverage, in taxonomy order.</summary>
    public List<DomainCoverage> Domains() =>
        _baseline.Taxonomy.Domains.Select(domain =>
        {
            var items = _counted.Where(i => i.DomainId == domain.Id).ToList();
            var split = Split.Of(items);
            return new DomainCoverage
            {
                Id = domain.Id,
                Label = domain.Label,
                Covered = split.Covered,
                Stale = split.Stale,
                Configured = split.Configured,
                NotCollected = split.NotCollected,
                Applicable = split.Applicable,
                Effective = split.Effective,
                PartialSources = split.PartialSources,
                Percent = split.Percent,
                NotMeasured = split.NotMeasured,
                ConnectorsWithGaps = items.Where(i => i.Status is TableStatuses.Stale or TableStatuses.NotCollected || i.PartialSources)
                    .Select(i => i.Connector).Distinct(StringComparer.Ordinal).Count(),
            };
        }).ToList();

    /// <summary>3. The same split by value rule C1–C8.</summary>
    public List<ValueRuleCoverage> ValueRules() =>
        global::LogPriority.Core.Assessment.ValueRules.Primary.Select(rule =>
        {
            var split = Split.Of(_counted.Where(i => i.ValueRule == rule));
            return new ValueRuleCoverage
            {
                Rule = rule,
                Covered = split.Covered,
                Stale = split.Stale,
                Configured = split.Configured,
                NotCollected = split.NotCollected,
                Applicable = split.Applicable,
                Effective = split.Effective,
                PartialSources = split.PartialSources,
                Percent = split.Percent,
                NotMeasured = split.NotMeasured,
            };
        }).ToList();

    /// <summary>4. ATT&amp;CK data components of covered vs applicable (measured) primary tables.</summary>
    public AttackCoverage Attack()
    {
        var measured = _counted.Where(i => i.Status != TableStatuses.NotMeasured).ToList();
        var applicable = Components(measured);
        var uncovered = applicable.Where(c => !CoveredComponents.Contains(c)).Order(StringComparer.Ordinal)
            .Select(c => new UncoveredComponent
            {
                Component = c,
                Tables = measured.Where(i => !i.Covered && i.Mitre.Contains(c)).Select(i => i.Key).Order(StringComparer.Ordinal).ToList(),
            })
            .ToList();
        var covered = applicable.Count - uncovered.Count;
        var all = Components(_catalogPrimary);
        return new AttackCoverage
        {
            Covered = covered,
            Applicable = applicable.Count,
            Percent = Percent(covered, applicable.Count),
            Total = all.Count,
            Uncovered = uncovered,
            Components = AttackComponentsOf(null),
        };
    }

    /// <summary>
    /// Every component of the catalog with its state over the counted tables: all of them, or (with a
    /// domain) only that domain's, so a domain's ATT&amp;CK figures count only the data its own sources provide.
    /// </summary>
    public List<AttackComponent> AttackComponentsOf(string? domainId)
    {
        var counted = domainId is null ? _counted : _counted.Where(i => i.DomainId == domainId).ToList();
        return Components(_catalogPrimary).Order(StringComparer.Ordinal).Select(c => AttackComponentOf(c, counted)).ToList();
    }

    private AttackComponent AttackComponentOf(string component, List<CoverageItem> scope)
    {
        static List<string> Keys(IEnumerable<CoverageItem> items) => items.Select(i => i.Key).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var counted = scope.Where(i => i.Mitre.Contains(component)).ToList();
        var coveredBy = Keys(counted.Where(i => i.Covered));
        var missing = Keys(counted.Where(i => i.Status == TableStatuses.NotCollected));
        var notMeasured = Keys(counted.Where(i => i.Status == TableStatuses.NotMeasured));
        var status = coveredBy.Count > 0 ? AttackStates.Covered
            : missing.Count > 0 ? AttackStates.NotCovered
            : notMeasured.Count > 0 ? AttackStates.NotMeasured
            : AttackStates.NotApplicable;
        var catalog = _catalogPrimary.Where(i => i.Mitre.Contains(component)).ToList();
        var colon = component.IndexOf(':');
        return new AttackComponent
        {
            Component = component,
            DataSource = colon > 0 ? component[..colon].Trim() : component,
            Status = status,
            CoveredBy = coveredBy,
            Missing = missing,
            NotMeasured = notMeasured,
            CatalogTables = catalog.Select(i => i.Key).Distinct(StringComparer.Ordinal).Count(),
            // What would bring it into reach: Microsoft connectors first (they apply to most tenants), then by name.
            Candidates = status == AttackStates.NotApplicable
                ? catalog.OrderBy(i => i.Connector.StartsWith("Microsoft", StringComparison.Ordinal) || i.Connector.StartsWith("Azure", StringComparison.Ordinal) ? 0 : 1)
                    .ThenBy(i => i.Key, StringComparer.Ordinal).Select(i => i.Key).Distinct(StringComparer.Ordinal).Take(5).ToList()
                : [],
        };
    }

    /// <summary>
    /// 5. Coverage index: covered share weighted by value rule. A covered table earns its weight times its
    /// expected-sources share: all its points only when every expected log source sends data.
    /// </summary>
    public CoverageIndex Index()
    {
        var covered = Math.Round(_counted.Where(i => i.Covered).Sum(i => PriorityWeights.Value(i.ValueRule) * i.Share), 1, MidpointRounding.AwayFromZero);
        var applicable = _counted.Where(i => i.Covered || i.Status == TableStatuses.NotCollected).Sum(i => PriorityWeights.Value(i.ValueRule));
        return new CoverageIndex
        {
            Value = applicable == 0 ? null : Math.Round(covered / applicable, 2, MidpointRounding.AwayFromZero),
            CoveredWeight = covered,
            ApplicableWeight = applicable,
        };
    }
}
