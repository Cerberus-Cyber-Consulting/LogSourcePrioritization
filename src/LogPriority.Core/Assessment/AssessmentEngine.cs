using LogPriority.Core.Baseline;
using LogPriority.Core.Inventory;
using LogPriority.Core.Model;
using LogPriority.Core.Profiles;
using LogPriority.Core.Attack;

namespace LogPriority.Core.Assessment;

/// <summary>Everything an assessment reads. Nothing else: no network, no clock (the reference time is the inventory's collectedAt).</summary>
/// <param name="Defaults">The tenant's settings (resolved); the windows themselves come from the inventory when it records them.</param>
/// <param name="AssessedAt">Written into the document as-is; it influences nothing else.</param>
/// <param name="Profile">The baseline profile to apply (shared, from data/_profiles/); null: the Log Baseline as published.</param>
/// <param name="RequestedProfile">The profile id the tenant selected; with no <paramref name="Profile"/> it was not found (a warning).</param>
/// <param name="CompareProfiles">More profiles to assess against side by side (the ones found of <paramref name="RequestedCompareProfiles"/>).</param>
/// <param name="RequestedCompareProfiles">The ids the tenant selected to compare with, in its order; one without a profile in <paramref name="CompareProfiles"/> was not found (a warning).</param>
public sealed record AssessmentInput(
    BaselineSnapshot Baseline,
    ResourceDependenceFile ResourceDependence,
    InventoryDocument Inventory,
    ApplicabilityDocument? Applicability,
    TenantDefaults Defaults,
    DateTime AssessedAt,
    ProfileDocument? Profile = null,
    string? RequestedProfile = null,
    AttackCatalog? Attack = null,
    IReadOnlyList<ProfileDocument>? CompareProfiles = null,
    IReadOnlyList<string>? RequestedCompareProfiles = null);

/// <summary>
/// The assessment (lsp-assessment): a pure function from the baseline, the inventory, the user's
/// decisions and the tenant defaults to assessment.json. Same input, same bytes (except assessedAt).
/// </summary>
public static class AssessmentEngine
{
    /// <summary>
    /// The assessment with the main profile, plus one run per compared profile, each as if it were the main
    /// one (its layer, its field changes, its expected connectors), of which only the figures are kept.
    /// </summary>
    public static AssessmentDocument Assess(AssessmentInput input)
    {
        var main = new AssessmentRun(input).Execute();
        var requested = (input.RequestedCompareProfiles ?? input.CompareProfiles?.Select(p => p.Id).ToList() ?? [])
            .Where(id => id != main.Inputs.Profile?.Id).Distinct(StringComparer.Ordinal).ToList();
        if (main.Inputs.Profile is null && requested.Count == 0)
            return main;

        var warnings = new List<string>(main.Warnings);
        var profiles = new List<ProfileCoverage>();
        if (main.Inputs.Profile is { } used)
            profiles.Add(ProfileCoverageOf(used, main, isMain: true));
        foreach (var id in requested)
        {
            if (input.CompareProfiles?.FirstOrDefault(p => p.Id == id) is not { } profile)
            {
                warnings.Add($"Profile '{id}' to compare with was not found in the profiles folder; it is left out.");
                continue;
            }
            // No ATT&CK techniques: only the summary figures of a compared profile are kept.
            var run = new AssessmentRun(input with
            {
                Profile = profile, RequestedProfile = profile.Id, Attack = null, CompareProfiles = null, RequestedCompareProfiles = null,
            }).Execute();
            // What only this profile causes (skipped changes): named after it. Its headline does not matter (the
            // main profile's is the one shown), and an empty layer shows as "no layer" in profiles[].
            warnings.AddRange(run.Warnings
                .Where(w => !main.Warnings.Contains(w) && !w.StartsWith($"Profile '{profile.Id}' has no tables in its own layer", StringComparison.Ordinal))
                .Select(w => $"Compared profile '{profile.Name}': {w}"));
            profiles.Add(ProfileCoverageOf(run.Inputs.Profile!, run, isMain: false));
        }
        return main with { Profiles = profiles.Count > 0 ? profiles : null, Warnings = warnings };
    }

    private static ProfileCoverage ProfileCoverageOf(AssessmentProfile profile, AssessmentDocument run, bool isMain) => new()
    {
        Id = profile.Id,
        Name = profile.Name,
        Main = isMain,
        Sha256 = profile.Sha256,
        Attribution = profile.Attribution,
        LayerTables = profile.LayerTables,
        ChangedTables = profile.ChangedTables,
        AddedTables = profile.AddedTables,
        Layer = run.Summary.Layers.Profile,
        Index = run.Summary.Index,
        Recommendations = run.Summary.Recommendations,
        Tables = isMain ? null : run.Tables.Where(t => t.InProfileLayer == true).ToList(),
    };

    /// <summary>Volume classes and drivers whose tables legitimately go quiet for days: data anywhere in the window counts as active.</summary>
    public static bool IsLowCadence(string? volumeClass, string? volumeDriver) =>
        volumeClass == "low" || volumeDriver is "alert" or "snapshot" or "indicator" or "admin-action";

    /// <summary>
    /// Total retention of a workspace table: totalRetentionInDays; when that is missing or -1,
    /// retentionInDays; when that is missing or -1, the workspace retention.
    /// </summary>
    public static int? EffectiveRetention(int? totalRetentionInDays, int? retentionInDays, int? workspaceRetentionInDays) =>
        totalRetentionInDays is >= 0 ? totalRetentionInDays
        : retentionInDays is >= 0 ? retentionInDays
        : workspaceRetentionInDays is >= 0 ? workspaceRetentionInDays
        : null;
}

/// <summary>What the inventory says about one catalog table (or shared-table source), before applicability.</summary>
internal sealed record Measurement(
    string Status, string? Reason, bool HasData, string? Tier, int? Retention, double? Gb, double? BillableGb, long? Rows,
    DateTime? LastSeen, List<string> Workspaces, bool XdrNative, bool InHunting)
{
    public static Measurement Unseen(string status, string? reason, bool xdrNative = false) =>
        new(status, reason, false, null, null, null, null, null, null, [], xdrNative, false);
}

/// <summary>One coverage unit: a catalog table or a shared-table source.</summary>
internal sealed record CoverageItem(
    string Key, string Display, string Connector, string Classification, string? ValueRule, string DomainId, string? InLayer,
    IReadOnlyList<string> Mitre, string RecommendedTier, int RecommendedRetentionDays, bool IsLegacy, bool Platform,
    string Applicability, Measurement Measurement, string Status, bool InProfileLayer = false, AssessedSources? Sources = null)
{
    public bool IsPrimary => Classification == "primary";
    public bool Covered => TableStatuses.IsCovered(Status);

    /// <summary>
    /// The part of its points a covered item earns: its expected-sources share (reporting / expected, at most 1);
    /// 1 without an expectation or when the sources were not counted (never a gap); 0 when not covered.
    /// </summary>
    public double Share => Covered ? Sources?.Expected?.Share ?? 1.0 : 0.0;

    /// <summary>Covered, but fewer log sources than expected send data.</summary>
    public bool PartialSources => Covered && Share < 1.0;

    /// <summary>Counts in coverage percentages: a current primary of an in-use or expected connector, measured, and not a platform table without data.</summary>
    public bool CountsForCoverage =>
        IsPrimary && !IsLegacy && ApplicabilityStates.Applies(Applicability) && !(Platform && !Covered);
}

internal sealed class AssessmentRun
{
    private const string XdrNotDeployed = "usually: the Defender product that writes this table is not deployed or licensed";

    private readonly AssessmentInput _input;
    private readonly BaselineSnapshot _baseline;
    private readonly InventoryDocument _inventory;
    private readonly List<string> _warnings = new();
    private readonly EffectiveCatalog _catalog;
    private readonly ILookup<string, InventoryTable> _inventoryByName;
    private readonly HashSet<string> _readWorkspaces;
    private readonly Dictionary<string, int?> _workspaceRetention;
    private readonly bool _huntingRead;
    private readonly bool _hasProfileLayer;
    private readonly string _layer;
    private readonly int _activityDays, _recentDays, _xdrDays;
    private readonly DateTime _now, _recentCutoff;
    private readonly double _costThresholdGb;
    private readonly Dictionary<string, SourceExpectation> _expectations;

    public AssessmentRun(AssessmentInput input)
    {
        _input = input;
        _baseline = input.Baseline;
        _inventory = input.Inventory;
        var defaults = input.Defaults.Resolved();
        // The windows the inventory was measured over win over today's settings: the figures in it are for those windows.
        _activityDays = _inventory.Window.ActivityDays > 0 ? _inventory.Window.ActivityDays : defaults.ActivityDays!.Value;
        _recentDays = _inventory.Window.RecentDays > 0 ? _inventory.Window.RecentDays : defaults.RecentDays!.Value;
        _xdrDays = _inventory.Window.XdrActivityDays > 0 ? _inventory.Window.XdrActivityDays : defaults.XdrActivityDays!.Value;
        _now = _inventory.CollectedAt;
        _recentCutoff = _now.AddDays(-_recentDays);
        _costThresholdGb = Math.Round(PriorityWeights.CostCandidateGbPer30Days * _activityDays / 30.0, 3);

        if (input.RequestedProfile is { } requested && input.Profile is null)
            _warnings.Add($"Profile '{requested}' was not found in the profiles folder; assessed against the Log Baseline as published.");
        _catalog = EffectiveCatalog.Build(_baseline, input.Applicability?.CustomClassifications, _warnings, input.Profile);
        _hasProfileLayer = _catalog.Tables.Values.Any(t => t.InProfileLayer);
        if (defaults.BaselineLayer == BaselineLayers.Profile && !_hasProfileLayer)
            _warnings.Add(input.Profile is null
                ? "The headline is set to the profile layer, but no profile is used; the Recommended layer is headlined instead."
                : $"Profile '{input.Profile.Id}' has no tables in its own layer; the Recommended layer is headlined instead.");
        _layer = defaults.BaselineLayer == BaselineLayers.Profile && _hasProfileLayer ? BaselineLayers.Profile
            : BaselineLayers.All.Contains(defaults.BaselineLayer!) ? defaults.BaselineLayer! : BaselineLayers.Recommended;
        _inventoryByName = _inventory.Tables.ToLookup(t => t.Name, StringComparer.OrdinalIgnoreCase);
        _readWorkspaces = _inventory.Tables.Where(t => t.Origin == TableOrigins.Workspace && t.Workspace is not null)
            .Select(t => t.Workspace!).ToHashSet(StringComparer.Ordinal);
        _workspaceRetention = _inventory.Workspaces.GroupBy(w => w.WorkspaceName, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First().RetentionInDays, StringComparer.Ordinal);
        _huntingRead = _inventory.Counts.HuntingTables > 0 || _inventory.Tables.Any(t => t.Origin == TableOrigins.Xdr);
        _expectations = new Dictionary<string, SourceExpectation>(input.Applicability?.ExpectedSources ?? new(), StringComparer.OrdinalIgnoreCase);
        _marks = new Dictionary<string, ConfiguredMark>(input.Applicability?.ConfiguredTables ?? new(), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>"profile 'Contoso policy'": the profile by its name in reasons and score factors.</summary>
    private string ProfileLayerName => _input.Profile is { } p ? $"profile '{p.Name}'" : "the profile";

    private readonly Dictionary<string, ConfiguredMark> _marks;

    private bool IsMarked(string key) => _marks.ContainsKey(key);

    public AssessmentDocument Execute()
    {
        // 1. What the inventory shows per catalog table and per shared-table source.
        var measured = _catalog.Tables.Values.ToDictionary(t => t.Name, MeasureTable, StringComparer.OrdinalIgnoreCase);
        var sourceMeasurements = _catalog.SharedSources.ToDictionary(s => s.Key, s => ApplyMark(s.Key, MeasureSource(s, measured)), StringComparer.Ordinal);
        // The user's "ingestion is configured" marks come after measuring, so a source still sees its table's own measurement.
        var tableMeasurements = measured.ToDictionary(kv => kv.Key, kv => ApplyMark(kv.Key, kv.Value), StringComparer.OrdinalIgnoreCase);

        // 2. Applicability per connector.
        var connectors = ResolveConnectors(tableMeasurements, sourceMeasurements);

        // 3. Coverage items with their final status.
        var tableItems = _catalog.Tables.Values
            .OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .Select(t => TableItem(t, tableMeasurements[t.Name], connectors[t.Connector].State))
            .ToList();
        var sourceItems = _catalog.SharedSources
            .OrderBy(s => s.Source.Table, StringComparer.Ordinal).ThenBy(s => s.Source.SourceId, StringComparer.Ordinal)
            .Select(s => SourceItem(s, sourceMeasurements[s.Key], connectors[s.Connector].State))
            .ToList();
        var itemKeys = tableItems.Concat(sourceItems).Select(i => i.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var key in _expectations.Keys.Where(k => !itemKeys.Contains(k)).Order(StringComparer.Ordinal))
            _warnings.Add($"applicability.json expects log sources for '{key}', which is not a table or source of the effective catalog; the expectation is not used.");
        foreach (var key in _marks.Keys.Where(k => !itemKeys.Contains(k)).Order(StringComparer.Ordinal))
            _warnings.Add($"applicability.json marks '{key}' as configured, which is not a table or source of the effective catalog; the mark is not used.");

        // 4. Tables to report, with their alignment findings.
        var tables = tableItems
            .Where(i => Reported(i, _catalog.Tables[i.Key]))
            .Select(i => AssessedTable(i, _catalog.Tables[i.Key]))
            .ToList();
        var sharedSources = sourceItems
            .Where(i => i.Measurement.InHunting || i.Measurement.HasData || i.Applicability is not ApplicabilityStates.Unknown)
            .Select(AssessedSource)
            .ToList();

        // 5. Coverage.
        var coverage = new Coverage(_baseline, tableItems, sourceItems);
        var layers = new LayerSummaries
        {
            Minimum = coverage.Layer(BaselineLayers.Minimum),
            Recommended = coverage.Layer(BaselineLayers.Recommended),
            Plus = coverage.Layer(BaselineLayers.Plus),
            Profile = _hasProfileLayer ? coverage.ProfileLayer() : null,
        };
        var domains = coverage.Domains();

        // 6. Recommendations, cost candidates, questions.
        var dismissed = (_input.Applicability?.Dismissed ?? []).GroupBy(d => d.Id, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        var recommendations = new Recommendations(coverage, domains, tables, dismissed, ProfileLayerName).Build(tableItems, sourceItems);
        foreach (var id in dismissed.Keys.Where(id => recommendations.All(r => r.Id != id)).Order(StringComparer.Ordinal))
            _warnings.Add($"Dismissal {id} in applicability.json matches no current recommendation.");
        var costCandidates = CostCandidates(tables);
        var questions = Questions(connectors);

        var connectorList = connectors.Values.OrderBy(c => c.Name, StringComparer.Ordinal).Select(c => c.ToAssessed(tables, sharedSources)).ToList();
        var attack = coverage.Attack();
        var techniques = _input.Attack is { } catalog
            ? TechniqueCoverage.Build(catalog, attack.Components,
                domains.Select(d => (d.Id, d.Label, (IReadOnlyList<AttackComponent>)coverage.AttackComponentsOf(d.Id))).ToList())
            : null;
        if (techniques is { UnmatchedBaselineComponents.Count: > 0 })
            _warnings.Add($"ATT&CK {techniques.Version} has no data component for {string.Join(", ", techniques.UnmatchedBaselineComponents)} (Log Baseline names); add an alias in baseline-extensions/attack-component-aliases.json.");
        var active = recommendations.Where(r => r.Dismissed is null).ToList();
        return new AssessmentDocument
        {
            Alias = _inventory.Alias,
            AssessedAt = _input.AssessedAt,
            Baseline = new AssessmentBaseline
            {
                Repository = _baseline.Info.Repository,
                Revision = _baseline.Info.Revision,
                DataVersion = _baseline.Info.DataVersion,
                SchemaVersion = _baseline.Info.SchemaVersion,
                Attribution = _baseline.AttributionLine,
            },
            Inputs = new AssessmentInputs
            {
                InventoryCollectedAt = _inventory.CollectedAt,
                ApplicabilityUpdatedAt = _input.Applicability?.UpdatedAt,
                Layer = _layer,
                ActivityDays = _activityDays,
                RecentDays = _recentDays,
                XdrActivityDays = _xdrDays,
                CostThresholdGb = _costThresholdGb,
                Profile = _input.Profile is { } profile
                    ? new AssessmentProfile
                    {
                        Id = profile.Id,
                        Name = profile.Name,
                        Sha256 = ProfileEditor.Hash(profile),
                        BasedOn = profile.BasedOn,
                        Attribution = ProfileEditor.AssessmentLine(profile, _baseline),
                        LayerTables = _catalog.Tables.Values.Count(t => t.InProfileLayer),
                        ChangedTables = _catalog.Tables.Values.Count(t => t.ProfileChanges is not null),
                        AddedTables = _catalog.Tables.Values.Count(t => t.ProfileAdded),
                        Drift = ProfileDrift.Check(profile, _baseline).Count,
                    }
                    : null,
            },
            Summary = new AssessmentSummary
            {
                Layers = layers,
                Domains = domains,
                ValueRules = coverage.ValueRules(),
                Attack = attack,
                Index = coverage.Index(),
                StatusCounts = Count(tables.Select(t => t.Status)),
                Connectors = new ConnectorCounts
                {
                    Detected = connectors.Values.Count(c => c.State == ApplicabilityStates.InUse && c.By == ApplicabilitySources.Detected),
                    Confirmed = connectors.Values.Count(c => c.State == ApplicabilityStates.InUse && c.By == ApplicabilitySources.User),
                    Expected = connectors.Values.Count(c => c.State == ApplicabilityStates.Expected),
                    NeedsConfirmation = connectors.Values.Count(c => c.State == ApplicabilityStates.NeedsConfirmation),
                    NotInUse = connectors.Values.Count(c => c.State == ApplicabilityStates.NotInUse),
                    Unknown = connectors.Values.Count(c => c.State == ApplicabilityStates.Unknown),
                },
                Sources = SourceSummaryOf(tableItems.Concat(sourceItems)),
                Recommendations = new RecommendationCounts
                {
                    P1 = active.Count(r => r.Priority == "P1"),
                    P2 = active.Count(r => r.Priority == "P2"),
                    P3 = active.Count(r => r.Priority == "P3"),
                    Dismissed = recommendations.Count - active.Count,
                    CostCandidates = costCandidates.Count,
                    Questions = questions.Count,
                },
            },
            Connectors = connectorList,
            Tables = tables,
            SharedSources = sharedSources,
            Unmatched = Unmatched(),
            Recommendations = recommendations,
            CostCandidates = costCandidates,
            Questions = questions,
            Unclassified = Unclassified(),
            Warnings = _warnings,
            Techniques = techniques,
        };
    }

    internal static StatusCounts Count(IEnumerable<string> statuses)
    {
        var list = statuses.ToList();
        return new StatusCounts
        {
            Active = list.Count(s => s == TableStatuses.Active),
            Stale = list.Count(s => s == TableStatuses.Stale),
            Configured = list.Count(s => s == TableStatuses.Configured),
            NotCollected = list.Count(s => s == TableStatuses.NotCollected),
            NotMeasured = list.Count(s => s == TableStatuses.NotMeasured),
            NotApplicable = list.Count(s => s == TableStatuses.NotApplicable),
        };
    }

    // ------------------------------------------------------------------ §3 status from the inventory

    private sealed record Evidence(bool Measured, bool HasData, bool Recent, DateTime? LastSeen, string? Error);

    private Evidence From(InventoryTable entry)
    {
        var a = entry.Activity;
        var hasData = a.HasData;
        var recent = hasData && (a.RecentGb > 0 || a.LastSeen >= _recentCutoff
                                 || (a.LastSeen is null && a.Source == ActivitySources.Hunting && _xdrDays <= _recentDays));
        return new Evidence(a.Source is not null, hasData, recent, hasData ? a.LastSeen : null, a.Error);
    }

    private Measurement MeasureTable(EffectiveTable table)
    {
        var entries = _inventoryByName[table.Name].ToList();
        var xdrEntry = entries.FirstOrDefault(e => e.Origin == TableOrigins.Xdr);
        var wsEntries = entries.Where(e => e.Origin == TableOrigins.Workspace).OrderBy(e => e.Workspace, StringComparer.Ordinal).ToList();
        var xdrNative = table.Record.DefenderNative == true || xdrEntry is not null;
        var lowCadence = AssessmentEngine.IsLowCadence(table.Record.VolumeClass, table.Record.VolumeDriver);

        var evidence = new List<Evidence>();
        string? emptyReason = null;
        if (xdrNative && xdrEntry?.Activity.Source is not null)
        {
            // Advanced hunting decides for Defender XDR tables; the streamed copies only add tier and retention.
            evidence.Add(From(xdrEntry));
            if (!xdrEntry.Activity.HasData)
                emptyReason = $"No rows in advanced hunting in {_xdrDays} days; {XdrNotDeployed}";
        }
        else
        {
            evidence.AddRange(wsEntries.Select(From));
            if (xdrEntry is not null)
                evidence.Add(From(xdrEntry));
            if (!xdrNative)
            {
                // A workspace whose tables were read and that has no such table: no definition, so no data.
                evidence.AddRange(_readWorkspaces.Where(ws => wsEntries.All(e => e.Workspace != ws)).Select(_ => new Evidence(true, false, false, null, null)));
            }
            else if (xdrEntry is null && _huntingRead)
            {
                evidence.Add(new Evidence(true, false, false, null, null));
                emptyReason = $"Not in the advanced hunting schema; {XdrNotDeployed}";
            }
        }

        string status;
        string? reason = null;
        var withData = evidence.Where(e => e.HasData).ToList();
        if (withData.Count > 0)
            status = lowCadence || withData.Any(e => e.Recent) ? TableStatuses.Active : TableStatuses.Stale;
        else if (evidence.FirstOrDefault(e => !e.Measured) is { } unmeasured)
        {
            status = TableStatuses.NotMeasured;
            reason = unmeasured.Error ?? "Not measured";
        }
        else if (evidence.Count > 0)
        {
            status = TableStatuses.NotCollected;
            reason = emptyReason;
        }
        else if (xdrNative && !_huntingRead)
            (status, reason) = (TableStatuses.NotMeasured, "Not measured: the Defender XDR tables could not be read");
        else if (_inventory.Workspaces.Count == 0)
            (status, reason) = (TableStatuses.NotCollected, "No Sentinel workspace in this inventory");
        else
            (status, reason) = (TableStatuses.NotMeasured, "Not measured: the workspace tables could not be read");

        var dataWs = wsEntries.Where(e => e.Activity.HasData).ToList();
        string? tier = dataWs.Count > 0 ? BestTier(dataWs.Select(e => e.Tier))
            : xdrNative ? (xdrEntry is not null ? TableTiers.XdrDefault : null)
            : wsEntries.FirstOrDefault()?.Tier;
        var retentionFrom = dataWs.Count > 0 ? dataWs : xdrNative ? [] : wsEntries;
        int? retention = retentionFrom.Count > 0
            ? retentionFrom.Select(e => AssessmentEngine.EffectiveRetention(e.TotalRetentionInDays, e.RetentionInDays, WorkspaceRetention(e.Workspace))).Max()
            : xdrNative && xdrEntry is not null ? PriorityWeights.XdrDefaultRetentionDays : null;

        var lastSeen = withData.Count > 0 ? withData.Max(e => e.LastSeen) : null;
        return new Measurement(
            status, reason, withData.Count > 0, tier, retention,
            Sum(wsEntries.Select(e => e.Activity.Gb)), Sum(wsEntries.Select(e => e.Activity.BillableGb)),
            SumRows(xdrNative && xdrEntry is not null ? [xdrEntry] : entries),
            lastSeen,
            // The ARM tables list defines every Defender XDR table in a Sentinel workspace whether or not it
            // is streamed (VERIFY 3): for those only a copy with data names the workspace.
            (dataWs.Count > 0 ? dataWs : xdrNative ? [] : wsEntries).Select(e => e.Workspace!).Distinct(StringComparer.Ordinal).ToList(),
            xdrNative, xdrEntry is not null);
    }

    private int? WorkspaceRetention(string? workspace) =>
        workspace is not null && _workspaceRetention.TryGetValue(workspace, out var days) ? days : null;

    private Measurement MeasureSource(EffectiveSharedSource source, Dictionary<string, Measurement> tables)
    {
        var entries = _inventory.SharedSources
            .Where(s => s.SourceId == source.Source.SourceId && string.Equals(s.Table, source.Source.Table, StringComparison.OrdinalIgnoreCase))
            .OrderBy(s => s.Workspace, StringComparer.Ordinal).ToList();
        var lowCadence = AssessmentEngine.IsLowCadence(source.Source.VolumeClass, source.Source.VolumeDriver);
        var withData = entries.Where(e => e.Rows > 0).ToList();
        var parent = tables.TryGetValue(source.Source.Table, out var p) ? p : null;

        string status;
        string? reason = null;
        if (withData.Count > 0)
            status = lowCadence || withData.Any(e => e.LastSeen is null || e.LastSeen >= _recentCutoff) ? TableStatuses.Active : TableStatuses.Stale;
        else if (entries.FirstOrDefault(e => e.Rows is null) is { } unmeasured)
            (status, reason) = (TableStatuses.NotMeasured, unmeasured.Error ?? "Not measured");
        else if (entries.Count > 0)
            status = TableStatuses.NotCollected;
        else if (parent is { HasData: false, Status: TableStatuses.NotCollected })
            (status, reason) = (TableStatuses.NotCollected, $"{source.Source.Table} receives no data");
        else if (parent is { HasData: true })
            (status, reason) = (TableStatuses.NotMeasured, $"Not measured: {source.Source.Table} was not scanned for sources (its plan, or the collect did not reach that stage)");
        else
            (status, reason) = (TableStatuses.NotMeasured, parent?.Reason ?? "Not measured");

        return new Measurement(
            status, reason, withData.Count > 0, parent?.Tier, parent?.Retention,
            Sum(entries.Select(e => e.Gb)), null, entries.Any(e => e.Rows is not null) ? entries.Sum(e => e.Rows ?? 0) : null,
            withData.Count > 0 ? withData.Max(e => e.LastSeen) : null,
            (withData.Count > 0 ? withData : entries).Select(e => e.Workspace).Distinct(StringComparer.Ordinal).ToList(),
            false, entries.Count > 0);
    }

    /// <summary>
    /// The user's "ingestion is configured" mark (applicability.json configuredTables) on a measurement: a quiet table.
    /// Stale becomes active (as for low-cadence tables: data anywhere in the window counts); no data, or not measured,
    /// becomes configured, which counts as covered and is shown apart. Data the collect found always wins: active stays active.
    /// </summary>
    private Measurement ApplyMark(string key, Measurement m)
    {
        if (!IsMarked(key))
            return m;
        return m.Status switch
        {
            TableStatuses.Stale => m with
            {
                Status = TableStatuses.Active,
                Reason = $"No data in the last {_recentDays} days, but you marked ingestion as configured: treated as a quiet table, data in the last {_activityDays} days counts as active",
            },
            TableStatuses.NotCollected => m with
            {
                Status = TableStatuses.Configured,
                Reason = $"No data in the last {(m.XdrNative && m.InHunting ? _xdrDays : _activityDays)} days; you marked ingestion as configured, so it counts as covered",
            },
            TableStatuses.NotMeasured => m with
            {
                Status = TableStatuses.Configured,
                Reason = $"{(m.Reason ?? "Not measured").TrimEnd('.')}; you marked ingestion as configured, so it counts as covered",
            },
            _ => m,
        };
    }

    private static readonly string[] TierOrder =[TableTiers.Analytics, TableTiers.Basic, TableTiers.DataLake, TableTiers.XdrDefault];

    /// <summary>The tier that serves detections best (analytics first): the copy rules can use.</summary>
    private static string? BestTier(IEnumerable<string?> tiers) =>
        tiers.OfType<string>().OrderBy(t => Array.IndexOf(TierOrder, t) is var i and >= 0 ? i : 99).FirstOrDefault();

    private static double? Sum(IEnumerable<double?> values)
    {
        var present = values.OfType<double>().ToList();
        return present.Count > 0 ? Math.Round(present.Sum(), 3) : null;
    }

    private static long? SumRows(IEnumerable<InventoryTable> entries)
    {
        var rows = entries.Select(e => e.Activity.Rows).OfType<long>().ToList();
        return rows.Count > 0 ? rows.Sum() : null;
    }

    // ------------------------------------------------------------------ §2 applicability

    internal sealed class ConnectorState
    {
        public required string Name { get; init; }
        public required string State { get; init; }
        public string? By { get; init; }
        public required string Reason { get; init; }
        public string? Note { get; init; }
        public List<string>? ResourceTypes { get; init; }
        public List<string> LayerTables { get; init; } = new();
        public List<string> DomainIds { get; init; } = new();
        public string? Layer { get; init; }
        public int CatalogTables { get; init; }
        public string? Warning { get; init; }

        public AssessedConnector ToAssessed(List<AssessedTable> tables, List<AssessedSharedSource> sources) => new()
        {
            Name = Name,
            Applicability = State,
            By = By,
            Reason = Reason,
            Note = Note,
            DomainIds = DomainIds,
            Layer = Layer,
            ResourceTypes = ResourceTypes,
            CatalogTables = CatalogTables,
            Tables = Count(tables.Where(t => t.Connector == Name).Select(t => t.Status)
                .Concat(sources.Where(s => s.Connector == Name).Select(s => s.Status))),
            Warning = Warning,
        };
    }

    private Dictionary<string, ConnectorState> ResolveConnectors(Dictionary<string, Measurement> tables, Dictionary<string, Measurement> sources)
    {
        var decisions = _input.Applicability?.Connectors ?? new Dictionary<string, ConnectorDecision>();
        var known = _catalog.Connectors.ToHashSet(StringComparer.Ordinal);
        foreach (var name in decisions.Keys.Where(n => !known.Contains(n)).Order(StringComparer.Ordinal))
            _warnings.Add($"applicability.json decides on '{name}', which is not a connector of the baseline or the custom classifications; the decision is not used.");

        var tablesBy = _catalog.Tables.Values.ToLookup(t => t.Connector, StringComparer.Ordinal);
        var sourcesBy = _catalog.SharedSources.ToLookup(s => s.Connector, StringComparer.Ordinal);
        // The headline layer, plus the profile's own layer: tables the user chose make a Microsoft connector expected too.
        var layerSet = _layer == BaselineLayers.Profile ? new HashSet<string>() : _baseline.Layers[_layer];
        var layerLabel = LayerLabel(_layer);

        var result = new Dictionary<string, ConnectorState>(StringComparer.Ordinal);
        foreach (var name in _catalog.Connectors)
        {
            var ownTables = tablesBy[name].OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var ownSources = sourcesBy[name].OrderBy(s => s.Key, StringComparer.Ordinal).ToList();
            var withData = ownTables.Where(t => tables[t.Name].HasData).Select(t => t.Name)
                .Concat(ownSources.Where(s => sources[s.Key].HasData).Select(s => s.Key)).ToList();
            var marked = ownTables.Where(t => IsMarked(t.Name)).Select(t => t.Name)
                .Concat(ownSources.Where(s => IsMarked(s.Key)).Select(s => s.Key)).ToList();
            var baseLayerTables = ownTables.Where(t => layerSet.Contains(t.Name)).Select(t => t.Name).ToList();
            var profileLayerTables = ownTables.Where(t => t.InProfileLayer && !layerSet.Contains(t.Name)).Select(t => t.Name).ToList();
            var layerTables = baseLayerTables.Concat(profileLayerTables).ToList();
            var where = (baseLayerTables.Count > 0 ? $"the {layerLabel} layer ({Join(baseLayerTables)})" : null,
                         profileLayerTables.Count > 0 ? $"the layer of {ProfileLayerName} ({Join(profileLayerTables)})" : null) switch
            {
                ({ } a, { } b) => $"{a} and {b}",
                ({ } a, null) => a,
                (null, { } b) => b,
                _ => "",
            };
            var resourceTypes = _input.ResourceDependence.Entries
                .Where(e => e.ConnectorOrTable == name || ownTables.Any(t => string.Equals(t.Name, e.ConnectorOrTable, StringComparison.OrdinalIgnoreCase)))
                .SelectMany(e => e.ResourceTypes).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var current = ownTables.Where(t => !t.IsLegacy).ToList();
            var domainIds = current.Select(t => t.DomainId).Concat(ownSources.Select(s => s.DomainId))
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var layer = BaselineLayers.All.FirstOrDefault(l => ownTables.Any(t => t.InLayer == l));

            string state, reason;
            string? by, warning = null, note = null;
            if (decisions.TryGetValue(name, out var decision))
            {
                (state, by, note) = (decision.State, ApplicabilitySources.User, decision.Note);
                reason = state == ApplicabilityStates.InUse ? "Marked in use" : "Marked not in use";
                if (state == ApplicabilityStates.NotInUse && withData.Count > 0)
                {
                    warning = $"Marked not in use, but its tables receive data: {Join(withData)}.";
                    _warnings.Add($"{name}: {warning}");
                }
                else if (state == ApplicabilityStates.NotInUse && marked.Count > 0)
                {
                    warning = $"Marked not in use, but you marked ingestion as configured for {Join(marked)}.";
                    _warnings.Add($"{name}: {warning}");
                }
            }
            else if (withData.Count > 0)
                (state, by, reason) = (ApplicabilityStates.InUse, ApplicabilitySources.Detected,
                    $"{Plural(withData.Count, "table")} received data in the last {_activityDays} days ({Join(withData)})");
            else if (marked.Count > 0)
                (state, by, reason) = (ApplicabilityStates.InUse, ApplicabilitySources.User,
                    $"You marked ingestion as configured for {Join(marked)}");
            else if (layerTables.Count > 0 && IsMicrosoft(name) && resourceTypes.Count > 0)
                (state, by, reason) = (ApplicabilityStates.NeedsConfirmation, ApplicabilitySources.Layer,
                    $"{(baseLayerTables.Count > 0 ? layerLabel + " layer" : "Layer of " + ProfileLayerName)}; applies only where the tenant has {string.Join(" or ", resourceTypes)}");
            else if (layerTables.Count > 0 && IsMicrosoft(name))
                (state, by, reason) = (ApplicabilityStates.Expected, ApplicabilitySources.Layer,
                    $"Microsoft connector with tables in {where}");
            else
                (state, by, reason) = (ApplicabilityStates.Unknown, null, "No data in the window and no decision");

            result[name] = new ConnectorState
            {
                Name = name, State = state, By = by, Reason = reason, Note = note,
                ResourceTypes = resourceTypes.Count > 0 ? resourceTypes : null,
                LayerTables = layerTables, DomainIds = domainIds, Layer = layer,
                CatalogTables = current.Count + ownSources.Count, Warning = warning,
            };
        }
        return result;
    }

    /// <summary>The layers are Microsoft-only; a connector named otherwise is never assumed to apply.</summary>
    private static bool IsMicrosoft(string connector) =>
        connector.StartsWith("Microsoft", StringComparison.Ordinal) || connector.StartsWith("Azure", StringComparison.Ordinal);

    internal static string LayerLabel(string? layer) => layer switch
    {
        BaselineLayers.Minimum => "Minimum",
        BaselineLayers.Recommended => "Recommended",
        BaselineLayers.Plus => "Plus",
        BaselineLayers.Profile => "Profile",
        _ => "no",
    };

    // ------------------------------------------------------------------ items and reported tables

    private CoverageItem TableItem(EffectiveTable t, Measurement m, string applicability)
    {
        var status = applicability == ApplicabilityStates.NotInUse ? TableStatuses.NotApplicable : m.Status;
        var dimensions = SourceDimensions.Of(t.Name);
        AssessedSources? sources = null;
        if (dimensions.Count > 0)
        {
            var entries = _inventoryByName[t.Name].ToList();
            // Defender XDR tables are counted in advanced hunting; workspace tables in every workspace copy with data.
            var counted = dimensions.Any(d => d.Hunting)
                ? entries.Where(e => e.Origin == TableOrigins.Xdr)
                : entries.Where(e => e.Origin == TableOrigins.Workspace && e.Activity.HasData).OrderBy(e => e.Workspace, StringComparer.Ordinal);
            sources = SourcesOf(t.Name, dimensions, counted.Select(e => e.Sources).ToList(), status, m.HasData,
                AssessmentEngine.IsLowCadence(t.Record.VolumeClass, t.Record.VolumeDriver) || IsMarked(t.Name));
        }
        return new CoverageItem(t.Name, t.Name, t.Connector, t.Record.Classification, t.Record.ValueRule, t.DomainId, t.InLayer,
            t.Record.MitreSources, t.Record.RecommendedTier, t.Record.RecommendedRetentionDays, t.IsLegacy, t.Platform, applicability, m, status,
            t.InProfileLayer, sources);
    }

    private CoverageItem SourceItem(EffectiveSharedSource s, Measurement m, string applicability)
    {
        var status = applicability == ApplicabilityStates.NotInUse ? TableStatuses.NotApplicable : m.Status;
        var dimensions = SourceDimensions.Of(s.Source.Table);
        AssessedSources? sources = null;
        if (dimensions.Count > 0)
        {
            var counted = _inventory.SharedSources
                .Where(e => e.SourceId == s.Source.SourceId && string.Equals(e.Table, s.Source.Table, StringComparison.OrdinalIgnoreCase) && e.Rows > 0)
                .OrderBy(e => e.Workspace, StringComparer.Ordinal);
            sources = SourcesOf(s.Key, dimensions, counted.Select(e => e.Sources).ToList(), status, m.HasData,
                AssessmentEngine.IsLowCadence(s.Source.VolumeClass, s.Source.VolumeDriver) || IsMarked(s.Key));
        }
        return new CoverageItem(s.Key, $"{s.Source.DisplayName} rows in {s.Source.Table}", s.Connector, s.Source.Classification, s.Source.ValueRule,
            s.DomainId, null, s.Source.MitreSources, s.Source.RecommendedTier, s.Source.RecommendedRetentionDays, false, false, applicability, m, status,
            false, sources);
    }

    // ------------------------------------------------------------------ expected log sources

    /// <summary>
    /// The counts per dimension, summed over the copies with data (a workspace each, or advanced hunting), and the
    /// user's expectation compared with them. The count compared is the recent one (sources sending now); for a
    /// stale or low-cadence table the whole window, as its status is judged on the window too.
    /// </summary>
    private AssessedSources SourcesOf(string key, IReadOnlyList<SourceDimension> dimensions, List<List<SourceCount>?> perCopy,
        string status, bool hasData, bool lowCadence)
    {
        var tallies = dimensions.Select(d =>
        {
            var counts = perCopy.Select(c => c?.FirstOrDefault(x => x.Dimension == d.Id)).ToList();
            var ok = counts.OfType<SourceCount>().Where(c => c.Error is null && c.Seen is not null).ToList();
            var failed = counts.OfType<SourceCount>().FirstOrDefault(c => c.Error is not null);
            string? reason = ok.Count > 0
                ? failed is null ? null : $"Not counted in every workspace: {failed.Error}"
                : failed?.Error ?? (hasData ? "Not counted in this inventory: collect again to count them" : "No data to count");
            return new SourceTally
            {
                Dimension = d.Id, Label = d.Plural, Description = d.Description, Column = d.Column,
                Seen = ok.Count > 0 ? ok.Sum(c => c.Seen!.Value) : null,
                Recent = ok.Count > 0 ? ok.Sum(c => c.Recent ?? 0) : null,
                Days = ok.Count > 0 ? ok.Max(c => c.Days) : failed?.Days ?? _activityDays,
                RecentDays = ok.Count > 0 ? ok.Max(c => c.RecentDays) : failed?.RecentDays ?? _recentDays,
                Workspaces = ok.Count,
                Reason = reason,
            };
        }).ToList();

        SourceExpectationResult? expected = null;
        if (_expectations.TryGetValue(key, out var expectation))
        {
            var tally = tallies.FirstOrDefault(t => t.Dimension == expectation.Dimension);
            if (tally is null)
                _warnings.Add($"applicability.json expects {expectation.Count} '{expectation.Dimension}' for {key}, but {key} counts {string.Join(" or ", dimensions.Select(d => d.Id))}; the expectation is not used.");
            else
                expected = Compare(expectation, tally, status, lowCadence);
        }
        return new AssessedSources { Counts = tallies, Expected = expected };
    }

    internal static SourceExpectationResult Compare(SourceExpectation expectation, SourceTally tally, string status, bool lowCadence)
    {
        var window = lowCadence || status == TableStatuses.Stale;
        var days = window ? tally.Days : tally.RecentDays;
        var result = new SourceExpectationResult { Dimension = expectation.Dimension, Count = expectation.Count, Note = expectation.Note, Days = days, State = SourceStates.NotMeasured };
        if (!TableStatuses.IsCovered(status))
            return result with { State = status == TableStatuses.NotMeasured ? SourceStates.NotMeasured : SourceStates.NotCollected };
        if (tally.Seen is null)
            return result;
        var reporting = window ? tally.Seen.Value : tally.Recent ?? 0;
        var share = Math.Round(Math.Min(1.0, (double)reporting / expectation.Count), 3, MidpointRounding.AwayFromZero);
        var state = reporting < expectation.Count ? SourceStates.Partial
            : reporting > expectation.Count ? SourceStates.MoreThanExpected
            : SourceStates.Complete;
        // A share that rounds to 1 while a source is missing still is partial: 9 999 of 10 000 is not complete.
        if (state == SourceStates.Partial && share >= 1.0)
            share = 0.999;
        return result with { Reporting = reporting, Share = share, State = state };
    }

    private static SourceSummary SourceSummaryOf(IEnumerable<CoverageItem> items)
    {
        var states = items.Select(i => i.Sources?.Expected?.State).OfType<string>().ToList();
        return new SourceSummary
        {
            Expectations = states.Count,
            Complete = states.Count(s => s == SourceStates.Complete),
            Partial = states.Count(s => s == SourceStates.Partial),
            MoreThanExpected = states.Count(s => s == SourceStates.MoreThanExpected),
            NotMeasured = states.Count(s => s == SourceStates.NotMeasured),
            NotCollected = states.Count(s => s == SourceStates.NotCollected),
        };
    }

    /// <summary>
    /// The tables that matter for this tenant: every table with data or in the hunting schema, custom
    /// classifications, and the current tables of every connector that is not unknown.
    /// </summary>
    private static bool Reported(CoverageItem item, EffectiveTable table) =>
        item.Measurement.HasData || item.Measurement.InHunting || table.Overridden || table.InProfileLayer || table.ProfileAdded
        || (item.Applicability != ApplicabilityStates.Unknown && !item.IsLegacy);

    private AssessedTable AssessedTable(CoverageItem item, EffectiveTable table)
    {
        var m = item.Measurement;
        var r = table.Record;
        return new AssessedTable
        {
            Name = table.Name,
            Connector = table.Connector,
            Classification = r.Classification,
            ValueRule = r.ValueRule,
            TierRule = r.TierRule,
            RecommendedTier = r.RecommendedTier,
            RecommendedRetentionDays = r.RecommendedRetentionDays,
            VolumeClass = r.VolumeClass,
            VolumeDriver = r.VolumeDriver,
            DomainId = table.DomainId,
            LogTypeId = table.LogTypeId,
            Layer = table.InLayer,
            InProfileLayer = table.InProfileLayer ? true : null,
            ProfileChanges = table.ProfileChanges?.ToList(),
            ProfileAdded = table.ProfileAdded ? true : null,
            BaselineStatus = r.Status,
            ReplacedBy = r.ReplacedBy?.ToList(),
            Overridden = table.Overridden,
            Platform = table.Platform,
            XdrNative = m.XdrNative,
            Applicability = item.Applicability,
            Status = item.Status,
            StatusReason = item.Status == TableStatuses.NotApplicable ? "The connector is marked not in use"
                : item.Platform && !item.Covered ? JoinSentences(m.Reason, "Platform table: never counted as missing coverage")
                : m.Reason,
            Tier = m.Tier,
            EffectiveRetentionDays = m.Retention,
            Gb = m.Gb,
            BillableGb = m.BillableGb,
            Rows = m.Rows,
            LastSeen = m.LastSeen,
            Workspaces = m.Workspaces,
            Findings = FindingsOf(item, table),
            Sources = item.Sources,
            MarkedConfigured = IsMarked(table.Name) ? true : null,
        };
    }

    private static string JoinSentences(string? first, string second) => first is null ? second : $"{first}. {second}";

    // ------------------------------------------------------------------ §4 alignment

    private List<string> FindingsOf(CoverageItem item, EffectiveTable table)
    {
        var findings = new List<string>();
        if (!item.Covered)
            return findings;
        var m = item.Measurement;
        var r = table.Record;
        if (r.RecommendedTier == TableTiers.Analytics && m.Tier is TableTiers.Basic or TableTiers.DataLake)
            findings.Add(Findings.DetectionGap);
        if (r.RecommendedTier == TableTiers.DataLake && m.Tier == TableTiers.Analytics && table.SupportsLake && (m.BillableGb ?? 0) >= _costThresholdGb)
            findings.Add(Findings.CostCandidate);
        if (m.Tier == TableTiers.XdrDefault)
        {
            if (m.XdrNative && r.RecommendedRetentionDays > PriorityWeights.XdrDefaultRetentionDays)
                findings.Add(Findings.XdrRetentionGap);
        }
        else if (m.Retention is { } days && days < r.RecommendedRetentionDays)
            findings.Add(Findings.RetentionGap);
        if (table.IsLegacy && item.Status == TableStatuses.Active)
            findings.Add(Findings.LegacyInUse);
        if (item.Sources?.Expected?.State == SourceStates.Partial)
            findings.Add(Findings.PartialSources);
        return findings;
    }

    // ------------------------------------------------------------------ shared sources, unmatched, unclassified

    private AssessedSharedSource AssessedSource(CoverageItem item)
    {
        var s = item.Key.Split(':', 2);
        var source = _catalog.SharedSources.First(x => x.Key == item.Key).Source;
        return new AssessedSharedSource
        {
            Key = item.Key,
            Table = s[0],
            SourceId = s[1],
            DisplayName = source.DisplayName,
            Connector = item.Connector,
            Classification = item.Classification,
            ValueRule = item.ValueRule,
            TierRule = source.TierRule,
            RecommendedTier = item.RecommendedTier,
            RecommendedRetentionDays = item.RecommendedRetentionDays,
            DomainId = item.DomainId,
            Applicability = item.Applicability,
            Status = item.Status,
            StatusReason = item.Status == TableStatuses.NotApplicable ? "The connector is marked not in use" : item.Measurement.Reason,
            Rows = item.Measurement.Rows,
            Gb = item.Measurement.Gb,
            LastSeen = item.Measurement.LastSeen,
            Workspaces = item.Measurement.Workspaces,
            Sources = item.Sources,
            MarkedConfigured = IsMarked(item.Key) ? true : null,
        };
    }

    private List<UnmatchedRows> Unmatched() =>
        _inventory.SharedSources
            .Where(s => s.SourceId == InventoryQueries.Unmatched)
            .OrderBy(s => s.Table, StringComparer.Ordinal).ThenBy(s => s.Workspace, StringComparer.Ordinal)
            .Select(s => new UnmatchedRows
            {
                Table = s.Table, Workspace = s.Workspace, Rows = s.Rows, Gb = s.Gb, LastSeen = s.LastSeen,
                Top = (s.TopUnmatched ?? []).OrderByDescending(g => g.Rows).ToList(),
            })
            .ToList();

    private List<UnclassifiedTable> Unclassified() =>
        _inventory.Tables
            .Where(t => t.Activity.HasData && !_catalog.Tables.ContainsKey(t.Name))
            .OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ThenBy(t => t.Origin, StringComparer.Ordinal).ThenBy(t => t.Workspace, StringComparer.Ordinal)
            .Select(t => new UnclassifiedTable
            {
                Name = t.Name, Origin = t.Origin, Workspace = t.Workspace, Tier = t.Tier,
                Gb = t.Activity.Gb, BillableGb = t.Activity.BillableGb, Rows = t.Activity.Rows, LastSeen = t.Activity.LastSeen,
            })
            .ToList();

    // ------------------------------------------------------------------ cost candidates and questions

    private List<CostCandidate> CostCandidates(List<AssessedTable> tables) =>
        tables.Where(t => t.Findings.Contains(Findings.CostCandidate))
            .OrderByDescending(t => t.BillableGb ?? 0).ThenBy(t => t.Name, StringComparer.Ordinal)
            .Select(t =>
            {
                var hints = _baseline.SplitHints.TryGetValue(t.Name, out var h) ? h.Count : 0;
                var action = $"Candidate for the data lake tier: {Gb(t.BillableGb ?? 0)} billable GB in {_activityDays} days on the analytics tier " +
                             $"({t.TierRule}). Move its detections to KQL jobs or summary rules before moving the table.";
                if (hints > 0)
                    action += " The baseline suggests a split transformation that keeps part of the rows in the analytics tier.";
                return new CostCandidate
                {
                    Table = t.Name, Connector = t.Connector, Workspaces = t.Workspaces, BillableGb = t.BillableGb ?? 0,
                    Tier = t.Tier ?? TableTiers.Analytics, RecommendedTier = t.RecommendedTier, TierRule = t.TierRule,
                    SplitHints = hints, Action = action,
                };
            })
            .ToList();

    private List<ApplicabilityQuestion> Questions(Dictionary<string, ConnectorState> connectors)
    {
        var questions = connectors.Values
            .Where(c => c.State == ApplicabilityStates.NeedsConfirmation)
            .OrderBy(c => c.Name, StringComparer.Ordinal)
            .Select(c => new ApplicabilityQuestion
            {
                Connector = c.Name,
                Kind = QuestionKinds.Resource,
                Reason = $"In the {LayerLabel(_layer)} layer, but applies only where the tenant has {string.Join(" or ", c.ResourceTypes ?? [])}.",
                Tables = c.LayerTables,
                ResourceTypes = c.ResourceTypes,
            })
            .ToList();

        // Unknown connectors whose name or keywords match a vendor (CommonSecurityLog) or process (Syslog) that no source matched.
        // Connectors with only legacy tables are not worth asking about.
        var unknown = connectors.Values.Where(c => c.State == ApplicabilityStates.Unknown && c.CatalogTables > 0).OrderBy(c => c.Name, StringComparer.Ordinal).ToList();
        var keywords = _catalog.Tables.Values.Select(t => (t.Connector, Keywords: t.Record.Keywords))
            .Concat(_catalog.SharedSources.Select(s => (s.Connector, Keywords: s.Source.Keywords)))
            .GroupBy(x => x.Connector, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.SelectMany(x => x.Keywords).Select(Normalize).Where(k => k.Length >= 4).ToHashSet(StringComparer.Ordinal), StringComparer.Ordinal);
        var asked = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rows in Unmatched())
        {
            foreach (var group in rows.Top)
            {
                var names = new[] { group.Vendor, group.Product, group.ProcessName }.OfType<string>().Select(Normalize).Where(n => n.Length >= 4).Distinct().ToList();
                if (names.Count == 0)
                    continue;
                foreach (var connector in unknown.Where(c => !asked.Contains(c.Name)))
                {
                    var normalized = Normalize(connector.Name);
                    if (!names.Any(n => normalized.Contains(n, StringComparison.Ordinal) || keywords.GetValueOrDefault(connector.Name)?.Contains(n) == true))
                        continue;
                    asked.Add(connector.Name);
                    var what = string.Join(" ", new[] { group.Vendor, group.Product, group.Facility, group.ProcessName }.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase));
                    questions.Add(new ApplicabilityQuestion
                    {
                        Connector = connector.Name,
                        Kind = QuestionKinds.UnmatchedRows,
                        Reason = $"{rows.Table} in {rows.Workspace} has {group.Rows.ToString("N0", System.Globalization.CultureInfo.InvariantCulture)} rows from \"{what}\" that no source of the baseline matches; this connector may be what sends them.",
                        Tables = _catalog.Tables.Values.Where(t => t.Connector == connector.Name && !t.IsLegacy).Select(t => t.Name)
                            .Concat(_catalog.SharedSources.Where(s => s.Connector == connector.Name).Select(s => s.Key))
                            .Order(StringComparer.Ordinal).ToList(),
                    });
                }
            }
        }
        return questions.OrderBy(q => q.Kind == QuestionKinds.Resource ? 0 : 1).ThenBy(q => q.Connector, StringComparer.Ordinal).ToList();
    }

    private static string Normalize(string text) => new(text.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());

    // ------------------------------------------------------------------ text helpers

    internal static string Join(IReadOnlyList<string> items) => items.Count switch
    {
        0 => "",
        1 => items[0],
        _ => string.Join(", ", items.Take(items.Count - 1)) + " and " + items[^1],
    };

    internal static string Plural(int n, string noun) => $"{n} {noun}{(n == 1 ? "" : "s")}";

    internal static string Gb(double gb) => gb.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture);
}
