using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Inventory;
using LogPriority.Core.Model;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>
/// Expected log sources (lsp-assessment "expected sources"): a table that collects from many computers, subscriptions
/// or devices earns only the share of its points that matches the sources that send, in coverage, the index and the score.
/// </summary>
public sealed class SourceExpectationTests
{
    private static readonly DateTime At = new(2026, 11, 16, 7, 0, 0, DateTimeKind.Utc);
    private static readonly ResourceDependenceFile Resources =
        ResourceDependenceLoader.Load(Path.Combine(TestPaths.BaselineExtensions, ResourceDependenceLoader.FileName));

    private static AssessmentDocument Assess(InventoryDocument inventory, params (string Key, string Dimension, int Count)[] expectations) =>
        AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources, inventory, Expect(expectations),
            new TenantDefaults { BaselineLayer = BaselineLayers.Recommended }, At));

    private static ApplicabilityDocument Expect(params (string Key, string Dimension, int Count)[] expectations) => new()
    {
        Alias = "t",
        UpdatedAt = InventoryBuilder.CollectedAt,
        ExpectedSources = expectations.ToDictionary(e => e.Key, e => new SourceExpectation { Dimension = e.Dimension, Count = e.Count, DecidedAt = InventoryBuilder.CollectedAt }),
    };

    private static AssessedTable Table(AssessmentDocument a, string name) => a.Tables.Single(t => t.Name == name);
    private static DomainCoverage Endpoint(AssessmentDocument a) => a.Summary.Domains.Single(d => d.Id == "endpoint");

    private static InventoryDocument SecurityEvents(long recent, long? seen = null, int lastSeenDaysAgo = 0) =>
        new InventoryBuilder().Usage("SecurityEvent", lastSeenDaysAgo: lastSeenDaysAgo).Sources("SecurityEvent", "computers", seen ?? recent, recent).Build();

    [Fact]
    public void Without_an_expectation_the_counts_are_shown_and_nothing_else_changes()
    {
        var a = Assess(SecurityEvents(recent: 30, seen: 32));

        var sources = Table(a, "SecurityEvent").Sources!;
        var computers = Assert.Single(sources.Counts);
        Assert.Equal(("computers", "computers", "Computer", 32L, 30L, 1), (computers.Dimension, computers.Label, computers.Column, computers.Seen, computers.Recent, computers.Workspaces));
        Assert.Null(sources.Expected);
        Assert.Equal(Endpoint(a).Covered, Endpoint(a).Effective);
        Assert.Equal(0, Endpoint(a).PartialSources);
        Assert.DoesNotContain(a.Recommendations, r => r.Kind == RecommendationKinds.Sources);
        Assert.Equal(0, a.Summary.Sources.Expectations);
        Assert.Equal(a.Summary.Index.CoveredWeight, Math.Round(a.Summary.Index.CoveredWeight)); // whole weights without expectations
    }

    [Fact]
    public void Half_the_expected_computers_earn_half_the_points_everywhere()
    {
        var full = Assess(SecurityEvents(recent: 60), ("SecurityEvent", "computers", 60));
        var half = Assess(SecurityEvents(recent: 30), ("SecurityEvent", "computers", 60));

        var expected = Table(half, "SecurityEvent").Sources!.Expected!;
        Assert.Equal((60, 30L, 7, 0.5, SourceStates.Partial), (expected.Count, expected.Reporting, expected.Days, expected.Share, expected.State));
        Assert.Contains(Findings.PartialSources, Table(half, "SecurityEvent").Findings);
        Assert.Equal(SourceStates.Complete, Table(full, "SecurityEvent").Sources!.Expected!.State);

        // Coverage: the table still has data (covered), but counts as half covered.
        Assert.Equal(Endpoint(full).Covered, Endpoint(half).Covered);
        Assert.Equal(Endpoint(full).Effective - 0.5, Endpoint(half).Effective);
        Assert.Equal(1, Endpoint(half).PartialSources);
        Assert.Equal(Math.Round(100.0 * Endpoint(half).Effective / Endpoint(half).Applicable, 1, MidpointRounding.AwayFromZero), Endpoint(half).Percent);
        Assert.Equal(Endpoint(half).ConnectorsWithGaps, Endpoint(full).ConnectorsWithGaps + 1);
        var c4 = half.Summary.ValueRules.Single(v => v.Rule == "C4");
        Assert.Equal(full.Summary.ValueRules.Single(v => v.Rule == "C4").Effective - 0.5, c4.Effective);

        // Index: half the table's weight (C4 = 25).
        Assert.Equal(full.Summary.Index.CoveredWeight - 12.5, half.Summary.Index.CoveredWeight);
        Assert.Equal(full.Summary.Index.ApplicableWeight, half.Summary.Index.ApplicableWeight);

        // Score: the gap is worth the missing half of the value and layer points, plus the kind.
        var rec = Assert.Single(half.Recommendations, r => r.Kind == RecommendationKinds.Sources);
        Assert.Equal(("Windows Security Events via AMA", "SecurityEvent"), (rec.Connector, rec.Tables.Single()));
        Assert.Contains("30 of 60 expected computers sent data in the last 7 days (50 %)", rec.Action);
        Assert.Contains("Find the 30 missing computers and check the Azure Monitor Agent", rec.Action);
        var value = Assert.Single(rec.Factors, f => f.Label.StartsWith("Value C4"));
        Assert.Equal(("Value C4 (endpoint and OS activity) × 50 % of the expected computers missing", 13), (value.Label, value.Points));
        Assert.Contains(rec.Factors, f => f.Label.StartsWith("Kind: missing sources") && f.Points == PriorityWeights.Kind(RecommendationKinds.Sources));
        Assert.DoesNotContain(full.Recommendations, r => r.Kind == RecommendationKinds.Sources);
    }

    [Fact]
    public void Fewer_missing_sources_rank_lower_and_the_id_does_not_change_with_the_numbers()
    {
        var many = Assess(SecurityEvents(recent: 15), ("SecurityEvent", "computers", 60)).Recommendations.Single(r => r.Kind == RecommendationKinds.Sources);
        var few = Assess(SecurityEvents(recent: 55), ("SecurityEvent", "computers", 60)).Recommendations.Single(r => r.Kind == RecommendationKinds.Sources);

        Assert.True(many.Score > few.Score);
        Assert.Equal(many.Id, few.Id); // a dismissal keeps matching while the numbers move
    }

    [Fact]
    public void One_missing_of_many_is_still_partial_and_more_than_expected_is_full_points()
    {
        var almost = Table(Assess(SecurityEvents(recent: 9999), ("SecurityEvent", "computers", 10000)), "SecurityEvent").Sources!.Expected!;
        Assert.Equal((SourceStates.Partial, 0.999), (almost.State, almost.Share));

        var more = Assess(SecurityEvents(recent: 75), ("SecurityEvent", "computers", 60));
        var expected = Table(more, "SecurityEvent").Sources!.Expected!;
        Assert.Equal((SourceStates.MoreThanExpected, 1.0, 75L), (expected.State, expected.Share, expected.Reporting));
        Assert.Equal(0, Endpoint(more).PartialSources);
        Assert.DoesNotContain(more.Recommendations, r => r.Kind == RecommendationKinds.Sources);
    }

    [Fact]
    public void Sources_that_were_not_counted_are_never_a_gap()
    {
        var inventory = new InventoryBuilder().Usage("SecurityEvent")
            .Sources("SecurityEvent", "computers", null, null, "Not counted: Auxiliary plan; querying it is billed per GB scanned").Build();
        var withExpectation = Assess(inventory, ("SecurityEvent", "computers", 60));
        var without = Assess(inventory);

        var expected = Table(withExpectation, "SecurityEvent").Sources!.Expected!;
        Assert.Equal((SourceStates.NotMeasured, (double?)null, (long?)null), (expected.State, expected.Share, expected.Reporting));
        Assert.Contains("Auxiliary plan", Table(withExpectation, "SecurityEvent").Sources!.Counts[0].Reason);
        Assert.Equal(Endpoint(without).Effective, Endpoint(withExpectation).Effective);
        Assert.Equal(without.Summary.Index, withExpectation.Summary.Index);
        Assert.Equal(1, withExpectation.Summary.Sources.NotMeasured);

        // An inventory from before counting existed: the same, with a hint to collect again.
        var old = Assess(new InventoryBuilder().Usage("SecurityEvent").Build(), ("SecurityEvent", "computers", 60));
        Assert.Equal(SourceStates.NotMeasured, Table(old, "SecurityEvent").Sources!.Expected!.State);
        Assert.Contains("collect again", Table(old, "SecurityEvent").Sources!.Counts[0].Reason);
    }

    [Fact]
    public void A_stale_table_is_compared_over_the_window_and_gets_fix_not_sources()
    {
        var a = Assess(SecurityEvents(recent: 0, seen: 40, lastSeenDaysAgo: 10), ("SecurityEvent", "computers", 60));

        var expected = Table(a, "SecurityEvent").Sources!.Expected!;
        Assert.Equal(TableStatuses.Stale, Table(a, "SecurityEvent").Status);
        Assert.Equal((40L, 30, SourceStates.Partial), (expected.Reporting, expected.Days, expected.State));
        Assert.Contains(a.Recommendations, r => r.Kind == RecommendationKinds.Fix && r.Tables.Contains("SecurityEvent"));
        Assert.DoesNotContain(a.Recommendations, r => r.Kind == RecommendationKinds.Sources);
    }

    [Fact]
    public void A_not_collected_table_keeps_its_onboard_recommendation()
    {
        var applicability = Expect(("SecurityEvent", "computers", 60)) with
        {
            Connectors = new() { ["Windows Security Events via AMA"] = new ConnectorDecision { State = ConnectorStates.InUse, DecidedAt = At } },
        };
        var a = AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources, new InventoryBuilder().Defined("SecurityEvent").Build(),
            applicability, new TenantDefaults(), At));

        Assert.Equal(TableStatuses.NotCollected, Table(a, "SecurityEvent").Status);
        Assert.Equal(SourceStates.NotCollected, Table(a, "SecurityEvent").Sources!.Expected!.State);
        Assert.DoesNotContain(a.Recommendations, r => r.Kind == RecommendationKinds.Sources);
    }

    [Fact]
    public void Counts_are_summed_over_workspaces()
    {
        var a = Assess(new InventoryBuilder()
            .Usage("SecurityEvent").Sources("SecurityEvent", "computers", 22, 20)
            .Usage("SecurityEvent", workspace: "law-second").Sources("SecurityEvent", "computers", 12, 10)
            .Build(), ("SecurityEvent", "computers", 40));

        var computers = Table(a, "SecurityEvent").Sources!.Counts.Single();
        Assert.Equal((34L, 30L, 2), (computers.Seen, computers.Recent, computers.Workspaces));
        Assert.Equal(0.75, Table(a, "SecurityEvent").Sources!.Expected!.Share);
    }

    [Fact]
    public void A_source_inside_a_shared_table_has_its_own_expectation()
    {
        var a = Assess(new InventoryBuilder()
            .Usage("CommonSecurityLog")
            .Shared("CommonSecurityLog", "fortigate", 1000, ("hosts", 4, 4), ("devices", 4, 3))
            .Build(), ("CommonSecurityLog:fortigate", "devices", 4));

        var fortigate = a.SharedSources.Single(s => s.Key == "CommonSecurityLog:fortigate");
        Assert.Equal(new[] { "hosts", "devices" }, fortigate.Sources!.Counts.Select(c => c.Dimension));
        Assert.Equal((3L, 0.75, SourceStates.Partial), (fortigate.Sources.Expected!.Reporting, fortigate.Sources.Expected.Share, fortigate.Sources.Expected.State));
        var rec = Assert.Single(a.Recommendations, r => r.Kind == RecommendationKinds.Sources);
        Assert.Equal("CommonSecurityLog:fortigate", rec.Tables.Single());
        Assert.Contains("Find the 1 missing device and check the syslog forwarding to the log collector", rec.Action);
    }

    [Fact]
    public void Defender_devices_are_counted_in_advanced_hunting()
    {
        var inventory = new InventoryBuilder().Hunting("DeviceProcessEvents", 1000).Build();
        inventory = inventory with
        {
            Tables = inventory.Tables.Select(t => t.Name == "DeviceProcessEvents"
                ? t with { Sources = [new SourceCount { Dimension = "devices", Seen = 405, Recent = 405, Days = 7, RecentDays = 7 }] }
                : t).ToList(),
        };

        var expected = Table(Assess(inventory, ("DeviceProcessEvents", "devices", 450)), "DeviceProcessEvents").Sources!.Expected!;

        Assert.Equal((405L, 0.9), (expected.Reporting, expected.Share));
    }

    [Fact]
    public void An_expectation_for_something_else_is_a_warning_not_a_failure()
    {
        var a = Assess(SecurityEvents(recent: 30), ("SecurityEvent", "devices", 60), ("NoSuchTable", "computers", 3));

        Assert.Contains(a.Warnings, w => w.Contains("'devices'") && w.Contains("SecurityEvent counts computers"));
        Assert.Contains(a.Warnings, w => w.Contains("'NoSuchTable'"));
        Assert.Null(Table(a, "SecurityEvent").Sources!.Expected);
    }

    // ------------------------------------------------------------------ applicability.json

    private static IReadOnlyList<string> Validate(params (string Key, string Dimension, int Count, string? Note)[] expectations) =>
        ApplicabilityValidator.Validate(new ApplicabilityDocument
        {
            Alias = "t",
            UpdatedAt = At,
            ExpectedSources = expectations.ToDictionary(e => e.Key, e => new SourceExpectation { Dimension = e.Dimension, Count = e.Count, Note = e.Note, DecidedAt = At }),
        }, "t", TestBaseline.Snapshot);

    [Fact]
    public void The_validator_accepts_known_tables_dimensions_and_sources_only()
    {
        Assert.Empty(Validate(("SecurityEvent", "computers", 60, "CMDB"), ("CommonSecurityLog:fortigate", "devices", 4, null), ("AzureDiagnostics", "resources", 31, null)));

        Assert.Contains(Validate(("SigninLogs", "computers", 1, null)), e => e.Contains("no log sources to count"));
        Assert.Contains(Validate(("SecurityEvent", "devices", 1, null)), e => e.Contains("dimension must be 'computers'"));
        Assert.Contains(Validate(("SecurityEvent", "computers", 0, null)), e => e.Contains("from 1 to 1000000"));
        Assert.Contains(Validate(("SecurityEvent", "computers", 2_000_000, null)), e => e.Contains("from 1 to 1000000"));
        Assert.Contains(Validate(("CommonSecurityLog:nope", "devices", 4, null)), e => e.Contains("not a source of CommonSecurityLog"));
        Assert.Contains(Validate(("Security Event", "computers", 4, null)), e => e.Contains("not a table name"));
        Assert.Contains(Validate(("SecurityEvent", "computers", 4, new string('x', 501))), e => e.Contains("at most 500"));
    }

    [Fact]
    public void Every_source_column_is_safe_for_KQL_and_its_table_is_in_the_baseline()
    {
        Assert.All(SourceDimensions.All, d => Assert.True(SourceDimensions.IsSafe(d), d.Key));
        Assert.All(SourceDimensions.All, d => Assert.True(TestBaseline.Snapshot.Tables.ContainsKey(d.Table), d.Key));
        Assert.Equal(SourceDimensions.All.Count, SourceDimensions.All.Select(d => d.Key).Distinct().Count());
        // Advanced hunting dimensions belong to Defender XDR-native tables only.
        Assert.All(SourceDimensions.All.Where(d => d.Hunting), d => Assert.True(TestBaseline.Snapshot.Tables[d.Table].Record.DefenderNative == true, d.Key));
    }

    [Fact]
    public void The_count_queries_take_only_catalog_columns()
    {
        var other = new SourceDimension("SecurityEvent", "x", "x", "x", "Computer) | take 1 | summarize S0 = count(", "x", "x");
        Assert.Throws<ArgumentException>(() => InventoryQueries.SourceCounts("SecurityEvent", [other], 30, 7));
        Assert.Throws<ArgumentException>(() => InventoryQueries.SourceCounts("SecurityEvent", SourceDimensions.Of("AzureActivity"), 30, 7));
        Assert.Throws<ArgumentException>(() => InventoryQueries.SourceCounts("SecurityEvent", [], 30, 7));
    }
}
