using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using System.Text.Json;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>
/// "Ingestion is configured" marks (applicability.json configuredTables): a quiet table the user knows is set up.
/// Without data it is "configured" (covered, counted apart); with older data it is treated as low-cadence; data wins.
/// </summary>
public sealed class ConfiguredTableTests
{
    private static readonly DateTime At = new(2026, 11, 16, 7, 0, 0, DateTimeKind.Utc);
    private static readonly ResourceDependenceFile Resources =
        ResourceDependenceLoader.Load(Path.Combine(TestPaths.BaselineExtensions, ResourceDependenceLoader.FileName));

    private static AssessmentDocument Assess(InventoryDocument inventory, ApplicabilityDocument? applicability = null) =>
        AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources, inventory, applicability,
            new TenantDefaults { BaselineLayer = BaselineLayers.Recommended }, At));

    private static ApplicabilityDocument Mark(params string[] keys) => new()
    {
        Alias = "t",
        UpdatedAt = InventoryBuilder.CollectedAt,
        ConfiguredTables = keys.ToDictionary(k => k, _ => new ConfiguredMark { Note = "quiet by nature", DecidedAt = InventoryBuilder.CollectedAt }),
    };

    private static AssessedTable Table(AssessmentDocument a, string name) => a.Tables.Single(t => t.Name == name);
    private static string Serialize(AssessmentDocument a) => JsonSerializer.Serialize(a, Json.Options);
    private static double? Pct(double covered, int applicable) =>
        applicable == 0 ? null : Math.Round(100.0 * covered / applicable, 1, MidpointRounding.AwayFromZero);

    private static InventoryDocument OfficeActivityEmpty() =>
        new InventoryBuilder().Usage("SigninLogs").Usage("AuditLogs").Defined("OfficeActivity").Build();

    [Fact]
    public void A_marked_table_without_data_is_configured_covered_and_counted_apart()
    {
        var without = Assess(OfficeActivityEmpty());
        var marked = Assess(OfficeActivityEmpty(), Mark("OfficeActivity"));

        Assert.Equal(TableStatuses.NotCollected, Table(without, "OfficeActivity").Status);
        Assert.Contains(without.Recommendations, r => r.Kind == RecommendationKinds.Onboard && r.Tables.Contains("OfficeActivity"));

        var t = Table(marked, "OfficeActivity");
        Assert.Equal(TableStatuses.Configured, t.Status);
        Assert.True(t.MarkedConfigured);
        Assert.Equal("No data in the last 30 days; you marked ingestion as configured, so it counts as covered", t.StatusReason);
        Assert.DoesNotContain(marked.Recommendations, r => r.Kind == RecommendationKinds.Onboard && r.Tables.Contains("OfficeActivity"));

        // Covered goes up by one, applicable stays, and the figure says how many are configured only.
        var before = without.Summary.Layers.Minimum;
        var after = marked.Summary.Layers.Minimum;
        Assert.Equal((before.Covered + 1, before.Applicable, before.NotCollected - 1, 0, 1), (after.Covered, after.Applicable, after.NotCollected, before.Configured, after.Configured));
        Assert.Equal(1, marked.Summary.StatusCounts.Configured);
        Assert.Equal(1, marked.Connectors.Single(c => c.Name == "Microsoft 365").Tables.Configured);
        Assert.True(marked.Summary.Index.CoveredWeight > without.Summary.Index.CoveredWeight);
        Assert.Equal(without.Summary.Index.ApplicableWeight, marked.Summary.Index.ApplicableWeight);
    }

    [Fact]
    public void Configured_tables_count_in_the_percentage_not_only_in_covered()
    {
        // Minimum: 2 with data, 3 marked without data (one of them with expected log sources), 3 without data.
        var inventory = new InventoryBuilder().Usage("SigninLogs").Usage("AuditLogs")
            .Defined("AADRiskyUsers").Defined("AADUserRiskEvents").Defined("SecurityAlert").Defined("SecurityIncident")
            .Defined("AzureActivity").Defined("OfficeActivity").Build();
        var marks = Mark("AzureActivity", "OfficeActivity", "AADRiskyUsers") with
        {
            ExpectedSources = new() { ["AzureActivity"] = new SourceExpectation { Dimension = "subscriptions", Count = 4, DecidedAt = At } },
        };
        var a = Assess(inventory, marks);

        var layer = a.Summary.Layers.Minimum;
        Assert.Equal(3, layer.Configured);
        Assert.Equal(layer.Covered, layer.Effective);
        Assert.Equal(0, layer.PartialSources);
        Assert.Equal(Pct(layer.Covered, layer.Applicable), layer.Percent);
        foreach (var d in a.Summary.Domains.Where(d => d.Configured > 0))
            Assert.Equal((d.Covered, Pct(d.Covered, d.Applicable)), (d.Effective, d.Percent));
        foreach (var r in a.Summary.ValueRules.Where(r => r.Configured > 0))
            Assert.Equal((r.Covered, Pct(r.Covered, r.Applicable)), (r.Effective, r.Percent));
    }

    [Fact]
    public void A_marked_stale_table_is_treated_as_quiet_and_gets_no_fix()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs").Usage("OfficeActivity", lastSeenDaysAgo: 10, recentGb: 0).Build();
        var without = Assess(inventory);
        var marked = Assess(inventory, Mark("OfficeActivity"));

        Assert.Equal(TableStatuses.Stale, Table(without, "OfficeActivity").Status);
        Assert.Contains(without.Recommendations, r => r.Kind == RecommendationKinds.Fix);

        var t = Table(marked, "OfficeActivity");
        Assert.Equal(TableStatuses.Active, t.Status);
        Assert.Contains("you marked ingestion as configured: treated as a quiet table", t.StatusReason);
        Assert.DoesNotContain(marked.Recommendations, r => r.Kind == RecommendationKinds.Fix);
        Assert.Equal((0, 0), (marked.Summary.Layers.Minimum.Stale, marked.Summary.Layers.Minimum.Configured));
    }

    [Fact]
    public void Data_always_wins_over_the_mark()
    {
        var a = Assess(new InventoryBuilder().Usage("OfficeActivity").Build(), Mark("OfficeActivity"));

        var t = Table(a, "OfficeActivity");
        Assert.Equal((TableStatuses.Active, (string?)null, true), (t.Status, t.StatusReason, t.MarkedConfigured));
        Assert.Equal("detected", a.Connectors.Single(c => c.Name == "Microsoft 365").By);
    }

    [Fact]
    public void A_marked_table_that_was_not_measured_is_configured_and_keeps_the_reason()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs").NotMeasured("OfficeActivity", "Basic", "Not measured: Basic plan, not probed").Build();
        var a = Assess(inventory, Mark("OfficeActivity"));

        var t = Table(a, "OfficeActivity");
        Assert.Equal(TableStatuses.Configured, t.Status);
        Assert.Equal("Not measured: Basic plan, not probed; you marked ingestion as configured, so it counts as covered", t.StatusReason);
        Assert.Equal(0, a.Summary.Layers.Minimum.NotMeasured);
    }

    [Fact]
    public void Marking_a_source_of_an_unknown_connector_puts_the_connector_in_use()
    {
        const string connector = "Cisco ASA and Firepower Threat Defense (CEF via AMA)";
        var inventory = new InventoryBuilder().Usage("SigninLogs").Build();
        Assert.Equal(ApplicabilityStates.Unknown, Assess(inventory).Connectors.Single(c => c.Name == connector).Applicability);

        var a = Assess(inventory, Mark("CommonSecurityLog:cisco-asa-ftd"));

        var c = a.Connectors.Single(x => x.Name == connector);
        Assert.Equal((ApplicabilityStates.InUse, ApplicabilitySources.User), (c.Applicability, c.By));
        Assert.Contains("You marked ingestion as configured for CommonSecurityLog:cisco-asa-ftd", c.Reason);
        var s = a.SharedSources.Single(x => x.Key == "CommonSecurityLog:cisco-asa-ftd");
        Assert.Equal((TableStatuses.Configured, true), (s.Status, s.MarkedConfigured));
        Assert.Equal(1, a.Summary.Connectors.Confirmed);
    }

    [Fact]
    public void Not_in_use_beats_the_mark_with_a_warning()
    {
        var applicability = Mark("OfficeActivity") with
        {
            Connectors = new() { ["Microsoft 365"] = new ConnectorDecision { State = ConnectorStates.NotInUse, DecidedAt = InventoryBuilder.CollectedAt } },
        };
        var a = Assess(OfficeActivityEmpty(), applicability);

        Assert.Equal(TableStatuses.NotApplicable, Table(a, "OfficeActivity").Status);
        Assert.Contains(a.Warnings, w => w == "Microsoft 365: Marked not in use, but you marked ingestion as configured for OfficeActivity.");
    }

    [Fact]
    public void A_mark_on_an_unknown_table_is_reported_and_ignored()
    {
        var a = Assess(OfficeActivityEmpty(), Mark("NoSuchTable_CL"));

        Assert.Contains(a.Warnings, w => w.Contains("marks 'NoSuchTable_CL' as configured") && w.Contains("not used"));
        Assert.Equal(0, a.Summary.StatusCounts.Configured);
    }

    [Fact]
    public void No_marks_give_the_same_assessment_as_before()
    {
        var empty = Assess(OfficeActivityEmpty(), Mark());
        var none = Assess(OfficeActivityEmpty());

        Assert.Equal(Serialize(none), Serialize(empty with { Inputs = empty.Inputs with { ApplicabilityUpdatedAt = null } }));
    }

    [Fact]
    public void The_validator_checks_keys_sources_and_notes()
    {
        var ok = Mark("OfficeActivity", "ContosoApp_CL", "CommonSecurityLog:fortigate");
        Assert.Empty(ApplicabilityValidator.Validate(ok, "t", TestBaseline.Snapshot));

        var bad = ok with
        {
            ConfiguredTables = new()
            {
                ["Office Activity"] = new ConfiguredMark { DecidedAt = At },
                ["CommonSecurityLog:no-such-source"] = new ConfiguredMark { DecidedAt = At },
                ["SigninLogs"] = new ConfiguredMark { Note = new string('x', 501), DecidedAt = At },
            },
        };
        var errors = ApplicabilityValidator.Validate(bad, "t", TestBaseline.Snapshot);
        Assert.Contains(errors, e => e.Contains("'Office Activity' is not a table name"));
        Assert.Contains(errors, e => e.Contains("'CommonSecurityLog:no-such-source' is not a source of CommonSecurityLog"));
        Assert.Contains(errors, e => e.Contains("SigninLogs: the note can be at most 500 characters"));
    }
}
