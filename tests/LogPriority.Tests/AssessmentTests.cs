using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>
/// The assessment engine (lsp-assessment §9): one test per rule on small hand-built inventories, the
/// determinism property, and the golden file of the demo tenant. No live calls: the inputs are files.
/// </summary>
public sealed class AssessmentTests
{
    private static readonly DateTime AssessedAt = new(2026, 11, 16, 7, 0, 0, DateTimeKind.Utc);
    private static readonly ResourceDependenceFile Resources =
        ResourceDependenceLoader.Load(Path.Combine(TestPaths.BaselineExtensions, ResourceDependenceLoader.FileName));

    private static AssessmentDocument Assess(InventoryDocument inventory, ApplicabilityDocument? applicability = null, string layer = BaselineLayers.Recommended,
        DateTime? assessedAt = null) =>
        AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources, inventory, applicability,
            new TenantDefaults { BaselineLayer = layer }, assessedAt ?? AssessedAt));

    private static ApplicabilityDocument Decide(params (string Connector, string State)[] decisions) => new()
    {
        Alias = "t",
        UpdatedAt = InventoryBuilder.CollectedAt,
        Connectors = decisions.ToDictionary(d => d.Connector, d => new ConnectorDecision { State = d.State, DecidedAt = InventoryBuilder.CollectedAt }),
    };

    private static AssessedTable Table(AssessmentDocument a, string name) => a.Tables.Single(t => t.Name == name);
    private static AssessedConnector Connector(AssessmentDocument a, string name) => a.Connectors.Single(c => c.Name == name);

    // ------------------------------------------------------------------ §3 statuses

    [Fact]
    public void A_normal_table_is_active_with_recent_data_and_stale_without()
    {
        var a = Assess(new InventoryBuilder()
            .Usage("SigninLogs", lastSeenDaysAgo: 2)
            .Usage("AuditLogs", lastSeenDaysAgo: 2)
            .Usage("OfficeActivity", lastSeenDaysAgo: 10, recentGb: 0)
            .Build());

        Assert.Equal(TableStatuses.Active, Table(a, "SigninLogs").Status);
        Assert.Equal(TableStatuses.Stale, Table(a, "OfficeActivity").Status);
        var fix = Assert.Single(a.Recommendations, r => r.Kind == RecommendationKinds.Fix);
        Assert.Equal(("Microsoft 365", "OfficeActivity"), (fix.Connector, fix.Tables.Single()));
        Assert.Contains("Last data 2026-11-06 05:00 UTC", fix.Action);
        // Stale still counts as covered, and is flagged.
        Assert.Equal((3, 1), (a.Summary.Layers.Minimum.Covered, a.Summary.Layers.Minimum.Stale));
    }

    [Fact]
    public void A_low_cadence_table_is_active_with_data_anywhere_in_the_window()
    {
        // AADRiskyUsers: volumeClass low, driver alert. AzureActivity: driver admin-action.
        var a = Assess(new InventoryBuilder()
            .Usage("AADRiskyUsers", lastSeenDaysAgo: 25, recentGb: 0)
            .Usage("AzureActivity", lastSeenDaysAgo: 20, recentGb: 0)
            .Build());

        Assert.Equal(TableStatuses.Active, Table(a, "AADRiskyUsers").Status);
        Assert.Equal(TableStatuses.Active, Table(a, "AzureActivity").Status);
        // The baseline's volume is carried into the assessment for the Tables view.
        Assert.Equal(("low", "alert"), (Table(a, "AADRiskyUsers").VolumeClass, Table(a, "AADRiskyUsers").VolumeDriver));
        Assert.True(AssessmentEngine.IsLowCadence("low", "activity"));
        Assert.True(AssessmentEngine.IsLowCadence("high", "snapshot"));
        Assert.False(AssessmentEngine.IsLowCadence("high", "sign-in"));
    }

    [Fact]
    public void Every_attack_component_is_listed_with_its_state_and_tables()
    {
        // SigninLogs active; AuditLogs (Minimum, expected) not collected; container tables belong to no expected connector.
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Build());
        var attack = a.Summary.Attack;
        var byName = attack.Components.ToDictionary(c => c.Component);

        Assert.Equal(attack.Total, attack.Components.Count);
        Assert.Equal(attack.Components.Select(c => c.Component).Order(StringComparer.Ordinal), attack.Components.Select(c => c.Component));
        // The list agrees with the figures next to it.
        Assert.Equal(attack.Covered, attack.Components.Count(c => c.Status == AttackStates.Covered));
        Assert.Equal(attack.Uncovered.Select(u => u.Component), attack.Components.Where(c => c.Status == AttackStates.NotCovered).Select(c => c.Component));

        var auth = byName["User Account: Authentication"];
        Assert.Equal((AttackStates.Covered, "User Account"), (auth.Status, auth.DataSource));
        Assert.Contains("SigninLogs", auth.CoveredBy);
        Assert.Empty(auth.Candidates);

        var modification = byName["User Account: User Account Modification"];
        Assert.Equal(AttackStates.NotCovered, modification.Status);
        Assert.Contains("AuditLogs", modification.Missing);

        var container = byName["Container: Container Creation"];
        Assert.Equal(AttackStates.NotApplicable, container.Status);
        Assert.Empty(container.CoveredBy.Concat(container.Missing).Concat(container.NotMeasured));
        Assert.InRange(container.Candidates.Count, 1, 5);
        Assert.True(container.CatalogTables >= container.Candidates.Count);
    }

    [Fact]
    public void Not_measured_is_never_counted_as_a_gap()
    {
        var a = Assess(new InventoryBuilder()
                .NotMeasured("StorageBlobLogs", "Basic", "Not measured: Basic plan, not probed")
                .Build(),
            Decide(("Azure Storage Account", ConnectorStates.InUse)));

        var table = Table(a, "StorageBlobLogs");
        Assert.Equal((TableStatuses.NotMeasured, "Not measured: Basic plan, not probed"), (table.Status, table.StatusReason));
        var layer = a.Summary.Layers.Recommended;
        Assert.Equal(1, layer.NotMeasured);
        Assert.Equal(layer.Covered + layer.NotCollected, layer.Applicable);
        Assert.DoesNotContain(a.Recommendations, r => r.Tables.Contains("StorageBlobLogs"));
        var domain = a.Summary.Domains.Single(d => d.Id == "data-security");
        Assert.Equal(1, domain.NotMeasured);
        Assert.Equal(domain.Covered + domain.NotCollected, domain.Applicable);
        Assert.DoesNotContain(a.Summary.Attack.Uncovered, c => c.Tables.Contains("StorageBlobLogs"));
    }

    [Fact]
    public void A_table_missing_from_a_read_workspace_is_not_collected_and_one_never_read_is_not_measured()
    {
        var read = Assess(new InventoryBuilder().Usage("Heartbeat").Build());
        var unread = Assess(new InventoryBuilder().WorkspaceNotRead().Build());

        Assert.Equal(TableStatuses.NotCollected, Table(read, "SigninLogs").Status);
        Assert.Equal(TableStatuses.NotMeasured, Table(unread, "SigninLogs").Status);
        Assert.Equal(0, unread.Summary.Layers.Minimum.Applicable);
    }

    [Fact]
    public void An_xdr_table_with_zero_rows_is_not_collected_with_the_licensing_note()
    {
        var a = Assess(new InventoryBuilder().Hunting("IdentityLogonEvents", 0).Hunting("DeviceProcessEvents", 1000).Build(),
            Decide(("Microsoft Defender for Identity", ConnectorStates.InUse)));

        var table = Table(a, "IdentityLogonEvents");
        Assert.Equal(TableStatuses.NotCollected, table.Status);
        Assert.Contains("not deployed or licensed", table.StatusReason);
        Assert.True(table.XdrNative);
        // In use by the user's decision, so the missing tables are real gaps.
        var onboard = Assert.Single(a.Recommendations, r => r.Connector == "Microsoft Defender for Identity");
        Assert.Equal(RecommendationKinds.Onboard, onboard.Kind);
        // Hunting was read: a Defender XDR table that is not in the schema at all is not collected either.
        Assert.Equal(TableStatuses.NotCollected, Table(a, "IdentityQueryEvents").Status);
    }

    [Fact]
    public void A_platform_table_without_data_is_never_missing_coverage()
    {
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Build());

        var incident = Table(a, "SecurityIncident");
        Assert.True(incident.Platform);
        Assert.Equal(TableStatuses.NotCollected, incident.Status);
        Assert.Contains("never counted as missing coverage", incident.StatusReason);
        Assert.Equal(1, a.Summary.Layers.Minimum.NotApplicable);
        Assert.DoesNotContain(a.Recommendations, r => r.Tables.Contains("SecurityIncident"));
    }

    // ------------------------------------------------------------------ §2 applicability

    [Fact]
    public void Applicability_comes_from_detection_the_layer_resources_or_nothing()
    {
        var a = Assess(new InventoryBuilder().Usage("AWSCloudTrail").Build());

        Assert.Equal((ApplicabilityStates.InUse, ApplicabilitySources.Detected), (Connector(a, "Amazon Web Services S3").Applicability, Connector(a, "Amazon Web Services S3").By));
        Assert.Equal((ApplicabilityStates.Expected, ApplicabilitySources.Layer), (Connector(a, "Microsoft Entra ID").Applicability, Connector(a, "Microsoft Entra ID").By));
        var firewall = Connector(a, "Azure Firewall");
        Assert.Equal((ApplicabilityStates.NeedsConfirmation, ApplicabilitySources.Layer), (firewall.Applicability, firewall.By));
        Assert.Equal(new[] { "microsoft.network/azurefirewalls" }, firewall.ResourceTypes);
        // The resource entry for the AzureDiagnostics table applies to its connector.
        Assert.Equal(ApplicabilityStates.NeedsConfirmation, Connector(a, "Azure Diagnostic Settings (legacy Azure Diagnostics mode)").Applicability);
        Assert.Equal((ApplicabilityStates.Unknown, null), (Connector(a, "Okta Single Sign-On (via CCF)").Applicability, Connector(a, "Okta Single Sign-On (via CCF)").By));
        Assert.Contains(a.Questions, q => q.Connector == "Azure Firewall" && q.Kind == QuestionKinds.Resource);
        // Minimum layer: Graph Activity Logs is no longer expected.
        var minimum = Assess(new InventoryBuilder().Usage("Heartbeat").Build(), layer: BaselineLayers.Minimum);
        Assert.Equal(ApplicabilityStates.Unknown, Connector(minimum, "Microsoft Graph Activity Logs").Applicability);
        Assert.Equal(BaselineLayers.Minimum, minimum.Inputs.Layer);
    }

    [Fact]
    public void A_user_decision_beats_detection_and_not_in_use_with_data_warns()
    {
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Usage("AuditLogs").Build(),
            Decide(("Microsoft Entra ID", ConnectorStates.NotInUse)));

        var entra = Connector(a, "Microsoft Entra ID");
        Assert.Equal((ApplicabilityStates.NotInUse, ApplicabilitySources.User), (entra.Applicability, entra.By));
        Assert.Contains("receive data", entra.Warning);
        Assert.Contains(a.Warnings, w => w.StartsWith("Microsoft Entra ID: Marked not in use, but its tables receive data: AuditLogs and SigninLogs", StringComparison.Ordinal));
        Assert.Equal(TableStatuses.NotApplicable, Table(a, "SigninLogs").Status);
        Assert.DoesNotContain(a.Recommendations, r => r.Connector == "Microsoft Entra ID");
        Assert.Equal(3, a.Summary.Layers.Minimum.NotApplicable); // SigninLogs, AuditLogs, and SecurityIncident without data
    }

    [Fact]
    public void A_user_in_use_decision_on_a_connector_without_data_makes_its_tables_gaps()
    {
        var a = Assess(new InventoryBuilder().Usage("Heartbeat").Build(), Decide(("Amazon Web Services S3", ConnectorStates.InUse)));

        Assert.Equal((ApplicabilityStates.InUse, ApplicabilitySources.User), (Connector(a, "Amazon Web Services S3").Applicability, Connector(a, "Amazon Web Services S3").By));
        Assert.Contains(a.Recommendations, r => r.Kind == RecommendationKinds.Onboard && r.Connector == "Amazon Web Services S3" && r.Tables.Contains("AWSCloudTrail"));
    }

    [Fact]
    public void Decisions_on_unknown_connectors_are_reported_and_ignored()
    {
        var a = Assess(new InventoryBuilder().Usage("Heartbeat").Build(), Decide(("Contoso Nothing", ConnectorStates.InUse)));

        Assert.Contains(a.Warnings, w => w.Contains("'Contoso Nothing'", StringComparison.Ordinal));
        Assert.DoesNotContain(a.Connectors, c => c.Name == "Contoso Nothing");
    }

    // ------------------------------------------------------------------ §4 alignment

    [Theory]
    [InlineData(-1, -1, 30, 30)]
    [InlineData(-1, 90, 30, 90)]
    [InlineData(365, 90, 30, 365)]
    [InlineData(null, null, 60, 60)]
    [InlineData(null, -1, null, null)]
    public void Retention_resolves_through_the_minus_one_chain(int? total, int? retention, int? workspace, int? expected) =>
        Assert.Equal(expected, AssessmentEngine.EffectiveRetention(total, retention, workspace));

    [Fact]
    public void A_retention_gap_uses_the_workspace_retention_when_the_table_inherits_it()
    {
        var a = Assess(new InventoryBuilder(workspaceRetention: 30).Usage("SigninLogs", retention: -1, total: -1).Build());

        var signin = Table(a, "SigninLogs");
        Assert.Equal(30, signin.EffectiveRetentionDays);
        Assert.Contains(Findings.RetentionGap, signin.Findings);
        var rec = Assert.Single(a.Recommendations, r => r.Kind == RecommendationKinds.Retention);
        Assert.Equal("Raise total retention of SigninLogs from 30 to 365 days.", rec.Action);
    }

    [Fact]
    public void An_xdr_table_kept_only_in_advanced_hunting_has_an_xdr_retention_gap()
    {
        var a = Assess(new InventoryBuilder().Hunting("DeviceProcessEvents", 1000).Hunting("DeviceEvents", 1000).Build());

        var table = Table(a, "DeviceProcessEvents");
        Assert.Equal((TableTiers.XdrDefault, 30), (table.Tier, table.EffectiveRetentionDays));
        Assert.Equal(new[] { Findings.XdrRetentionGap }, table.Findings);
        // One "stream to Sentinel" per connector and target tier.
        var rec = Assert.Single(a.Recommendations, r => r.Kind == RecommendationKinds.Retention);
        Assert.Equal(new[] { "DeviceEvents", "DeviceProcessEvents" }, rec.Tables);
        Assert.StartsWith("Stream DeviceEvents and DeviceProcessEvents to Sentinel (analytics tier)", rec.Action);
    }

    [Fact]
    public void An_xdr_table_streamed_with_enough_retention_has_no_gap()
    {
        var a = Assess(new InventoryBuilder().Usage("DeviceProcessEvents", retention: 90, total: 365).Hunting("DeviceProcessEvents", 1000, streamed: true).Build());

        var table = Table(a, "DeviceProcessEvents");
        Assert.Equal((TableTiers.Analytics, 365), (table.Tier, table.EffectiveRetentionDays));
        Assert.Empty(table.Findings);
        Assert.Equal(new[] { "law-test" }, table.Workspaces);
    }

    [Fact]
    public void An_xdr_table_defined_in_the_workspace_but_not_streamed_names_no_workspace()
    {
        // VERIFY 3 (lab tenant): the ARM tables list defines every Defender XDR table in a Sentinel
        // workspace, streamed or not; the empty definition must not read as "streamed to law-test".
        var a = Assess(new InventoryBuilder().Defined("DeviceProcessEvents").Hunting("DeviceProcessEvents", 1000).Build());

        var table = Table(a, "DeviceProcessEvents");
        Assert.Equal((TableStatuses.Active, TableTiers.XdrDefault, 30), (table.Status, table.Tier, table.EffectiveRetentionDays));
        Assert.Equal(new[] { Findings.XdrRetentionGap }, table.Findings);
        Assert.Empty(table.Workspaces);
    }

    [Fact]
    public void A_detection_gap_is_an_analytics_table_on_basic_or_the_data_lake()
    {
        var a = Assess(new InventoryBuilder().Usage("SigninLogs", plan: "Basic", total: 365).Usage("SecurityEvent", plan: "Auxiliary", total: 365).Build());

        Assert.Equal(new[] { Findings.DetectionGap }, Table(a, "SigninLogs").Findings);
        Assert.Equal(new[] { Findings.DetectionGap }, Table(a, "SecurityEvent").Findings);
        var signin = a.Recommendations.Single(r => r.Kind == RecommendationKinds.TierDetectionGap && r.Tables.SequenceEqual(new[] { "SigninLogs" }));
        Assert.Equal("P1", signin.Priority);
        Assert.Equal("Move SigninLogs from Basic to the analytics tier: the baseline expects near-real-time detection (T1).", signin.Action);
        var lake = a.Recommendations.Single(r => r.Kind == RecommendationKinds.TierDetectionGap && r.Tables.SequenceEqual(new[] { "SecurityEvent" }));
        Assert.StartsWith("Move SecurityEvent from data lake to the analytics tier", lake.Action);
        // A Minimum-layer table ranks above the same gap outside the layers.
        Assert.True(signin.Score > lake.Score);
    }

    [Fact]
    public void A_legacy_table_in_use_gets_a_migrate_recommendation_and_without_data_is_not_reported()
    {
        var a = Assess(new InventoryBuilder().Usage("ThreatIntelligenceIndicator").Build());

        Assert.Contains(Findings.LegacyInUse, Table(a, "ThreatIntelligenceIndicator").Findings);
        var migrate = Assert.Single(a.Recommendations, r => r.Kind == RecommendationKinds.Migrate);
        Assert.Equal("ThreatIntelligenceIndicator is deprecated; move to ThreatIntelIndicators and ThreatIntelObjects.", migrate.Action);
        Assert.DoesNotContain(a.Tables, t => t.Name == "DnsEvents"); // legacy, no data
    }

    [Theory]
    [InlineData(9.9, false)]
    [InlineData(10.0, true)]
    public void A_cost_candidate_needs_the_threshold_and_lake_support(double billableGb, bool expected)
    {
        // MicrosoftGraphActivityLogs: recommended data lake (T3), on the auxiliary-plan list.
        var a = Assess(new InventoryBuilder().Usage("MicrosoftGraphActivityLogs", gb: billableGb, total: 365).Build());

        Assert.Equal(expected, Table(a, "MicrosoftGraphActivityLogs").Findings.Contains(Findings.CostCandidate));
        Assert.Equal(expected ? 1 : 0, a.CostCandidates.Count);
        Assert.DoesNotContain(a.Recommendations, r => r.Tables.Contains("MicrosoftGraphActivityLogs") && r.Kind != RecommendationKinds.Retention);
    }

    [Fact]
    public void A_table_without_lake_support_is_never_a_cost_candidate()
    {
        // AzureActivity has no Auxiliary support; an override recommending the data lake does not change that.
        var applicability = Decide() with
        {
            CustomClassifications = [Custom("AzureActivity", "Azure Activity Log", tier: "datalake", category: "Cloud Control Plane")],
        };
        var a = Assess(new InventoryBuilder().Usage("AzureActivity", gb: 500, total: 365).Build(), applicability);

        Assert.True(Table(a, "AzureActivity").Overridden);
        Assert.Empty(a.CostCandidates);
    }

    // ------------------------------------------------------------------ §1 effective catalog

    private static JsonElement Custom(string table, string connector, string classification = "primary", string? valueRule = "C5",
        string tier = "analytics", string category = "Application Logs", int retention = 180) =>
        JsonSerializer.SerializeToElement(new Dictionary<string, object?>
        {
            ["tableName"] = table, ["connector"] = connector, ["classification"] = classification, ["valueRule"] = valueRule,
            ["category"] = category, ["description"] = "test record", ["keywords"] = new[] { "test" }, ["mitreSources"] = Array.Empty<string>(),
            ["recommendedTier"] = tier, ["isFree"] = false, ["recommendedRetentionDays"] = retention,
        });

    [Fact]
    public void Custom_classifications_override_and_add_tables()
    {
        var applicability = Decide() with
        {
            CustomClassifications =
            [
                Custom("azuremetrics", "Azure Monitor", category: "Infrastructure Diagnostics"),
                Custom("MyApp_CL", "Custom Logs (DCR)", valueRule: "C3", retention: 365),
            ],
        };
        var a = Assess(new InventoryBuilder().Usage("AzureMetrics").Usage("MyApp_CL", total: 90).Build(), applicability);

        var metrics = Table(a, "AzureMetrics");
        Assert.Equal(("primary", "C5", "Azure Monitor", true), (metrics.Classification, metrics.ValueRule, metrics.Connector, metrics.Overridden));
        var added = Table(a, "MyApp_CL");
        Assert.Equal(("Custom Logs (DCR)", true, TableStatuses.Active, "applications-workloads"), (added.Connector, added.Overridden, added.Status, added.DomainId));
        Assert.Contains(Findings.RetentionGap, added.Findings);
        Assert.Empty(a.Unclassified);
        Assert.Equal(ApplicabilityStates.InUse, Connector(a, "Custom Logs (DCR)").Applicability);
        // Without the record the same table is unclassified.
        Assert.Equal("MyApp_CL", Assert.Single(Assess(new InventoryBuilder().Usage("MyApp_CL").Build()).Unclassified).Name);
    }

    [Fact]
    public void An_invalid_custom_classification_is_reported_and_not_used()
    {
        var applicability = Decide() with { CustomClassifications = [Custom("Bad_CL", "X", classification: "primary", valueRule: "C9")] };

        var a = Assess(new InventoryBuilder().Usage("Bad_CL").Build(), applicability);

        Assert.Contains(a.Warnings, w => w.Contains("customClassifications[0]", StringComparison.Ordinal) && w.Contains("C1–C8", StringComparison.Ordinal));
        Assert.Equal("Bad_CL", Assert.Single(a.Unclassified).Name);
    }

    [Fact]
    public void Custom_classification_parser_checks_the_upstream_enums()
    {
        var snapshot = TestBaseline.Snapshot;
        var good = CustomClassifications.Parse(Custom("MyApp_CL", "Custom Logs (DCR)"), snapshot);
        var bad = CustomClassifications.Parse(JsonSerializer.SerializeToElement(new Dictionary<string, object?>
        {
            ["tableName"] = "x y", ["connector"] = "C", ["classification"] = "tertiary", ["category"] = "Nope",
            ["description"] = "d", ["recommendedTier"] = "cold", ["recommendedRetentionDays"] = 30, ["volumeClass"] = "huge", ["colour"] = "red",
        }), snapshot);

        Assert.NotNull(good.Record);
        Assert.Empty(good.Errors);
        Assert.Null(bad.Record);
        foreach (var expected in new[] { "unknown property 'colour'", "tableName", "classification must be", "category must be", "recommendedTier must be", "90, 180 or 365", "volumeClass must be" })
            Assert.Contains(bad.Errors, e => e.Contains(expected, StringComparison.Ordinal));
        // The baseline's own example file is accepted as-is.
        var example = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(TestPaths.Baseline, "data", "custom-classifications-example.json"))).RootElement;
        Assert.All(example.EnumerateArray(), e => Assert.Empty(CustomClassifications.Parse(e, snapshot).Errors));
    }

    // ------------------------------------------------------------------ §5 coverage

    [Fact]
    public void A_domain_without_applicable_tables_has_no_percentage()
    {
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Build());

        var ti = a.Summary.Domains.Single(d => d.Id == "threat-intelligence");
        Assert.Equal((0, 0, (double?)null), (ti.Covered, ti.Applicable, ti.Percent));
        var identity = a.Summary.Domains.Single(d => d.Id == "identity");
        Assert.True(identity.Applicable > 0);
        Assert.Equal(Math.Round(100.0 * identity.Covered / identity.Applicable, 1), identity.Percent);
    }

    [Fact]
    public void A_percentage_is_never_emitted_without_its_counts()
    {
        var json = JsonSerializer.SerializeToElement(DemoAssessment(), Json.Options);
        var checkedObjects = 0;

        void Walk(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                if (element.TryGetProperty("percent", out _))
                {
                    checkedObjects++;
                    Assert.True(element.TryGetProperty("covered", out _) && element.TryGetProperty("applicable", out _), element.GetRawText());
                }
                if (element.TryGetProperty("coveredWeight", out _))
                    Assert.True(element.TryGetProperty("applicableWeight", out _) && element.TryGetProperty("value", out _));
                foreach (var property in element.EnumerateObject())
                    Walk(property.Value);
            }
            else if (element.ValueKind == JsonValueKind.Array)
                foreach (var item in element.EnumerateArray())
                    Walk(item);
        }

        Walk(json);
        Assert.Equal(3 + 10 + 8 + 1, checkedObjects); // layers, domains, value rules, ATT&CK
    }

    [Fact]
    public void The_coverage_index_weighs_covered_tables_by_value_rule()
    {
        // SigninLogs C2 (30) covered; Entra ID's other primary tables and the Minimum layer's expected ones are not.
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Build());

        var index = a.Summary.Index;
        Assert.Equal(30, index.CoveredWeight);
        Assert.Equal(Math.Round(30.0 / index.ApplicableWeight, 2), index.Value);
    }

    // ------------------------------------------------------------------ §6 recommendations

    [Fact]
    public void Recommendation_ids_are_the_first_16_hex_of_sha256_over_kind_connector_and_sorted_tables()
    {
        var expected = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("onboard|Microsoft Entra ID|AADProvisioningLogs,AuditLogs")))[..16];

        Assert.Equal(expected, RecommendationIds.Of("onboard", "Microsoft Entra ID", ["AuditLogs", "AADProvisioningLogs"]));
        Assert.Equal(expected, RecommendationIds.Of("onboard", "Microsoft Entra ID", ["AADProvisioningLogs", "AuditLogs"]));
        // Stable across runs: the demo's dismissal still matches.
        var demo = DemoAssessment();
        var dismissed = Assert.Single(demo.Recommendations, r => r.Dismissed is not null);
        Assert.Equal(("fe1b2d22e7e5a0fa", "retention", "AzureActivity"), (dismissed.Id, dismissed.Kind, dismissed.Tables.Single()));
    }

    [Fact]
    public void Recommendations_are_ordered_by_score_then_value_rule_layer_and_connector()
    {
        var recs = DemoAssessment().Recommendations;
        static int Layer(string? l) => l is null ? 9 : BaselineLayers.All.ToList().IndexOf(l);

        for (var i = 1; i < recs.Count; i++)
        {
            var (a, b) = (recs[i - 1], recs[i]);
            var order = b.Score.CompareTo(a.Score);
            if (order == 0) order = ValueRules.Order(a.ValueRule).CompareTo(ValueRules.Order(b.ValueRule));
            if (order == 0) order = Layer(a.Layer).CompareTo(Layer(b.Layer));
            if (order == 0) order = string.CompareOrdinal(a.Connector, b.Connector);
            if (order == 0) order = string.CompareOrdinal(a.Kind, b.Kind);
            Assert.True(order <= 0, $"{a.Id} ({a.Score} {a.ValueRule} {a.Connector}) before {b.Id} ({b.Score} {b.ValueRule} {b.Connector})");
        }
        // The demo has ties, so the tie-breaks are exercised.
        Assert.Contains(recs.GroupBy(r => r.Score), g => g.Count() > 2);
    }

    [Fact]
    public void Tied_scores_go_to_the_more_valuable_rule_then_the_connector_name()
    {
        // Two stale sources with the same factors (C3, cloud domain, one ATT&CK component, no layer) → by connector name.
        var a = Assess(new InventoryBuilder()
            .Usage("OCI_LogsV2_CL", lastSeenDaysAgo: 12, recentGb: 0)
            .Usage("GCPAuditLogs", lastSeenDaysAgo: 12, recentGb: 0)
            .Build());

        var fixes = a.Recommendations.Where(r => r.Kind == RecommendationKinds.Fix).ToList();
        Assert.Equal(2, fixes.Count);
        Assert.Equal(fixes[0].Score, fixes[1].Score);
        Assert.Equal(new[] { "Google Cloud Platform", "Oracle Cloud Infrastructure" }, fixes.Select(f => f.Connector));
    }

    [Fact]
    public void Every_score_is_the_sum_of_its_factors_and_the_bucket_follows_the_weights()
    {
        foreach (var rec in DemoAssessment().Recommendations)
        {
            Assert.Equal(rec.Score, rec.Factors.Sum(f => f.Points));
            Assert.Equal(PriorityWeights.Bucket(rec.Score), rec.Priority);
            Assert.DoesNotContain(rec.Factors, f => f.Points == 0);
            Assert.StartsWith("Value ", rec.Factors[0].Label);
        }
        Assert.Equal("P1", PriorityWeights.Bucket(70));
        Assert.Equal("P2", PriorityWeights.Bucket(69));
        Assert.Equal("P2", PriorityWeights.Bucket(45));
        Assert.Equal("P3", PriorityWeights.Bucket(44));
    }

    [Fact]
    public void Dismissed_recommendations_are_kept_flagged_and_left_out_of_the_counts()
    {
        var demo = DemoAssessment();

        var dismissed = Assert.Single(demo.Recommendations, r => r.Dismissed is not null);
        Assert.StartsWith("Accepted: Azure Activity", dismissed.Dismissed!.Reason);
        var counts = demo.Summary.Recommendations;
        Assert.Equal(1, counts.Dismissed);
        Assert.Equal(demo.Recommendations.Count - 1, counts.P1 + counts.P2 + counts.P3);
    }

    [Fact]
    public void A_dismissal_that_matches_nothing_is_reported()
    {
        var applicability = Decide() with { Dismissed = [new Dismissal { Id = "0123456789abcdef", Reason = "old", At = InventoryBuilder.CollectedAt }] };

        var a = Assess(new InventoryBuilder().Usage("Heartbeat").Build(), applicability);

        Assert.Contains(a.Warnings, w => w.Contains("0123456789abcdef", StringComparison.Ordinal));
    }

    [Fact]
    public void Cost_candidates_are_never_ranked_with_security_recommendations()
    {
        var demo = DemoAssessment();

        Assert.Equal(new[] { "MicrosoftGraphActivityLogs", "AADServicePrincipalSignInLogs" }, demo.CostCandidates.Select(c => c.Table));
        Assert.True(demo.CostCandidates[0].BillableGb >= demo.CostCandidates[1].BillableGb);
        Assert.DoesNotContain(demo.Recommendations, r => r.Action.Contains("data lake tier: ", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ shared tables and questions

    [Fact]
    public void Shared_sources_detect_their_connector_and_unmatched_vendors_raise_a_question()
    {
        var demo = DemoAssessment();

        Assert.Equal(ApplicabilityStates.InUse, Connector(demo, "Linux authentication (Syslog via AMA)").Applicability);
        var fortigate = demo.SharedSources.Single(s => s.Key == "CommonSecurityLog:fortigate");
        Assert.Equal((TableStatuses.Active, 48_200_000L), (fortigate.Status, fortigate.Rows));
        var question = Assert.Single(demo.Questions, q => q.Kind == QuestionKinds.UnmatchedRows);
        Assert.Equal("Darktrace ActiveAI Security Platform (CCF)", question.Connector);
        Assert.Contains("\"Darktrace\"", question.Reason);
        // The legacy Darktrace connector has no current tables: not asked.
        Assert.DoesNotContain(demo.Questions, q => q.Connector == "Darktrace REST API (legacy)");
    }

    // ------------------------------------------------------------------ §7 ApplicabilityValidator

    [Fact]
    public void The_demo_applicability_is_valid_against_the_baseline()
    {
        var demo = new JsonStore(TestPaths.Samples).Read<ApplicabilityDocument>("contoso-demo", Documents.Applicability);

        Assert.Empty(ApplicabilityValidator.Validate(demo, "contoso-demo", TestBaseline.Snapshot));
    }

    [Fact]
    public void The_validator_checks_connector_names_against_the_effective_catalog()
    {
        var document = Decide(("Microsoft Entra ID", ConnectorStates.InUse), ("Fortinet FortiGate (CEF via AMA)", ConnectorStates.InUse),
            ("Custom Logs (DCR)", ConnectorStates.InUse), ("Nobody's Firewall", ConnectorStates.NotInUse)) with
        {
            Alias = "t",
            CustomClassifications = [Custom("MyApp_CL", "Custom Logs (DCR)")],
        };

        var errors = ApplicabilityValidator.Validate(document, "t", TestBaseline.Snapshot);

        // Baseline connectors, shared-source connectors and custom-classification connectors are known.
        var error = Assert.Single(errors);
        Assert.Contains("'Nobody's Firewall'", error);
        // Without a baseline only the structure is checked.
        Assert.Empty(ApplicabilityValidator.Validate(document, "t"));
    }

    [Fact]
    public void The_validator_refuses_bad_custom_classifications_and_duplicates()
    {
        var document = Decide() with
        {
            CustomClassifications =
            [
                Custom("MyApp_CL", "Custom Logs (DCR)"),
                Custom("myapp_cl", "Custom Logs (DCR)"),
                Custom("Other_CL", "Custom Logs (DCR)", tier: "cold"),
            ],
        };

        var errors = ApplicabilityValidator.Validate(document, "t", TestBaseline.Snapshot);

        Assert.Contains(errors, e => e.Contains("customClassifications[1]: myapp_cl is classified twice", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.StartsWith("customClassifications[2]: Other_CL: recommendedTier must be", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ determinism, golden and the demo

    [Fact]
    public void Assessing_the_same_inputs_twice_gives_the_same_bytes_except_assessedAt()
    {
        var first = Serialize(DemoAssessment());
        var second = Serialize(DemoAssessment());
        var later = Serialize(DemoAssessment(AssessedAt.AddHours(5)));

        Assert.Equal(first, second);
        var differing = first.Split('\n').Zip(later.Split('\n')).Where(p => p.First != p.Second).ToList();
        Assert.Single(differing);
        Assert.Contains("\"assessedAt\"", differing[0].First);
    }

    /// <summary>
    /// The demo inventory and applicability with the vendored baseline must give exactly the committed
    /// golden file: any change in the logic, the weights or the baseline shows up as a diff. After a
    /// deliberate change, run the tests once with LOGPRIORITY_UPDATE_GOLDEN=1 and review the diff.
    /// </summary>
    [Fact]
    public void The_demo_tenant_matches_the_golden_file()
    {
        var path = Path.Combine(TestPaths.RepoRoot, "tests", "Fixtures", "assessment.golden.json");
        var actual = Serialize(DemoAssessment());
        if (Environment.GetEnvironmentVariable("LOGPRIORITY_UPDATE_GOLDEN") == "1")
            File.WriteAllText(path, actual);

        Assert.True(File.Exists(path), "tests/Fixtures/assessment.golden.json is missing: run with LOGPRIORITY_UPDATE_GOLDEN=1");
        AssertSameText(File.ReadAllText(path), actual, path);
    }

    /// <summary>samples/contoso-demo/assessment.json is generated by `logpriority assess`; regenerating it must give the same file.</summary>
    [Fact]
    public void The_demo_assessment_is_what_the_engine_writes()
    {
        var path = Path.Combine(TestPaths.Samples, "contoso-demo", "assessment.json");
        var committed = JsonStore.ReadFile<AssessmentDocument>(path);

        var regenerated = Serialize(DemoAssessment(committed.AssessedAt));

        AssertSameText(File.ReadAllText(path), regenerated,
            $"{path} (regenerate with: logpriority assess --tenant contoso-demo --data samples)");
    }

    private static AssessmentDocument DemoAssessment(DateTime? assessedAt = null)
    {
        var store = new JsonStore(TestPaths.Samples);
        var tenant = store.Read<TenantDocument>("contoso-demo", Documents.Tenant);
        return AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources,
            store.Read<InventoryDocument>("contoso-demo", Documents.Inventory),
            store.Read<ApplicabilityDocument>("contoso-demo", Documents.Applicability),
            tenant.Defaults ?? new TenantDefaults(), assessedAt ?? AssessedAt,
            Attack: Core.Attack.AttackCatalogLoader.TryLoadFor(TestPaths.Baseline)));
    }

    private static string Serialize(AssessmentDocument document) =>
        Encoding.UTF8.GetString(JsonSerializer.SerializeToUtf8Bytes(document, Json.Options));

    /// <summary>Line endings aside (a Windows checkout may turn LF into CRLF), the texts must be equal; the message names the first difference.</summary>
    private static void AssertSameText(string expected, string actual, string what)
    {
        var e = expected.Replace("\r\n", "\n").TrimEnd('\n').Split('\n');
        var a = actual.Replace("\r\n", "\n").TrimEnd('\n').Split('\n');
        for (var i = 0; i < Math.Min(e.Length, a.Length); i++)
            Assert.True(e[i] == a[i], $"{what} differs at line {i + 1}:\n  expected: {e[i].Trim()}\n  actual:   {a[i].Trim()}");
        Assert.True(e.Length == a.Length, $"{what}: {e.Length} lines expected, {a.Length} produced");
    }
}

/// <summary>A small inventory for one rule at a time: one workspace (law-test, 90 days), collected 2026-11-16 06:00 UTC.</summary>
internal sealed class InventoryBuilder(int workspaceRetention = 90)
{
    public static readonly DateTime CollectedAt = new(2026, 11, 16, 6, 0, 0, DateTimeKind.Utc);
    private const string Ws = "law-test";
    private readonly List<InventoryTable> _tables = new();
    private bool _workspaceRead = true;

    public InventoryBuilder Usage(string name, double gb = 1, int lastSeenDaysAgo = 0, double? recentGb = null, string plan = "Analytics",
        int? retention = 90, int? total = null, string workspace = Ws)
    {
        var last = CollectedAt.AddDays(-lastSeenDaysAgo).AddHours(-1);
        _tables.Add(new InventoryTable
        {
            Name = name, Origin = TableOrigins.Workspace, Workspace = workspace, Plan = plan,
            Tier = plan switch { "Basic" => TableTiers.Basic, "Auxiliary" => TableTiers.DataLake, _ => TableTiers.Analytics },
            RetentionInDays = retention, TotalRetentionInDays = total ?? retention,
            Activity = new TableActivity
            {
                Source = ActivitySources.Usage, Gb = gb, BillableGb = gb, RecentGb = recentGb ?? (lastSeenDaysAgo < 7 ? gb / 4 : 0),
                FirstSeen = CollectedAt.AddDays(-30), LastSeen = last, ActiveDays = 30 - lastSeenDaysAgo,
            },
        });
        return this;
    }

    /// <summary>A workspace table that is defined (ARM lists it) and was probed without rows.</summary>
    public InventoryBuilder Defined(string name, int? retention = 90)
    {
        _tables.Add(new InventoryTable
        {
            Name = name, Origin = TableOrigins.Workspace, Workspace = Ws, Plan = "Analytics", Tier = TableTiers.Analytics,
            RetentionInDays = retention, TotalRetentionInDays = retention,
            Activity = new TableActivity { Source = ActivitySources.Probe, Rows = 0 },
        });
        return this;
    }

    public InventoryBuilder NotMeasured(string name, string plan, string error)
    {
        _tables.Add(new InventoryTable
        {
            Name = name, Origin = TableOrigins.Workspace, Workspace = Ws, Plan = plan,
            Tier = plan == "Basic" ? TableTiers.Basic : TableTiers.DataLake, RetentionInDays = 30, TotalRetentionInDays = 90,
            Activity = new TableActivity { Error = error },
        });
        return this;
    }

    public InventoryBuilder Hunting(string name, long rows, bool streamed = false)
    {
        _tables.Add(new InventoryTable
        {
            Name = name, Origin = TableOrigins.Xdr, Tier = TableTiers.XdrDefault, TimeColumn = "Timestamp",
            StreamedTo = streamed ? [new StreamedTo { Workspace = Ws, Plan = "Analytics", Tier = TableTiers.Analytics }] : null,
            Activity = new TableActivity { Source = ActivitySources.Hunting, Rows = rows, LastSeen = rows > 0 ? CollectedAt.AddHours(-1) : null },
        });
        return this;
    }

    /// <summary>Stage 7: a log source count on the last added copy of <paramref name="name"/>.</summary>
    public InventoryBuilder Sources(string name, string dimension, long? seen, long? recent, string? error = null, int days = 30, int recentDays = 7)
    {
        var i = _tables.FindLastIndex(t => t.Name == name);
        var count = new SourceCount { Dimension = dimension, Seen = seen, Recent = recent, Days = days, RecentDays = recentDays, Error = error };
        _tables[i] = _tables[i] with { Sources = [.. _tables[i].Sources ?? [], count] };
        return this;
    }

    private readonly List<SharedSourceActivity> _shared = new();

    /// <summary>A source inside a shared table (stage 4) with its stage 7 counts.</summary>
    public InventoryBuilder Shared(string table, string sourceId, long rows, params (string Dimension, long Seen, long Recent)[] counts)
    {
        _shared.Add(new SharedSourceActivity
        {
            Table = table, Workspace = Ws, SourceId = sourceId, Rows = rows, Gb = 1, LastSeen = CollectedAt.AddHours(-1),
            Sources = counts.Length == 0 ? null : counts.Select(c => new SourceCount { Dimension = c.Dimension, Seen = c.Seen, Recent = c.Recent, Days = 30, RecentDays = 7 }).ToList(),
        });
        return this;
    }

    /// <summary>The workspace is selected, but its tables could not be read (stage 1 refused).</summary>
    public InventoryBuilder WorkspaceNotRead()
    {
        _workspaceRead = false;
        return this;
    }

    public InventoryDocument Build()
    {
        var tables = _tables.ToList();
        // A read workspace always lists tables; keep it "read" even when the test names none.
        if (_workspaceRead && tables.All(t => t.Origin != TableOrigins.Workspace))
            tables.Add(new InventoryTable { Name = "Heartbeat", Origin = TableOrigins.Workspace, Workspace = Ws, Plan = "Analytics", Tier = TableTiers.Analytics, Activity = new TableActivity { Source = ActivitySources.Probe, Rows = 0 } });
        if (!_workspaceRead)
            tables.RemoveAll(t => t.Origin == TableOrigins.Workspace);
        return new InventoryDocument
        {
            Alias = "t",
            CollectedAt = CollectedAt,
            Window = new InventoryWindow { ActivityDays = 30, RecentDays = 7, XdrActivityDays = 7 },
            Workspaces =
            [
                new InventoryWorkspace
                {
                    WorkspaceName = Ws, WorkspaceId = "22222222-2222-2222-2222-222222222222", SubscriptionId = "11111111-1111-1111-1111-111111111111",
                    ResourceGroup = "rg-test", RetentionInDays = workspaceRetention,
                },
            ],
            Tables = tables,
            SharedSources = _shared.ToList(),
            Counts = new InventoryCounts { HuntingTables = tables.Count(t => t.Origin == TableOrigins.Xdr) },
        };
    }
}
