using System.Text.Json;
using LogPriority.Core;
using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using LogPriority.Core.Profiles;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>
/// Baseline profiles (docs/methodology.md, "Your own baseline: profiles"): field changes, the profile's own layer and its
/// weight, validation, normalisation with attribution, drift after a baseline change, storage and the
/// schemas. Facts from the vendored snapshot 0.5.1: SigninLogs (Entra ID, C2, Minimum, 365 days),
/// IntuneAuditLogs (Microsoft Intune, C3, in no layer).
/// </summary>
public sealed class ProfileTests
{
    private static readonly DateTime AssessedAt = new(2026, 11, 16, 7, 0, 0, DateTimeKind.Utc);
    private static readonly ResourceDependenceFile Resources =
        ResourceDependenceLoader.Load(Path.Combine(TestPaths.BaselineExtensions, ResourceDependenceLoader.FileName));
    private static BaselineSnapshot Baseline => TestBaseline.Snapshot;

    private static AssessmentDocument Assess(InventoryDocument inventory, ProfileDocument? profile, string layer = BaselineLayers.Recommended) =>
        AssessmentEngine.Assess(new AssessmentInput(Baseline, Resources, inventory, null,
            new TenantDefaults { BaselineLayer = layer, Profile = profile?.Id }, AssessedAt, profile, profile?.Id));

    private static ProfileDocument Profile(
        IEnumerable<string>? layer = null, Dictionary<string, ProfileTableChange>? tables = null, IEnumerable<string>? additions = null) => new()
    {
        Id = "policy",
        Name = "Contoso policy",
        UpdatedAt = AssessedAt,
        Layer = layer?.ToList() ?? new List<string>(),
        Tables = tables ?? new Dictionary<string, ProfileTableChange>(),
        Additions = (additions ?? []).Select(a => JsonDocument.Parse(a).RootElement.Clone()).ToList(),
    };

    private static ProfileTableChange Set(params (string Field, object? Value)[] fields) => new()
    {
        Set = fields.ToDictionary(f => f.Field, f => ProfileFields.Element(f.Value)),
    };

    private const string ContosoApp =
        """{ "tableName": "ContosoApp_CL", "connector": "Contoso App", "classification": "primary", "valueRule": "C6", "category": "Application Logs", "description": "Contoso line-of-business app audit", "recommendedTier": "analytics", "recommendedRetentionDays": 180 }""";

    // ------------------------------------------------------------------ the assessment

    [Fact]
    public void An_empty_profile_changes_nothing_but_the_record_of_which_profile_was_used()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs").Usage("AzureActivity").Build();
        var without = Assess(inventory, null);
        var with = Assess(inventory, Profile());

        Assert.Equal(Text(without.Tables), Text(with.Tables));
        Assert.Equal(Text(without.Recommendations), Text(with.Recommendations));
        Assert.Equal(Text(without.Summary), Text(with.Summary));
        Assert.Null(without.Inputs.Profile);
        var used = Assert.IsType<AssessmentProfile>(with.Inputs.Profile);
        Assert.Equal(("policy", 0, 0, 0), (used.Id, used.LayerTables, used.ChangedTables, used.AddedTables));
        Assert.Contains("adapted from the Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0", used.Attribution);
        Assert.Matches("^[0-9a-f]{64}$", used.Sha256);
    }

    [Fact]
    public void A_field_change_replaces_the_baseline_value_and_is_named_on_the_table()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs", retention: 90).Build();
        Assert.Contains(Findings.RetentionGap, Assess(inventory, null).Tables.Single(t => t.Name == "SigninLogs").Findings);

        var a = Assess(inventory, Profile(tables: new() { ["signinlogs"] = Set(("recommendedRetentionDays", 90), ("volumeClass", "high")) }));

        var table = a.Tables.Single(t => t.Name == "SigninLogs");
        Assert.Equal((90, "high"), (table.RecommendedRetentionDays, table.VolumeClass));
        Assert.Equal(["recommendedRetentionDays", "volumeClass"], table.ProfileChanges);
        Assert.DoesNotContain(Findings.RetentionGap, table.Findings);
        Assert.Equal(1, a.Inputs.Profile!.ChangedTables);
    }

    [Fact]
    public void The_profile_layer_is_counted_like_a_layer_makes_microsoft_connectors_expected_and_weighs_20()
    {
        // IntuneAuditLogs is in no baseline layer: without a profile, Microsoft Intune is unknown and nothing is recommended.
        var inventory = new InventoryBuilder().Usage("SigninLogs").Build();
        var without = Assess(inventory, null);
        Assert.Equal(ApplicabilityStates.Unknown, without.Connectors.Single(c => c.Name == "Microsoft Intune").Applicability);
        Assert.Null(without.Summary.Layers.Profile);

        var a = Assess(inventory, Profile(layer: ["SigninLogs", "IntuneAuditLogs"]), BaselineLayers.Profile);

        Assert.Equal(BaselineLayers.Profile, a.Inputs.Layer);
        var layer = Assert.IsType<LayerCoverage>(a.Summary.Layers.Profile);
        Assert.Equal((1, 2, 50.0), (layer.Covered, layer.Applicable, layer.Percent));
        Assert.Same(layer, a.Summary.Layers[BaselineLayers.Profile]);

        var intune = a.Connectors.Single(c => c.Name == "Microsoft Intune");
        Assert.Equal(ApplicabilityStates.Expected, intune.Applicability);
        Assert.Contains("the layer of profile 'Contoso policy' (IntuneAuditLogs)", intune.Reason);
        var table = a.Tables.Single(t => t.Name == "IntuneAuditLogs");
        Assert.True(table.InProfileLayer);
        Assert.Equal(TableStatuses.NotCollected, table.Status);

        var onboard = a.Recommendations.Single(r => r.Connector == "Microsoft Intune");
        Assert.Contains(onboard.Factors, f => f is { Label: "Layer of profile 'Contoso policy'", Points: PriorityWeights.ProfileLayer });
        Assert.Equal(20, PriorityWeights.ProfileLayer);
    }

    [Fact]
    public void The_layer_factor_takes_the_higher_of_the_baseline_layer_and_the_profile_layer()
    {
        // SigninLogs is Minimum (+25): in the profile layer too, the factor stays Minimum and is not added twice.
        var inventory = new InventoryBuilder().Usage("SigninLogs", lastSeenDaysAgo: 12, recentGb: 0).Build();
        var a = Assess(inventory, Profile(layer: ["SigninLogs"]));

        var fix = a.Recommendations.Single(r => r.Connector == "Microsoft Entra ID" && r.Kind == RecommendationKinds.Fix);
        Assert.Contains(fix.Factors, f => f is { Label: "Minimum layer", Points: 25 });
        Assert.DoesNotContain(fix.Factors, f => f.Label.StartsWith("Layer of profile", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ compared profiles

    private static AssessmentDocument AssessWith(InventoryDocument inventory, ProfileDocument? main, params ProfileDocument?[] compared) =>
        AssessmentEngine.Assess(new AssessmentInput(Baseline, Resources, inventory, null,
            new TenantDefaults { BaselineLayer = BaselineLayers.Recommended, Profile = main?.Id }, AssessedAt, main, main?.Id,
            CompareProfiles: compared.OfType<ProfileDocument>().ToList(),
            RequestedCompareProfiles: compared.Select((p, i) => p?.Id ?? $"missing-{i}").ToList()));

    [Fact]
    public void A_compared_profile_is_assessed_as_if_it_were_the_main_one_and_only_its_figures_are_kept()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs").Usage("AzureActivity").Build();
        var main = Profile(layer: ["SigninLogs"]);
        var other = Profile(layer: ["SigninLogs", "IntuneAuditLogs"]) with { Id = "other", Name = "Other policy" };

        var alone = Assess(inventory, main);
        var a = AssessWith(inventory, main, other);

        // The document is about the main profile: the comparison changes nothing else.
        Assert.Equal(Text(alone.Tables), Text(a.Tables));
        Assert.Equal(Text(alone.Recommendations), Text(a.Recommendations));
        Assert.Equal(Text(alone.Summary), Text(a.Summary));
        Assert.Equal(Text(alone.Connectors), Text(a.Connectors));

        var profiles = Assert.IsType<List<ProfileCoverage>>(a.Profiles);
        Assert.Equal(["policy", "other"], profiles.Select(p => p.Id));
        Assert.Equal([true, false], profiles.Select(p => p.Main));
        Assert.Equal(Text(alone.Summary.Layers.Profile), Text(profiles[0].Layer));

        // Its figures are the ones it gets as the main profile: Intune is expected there, not collected.
        var asMain = Assess(inventory, other);
        var compared = profiles[1];
        Assert.Equal(Text(asMain.Summary.Layers.Profile), Text(compared.Layer));
        Assert.Equal(Text(asMain.Summary.Index), Text(compared.Index));
        Assert.Equal(Text(asMain.Summary.Recommendations), Text(compared.Recommendations));
        Assert.Equal((1, 2), (compared.Layer!.Covered, compared.Layer.Applicable));
        Assert.Equal(("Other policy", 2), (compared.Name, compared.LayerTables));
        Assert.Contains("Profile 'Other policy', adapted from the Log Baseline", compared.Attribution);

        // Its layer tables, for the Tables view, as its own run assessed them; the main profile's are the document's tables.
        Assert.Null(profiles[0].Tables);
        Assert.Equal(Text(asMain.Tables.Where(t => t.InProfileLayer == true)), Text(compared.Tables));
        var intune = Assert.Single(compared.Tables!, t => t.Name == "IntuneAuditLogs");
        Assert.Equal((ApplicabilityStates.Expected, TableStatuses.NotCollected), (intune.Applicability, intune.Status));
        Assert.DoesNotContain(a.Tables, t => t.Name == "IntuneAuditLogs");
    }

    [Fact]
    public void Without_a_main_profile_compared_profiles_are_listed_and_missing_ones_are_a_warning()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs").Build();
        var a = AssessWith(inventory, null, Profile(layer: ["SigninLogs"]), null);

        Assert.Null(a.Inputs.Profile);
        var only = Assert.Single(a.Profiles!);
        Assert.Equal(("policy", false), (only.Id, only.Main));
        Assert.Contains(a.Warnings, w => w.Contains("Profile 'missing-1' to compare with was not found"));

        // No profile at all: no list. The main profile is never compared with itself.
        Assert.Null(Assess(inventory, null).Profiles);
        var self = AssessWith(inventory, Profile(), Profile());
        Assert.Equal([true], Assert.IsType<List<ProfileCoverage>>(self.Profiles).Select(p => p.Main));
    }

    [Fact]
    public void Warnings_that_only_a_compared_profile_causes_are_named_after_it()
    {
        var a = AssessWith(new InventoryBuilder().Usage("SigninLogs").Build(), null,
            Profile(layer: ["NoSuchTable"]) with { Name = "Broken policy" });
        Assert.Contains(a.Warnings, w => w.StartsWith("Compared profile 'Broken policy': ", StringComparison.Ordinal) && w.Contains("NoSuchTable"));
        Assert.Null(a.Profiles!.Single().Layer);
    }

    [Fact]
    public void An_assessment_with_compared_profiles_matches_the_schema()
    {
        var a = AssessWith(new InventoryBuilder().Usage("SigninLogs").Build(), Profile(layer: ["SigninLogs"]),
            Profile(layer: ["IntuneAuditLogs"]) with { Id = "other", Name = "Other" }, Profile() with { Id = "empty", Name = "Empty" });
        using var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(a, Json.Options));
        Assert.Empty(new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "assessment.schema.json")).Validate(json.RootElement));
    }

    [Fact]
    public void Added_tables_are_assessed_and_the_tenant_classification_still_wins()
    {
        var inventory = new InventoryBuilder().Usage("ContosoApp_CL").Usage("SigninLogs").Build();
        var a = Assess(inventory, Profile(layer: ["ContosoApp_CL"], additions: [ContosoApp]));

        var table = a.Tables.Single(t => t.Name == "ContosoApp_CL");
        Assert.True(table.ProfileAdded);
        Assert.True(table.InProfileLayer);
        Assert.Equal(TableStatuses.Active, table.Status);
        Assert.DoesNotContain(a.Unclassified, u => u.Name == "ContosoApp_CL");

        // A tenant's own classification replaces the profile's change of the same table.
        var tenant = new ApplicabilityDocument
        {
            Alias = "t", UpdatedAt = AssessedAt,
            CustomClassifications = [JsonDocument.Parse("""{ "tableName": "SigninLogs", "connector": "Microsoft Entra ID", "classification": "primary", "valueRule": "C2", "category": "Application Logs", "description": "d", "recommendedTier": "analytics", "recommendedRetentionDays": 180 }""").RootElement.Clone()],
        };
        var b = AssessmentEngine.Assess(new AssessmentInput(Baseline, Resources, inventory, tenant, new TenantDefaults(), AssessedAt,
            Profile(tables: new() { ["SigninLogs"] = Set(("recommendedRetentionDays", 90)) })));
        var signin = b.Tables.Single(t => t.Name == "SigninLogs");
        Assert.Equal(180, signin.RecommendedRetentionDays);
        Assert.True(signin.Overridden);
        Assert.Null(signin.ProfileChanges);
    }

    [Fact]
    public void What_no_longer_fits_the_baseline_is_skipped_with_a_warning()
    {
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Build(), Profile(
            layer: ["NoSuchTable"],
            tables: new()
            {
                ["GoneTable"] = Set(("recommendedRetentionDays", 90)),
                ["SigninLogs"] = Set(("recommendedRetentionDays", 30)),
            }), BaselineLayers.Profile);

        Assert.Contains(a.Warnings, w => w.Contains("GoneTable is not in the Log Baseline"));
        Assert.Contains(a.Warnings, w => w.Contains("NoSuchTable in the profile layer"));
        Assert.Contains(a.Warnings, w => w.Contains("recommendedRetentionDays must be 90, 180 or 365"));
        Assert.Contains(a.Warnings, w => w.Contains("Recommended layer is headlined instead"));
        Assert.Equal(BaselineLayers.Recommended, a.Inputs.Layer);
        Assert.Equal(365, a.Tables.Single(t => t.Name == "SigninLogs").RecommendedRetentionDays);
    }

    [Fact]
    public void A_missing_profile_is_a_warning_not_a_failure()
    {
        var a = AssessmentEngine.Assess(new AssessmentInput(Baseline, Resources, new InventoryBuilder().Build(), null,
            new TenantDefaults { Profile = "gone" }, AssessedAt, null, "gone"));
        Assert.Contains(a.Warnings, w => w.Contains("Profile 'gone' was not found"));
        Assert.Null(a.Inputs.Profile);
    }

    [Fact]
    public void An_assessment_with_a_profile_matches_the_schema()
    {
        var a = Assess(new InventoryBuilder().Usage("SigninLogs", retention: 90).Usage("ContosoApp_CL").Build(),
            Profile(layer: ["SigninLogs", "IntuneAuditLogs", "ContosoApp_CL"], additions: [ContosoApp],
                tables: new() { ["SigninLogs"] = Set(("recommendedRetentionDays", 180)) }), BaselineLayers.Profile);
        using var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(a, Json.Options));
        Assert.Empty(new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "assessment.schema.json")).Validate(json.RootElement));
    }

    // ------------------------------------------------------------------ validation and saving

    [Fact]
    public void The_validator_names_every_problem()
    {
        var profile = Profile(
            layer: ["SigninLogs", "signinlogs", "Nope", "bad name"],
            tables: new()
            {
                ["Nope"] = Set(("recommendedRetentionDays", 90)),
                ["SigninLogs"] = Set(("connector", "X"), ("recommendedTier", "cold"), ("valueRule", "C9")),
                ["AuditLogs"] = new ProfileTableChange(),
            },
            additions: [ContosoApp, ContosoApp, """{ "tableName": "AzureActivity", "connector": "x", "classification": "primary", "category": "Application Logs", "description": "d", "recommendedTier": "analytics", "recommendedRetentionDays": 90 }"""])
            with { Name = " ", Id = "other" };

        var errors = ProfileValidator.Validate(profile, "policy", Baseline);

        foreach (var expected in new[]
                 {
                     "id is 'other'", "needs a name", "signinlogs is in the layer twice", "'bad name' in layer is not a table name",
                     "Not in the Log Baseline or the added tables: Nope", "Nope is not in the Log Baseline; add it under additions",
                     "'connector' cannot be changed", "recommendedTier must be one of", "AuditLogs: set must change at least one field",
                     "ContosoApp_CL is added twice", "AzureActivity is in the Log Baseline; change its fields under tables",
                 })
            Assert.Contains(errors, e => e.Contains(expected, StringComparison.Ordinal));

        // A valid value rule that does not fit the classification is refused as a pair.
        var pair = ProfileValidator.Validate(Profile(tables: new() { ["SigninLogs"] = Set(("valueRule", "C9")) }), "policy", Baseline);
        Assert.Contains(pair, e => e.Contains("a primary table has a value rule C1–C8, not C9"));
        Assert.Empty(ProfileValidator.Validate(Profile(tables: new() { ["SigninLogs"] = Set(("classification", "secondary"), ("valueRule", "C9")) }), "policy", Baseline));
        Assert.Contains(ProfileValidator.Validate(Profile(), "Bad_Id", Baseline), e => e.Contains("1 to 64 lowercase"));
    }

    [Fact]
    public void Saving_fills_in_upstream_values_canonical_names_the_baseline_revision_and_the_attribution()
    {
        var profile = Profile(layer: ["signinlogs", "contosoapp_cl"], additions: [ContosoApp],
            tables: new()
            {
                ["signinlogs"] = Set(("recommendedRetentionDays", 180), ("domainId", "identity")),
                ["AzureActivity"] = new ProfileTableChange
                {
                    Set = new() { ["tierRule"] = ProfileFields.Element("T2") },
                    Upstream = new() { ["tierRule"] = ProfileFields.Element("T5"), ["volumeClass"] = ProfileFields.Element("low") },
                    Note = "  policy §4  ",
                },
            });
        Assert.Empty(ProfileValidator.Validate(profile, "policy", Baseline));

        var saved = ProfileEditor.Normalize(profile, Baseline, AssessedAt);

        Assert.Equal(["ContosoApp_CL", "SigninLogs"], saved.Layer);
        Assert.Equal(["AzureActivity", "SigninLogs"], saved.Tables.Keys.Order(StringComparer.Ordinal));
        var signin = saved.Tables["SigninLogs"];
        Assert.Equal("365", ProfileFields.Text(signin.Upstream!["recommendedRetentionDays"]));
        Assert.Equal(Baseline.Tables["SigninLogs"].DomainId, ProfileFields.Text(signin.Upstream["domainId"]));
        // A stored upstream value is kept (later baseline changes stay visible); one for an unchanged field is dropped.
        Assert.Equal("T5", ProfileFields.Text(saved.Tables["AzureActivity"].Upstream!["tierRule"]));
        Assert.False(saved.Tables["AzureActivity"].Upstream!.ContainsKey("volumeClass"));
        Assert.Equal("policy §4", saved.Tables["AzureActivity"].Note);
        Assert.Equal((Baseline.Info.Revision, Baseline.Info.DataVersion), (saved.BasedOn!.Revision, saved.BasedOn.DataVersion));
        Assert.Equal(AssessedAt, saved.UpdatedAt);
        Assert.Contains("Adapted from the Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0", saved.Attribution);
        Assert.Contains(BaselineAttribution.LicenseUrl, saved.Attribution);
        Assert.Contains("2 tables changed, 1 table added, 2 tables in its own layer", saved.Attribution);
        Assert.Contains("not the Log Baseline itself", saved.Attribution);

        using var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(saved, Json.Options));
        Assert.Empty(new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "profile.schema.json")).Validate(json.RootElement));
    }

    // ------------------------------------------------------------------ drift

    [Fact]
    public void Drift_finds_redundant_conflicting_and_gone_changes()
    {
        var profile = Profile(layer: ["RetiredTable"], additions: [ContosoApp.Replace("ContosoApp_CL", "IntuneAuditLogs", StringComparison.Ordinal)],
            tables: new()
            {
                // The baseline already says 365: redundant.
                ["SigninLogs"] = Set(("recommendedRetentionDays", 365)),
                // Saved when the baseline said 90; it now says 365 and the profile says 180: conflict.
                ["AzureActivity"] = new ProfileTableChange
                {
                    Set = new() { ["recommendedRetentionDays"] = ProfileFields.Element(180) },
                    Upstream = new() { ["recommendedRetentionDays"] = ProfileFields.Element(90) },
                },
                // Upstream unchanged since: nothing to review.
                ["AuditLogs"] = new ProfileTableChange
                {
                    Set = new() { ["recommendedRetentionDays"] = ProfileFields.Element(90) },
                    Upstream = new() { ["recommendedRetentionDays"] = ProfileFields.Element(Baseline.Tables["AuditLogs"].Record.RecommendedRetentionDays) },
                },
                ["RetiredTable"] = Set(("recommendedRetentionDays", 90)),
            });

        var drift = ProfileDrift.Check(profile, Baseline);

        Assert.Contains(drift, d => d is { Table: "SigninLogs", Kind: ProfileDriftKinds.Redundant });
        var conflict = Assert.Single(drift, d => d.Kind == ProfileDriftKinds.Conflict);
        Assert.Equal("AzureActivity: the Log Baseline changed recommendedRetentionDays from 90 to 365; your profile says 180.", conflict.Message);
        Assert.Contains(drift, d => d is { Table: "RetiredTable", Field: null, Kind: ProfileDriftKinds.Gone } && d.Message.Contains("the change is not used"));
        Assert.Contains(drift, d => d is { Table: "RetiredTable", Kind: ProfileDriftKinds.Gone } && d.Message.Contains("profile layer"));
        Assert.Contains(drift, d => d is { Table: "IntuneAuditLogs", Kind: ProfileDriftKinds.InBaseline });
        Assert.DoesNotContain(drift, d => d.Table == "AuditLogs");
    }

    // ------------------------------------------------------------------ storage and settings

    [Fact]
    public void Profiles_live_in_their_own_folder_outside_the_tenant_list()
    {
        var root = Path.Combine(Path.GetTempPath(), "lsp-profiles-" + Guid.NewGuid().ToString("N"));
        try
        {
            var profiles = new ProfileStore(root);
            profiles.Write(ProfileEditor.Normalize(Profile(), Baseline, AssessedAt));
            profiles.Write(ProfileEditor.Normalize(Profile() with { Id = "second", Name = "Second" }, Baseline, AssessedAt));
            File.WriteAllText(Path.Combine(profiles.Folder, "broken.json"), "{ \"schemaVersion\": 2 }");

            Assert.Equal(Path.Combine(Path.GetFullPath(root), "_profiles"), profiles.Folder);
            Assert.Empty(new JsonStore(root).ListTenants());
            var list = profiles.List();
            Assert.Equal(["broken", "policy", "second"], list.Select(p => p.Id));
            Assert.NotNull(list[0].Error);
            Assert.Equal("Contoso policy", profiles.TryRead("policy")!.Name);
            Assert.True(profiles.Delete("second"));
            Assert.False(profiles.Delete("second"));
            Assert.Throws<LogPriorityException>(() => profiles.PathOf("../x"));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Settings_select_a_profile_and_the_profile_layer_only_when_the_profile_exists()
    {
        var root = Path.Combine(Path.GetTempPath(), "lsp-profiles-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new JsonStore(root);
            var tenant = new TenantDocument { Alias = "t", Auth = new AuthSettings { Mode = AuthModes.Offline } };
            store.Write("t", Documents.Tenant, tenant);
            LogPriorityException Bad(TenantDefaults d) =>
                Assert.Throws<LogPriorityException>(() => Core.Operations.TenantOperation.ApplySettings(store, tenant, new Core.Operations.SettingsRequest(null, d)));

            Assert.Contains("no profile 'policy'", Bad(new TenantDefaults { Profile = "policy" }).Message);
            Assert.Contains("needs a profile", Bad(new TenantDefaults { BaselineLayer = BaselineLayers.Profile }).Message);

            new ProfileStore(root).Write(ProfileEditor.Normalize(Profile(), Baseline, AssessedAt));
            var updated = Core.Operations.TenantOperation.ApplySettings(store, tenant,
                new Core.Operations.SettingsRequest(null, new TenantDefaults { Profile = "policy", BaselineLayer = BaselineLayers.Profile }));
            Assert.Equal(("policy", "profile"), (updated.Defaults!.Profile, updated.Defaults.BaselineLayer));

            // "" clears it again (back to the Log Baseline as published).
            var cleared = Core.Operations.TenantOperation.ApplySettings(store, updated,
                new Core.Operations.SettingsRequest(null, new TenantDefaults { Profile = "", BaselineLayer = BaselineLayers.Recommended }));
            Assert.Null(cleared.Defaults!.Profile);
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Settings_compare_with_existing_profiles_only_never_the_main_one_and_at_most_ten()
    {
        var root = Path.Combine(Path.GetTempPath(), "lsp-profiles-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new JsonStore(root);
            var tenant = new TenantDocument { Alias = "t", Auth = new AuthSettings { Mode = AuthModes.Offline } };
            store.Write("t", Documents.Tenant, tenant);
            var profiles = new ProfileStore(root);
            foreach (var id in new[] { "policy", "second", "third" })
                profiles.Write(ProfileEditor.Normalize(Profile() with { Id = id, Name = id }, Baseline, AssessedAt));
            TenantDocument Apply(TenantDocument t, TenantDefaults d) =>
                Core.Operations.TenantOperation.ApplySettings(store, t, new Core.Operations.SettingsRequest(null, d));

            var bad = Assert.Throws<LogPriorityException>(() => Apply(tenant, new TenantDefaults { CompareProfiles = ["second", "gone", "Bad_Id"] }));
            Assert.Contains("no profile 'gone', 'Bad_Id' to compare with", bad.Message);
            var many = Assert.Throws<LogPriorityException>(() => Apply(tenant, new TenantDefaults { CompareProfiles = Enumerable.Range(0, 11).Select(i => $"p{i}").ToList() }));
            Assert.Contains("at most 10", many.Message);

            // The main profile and duplicates drop out.
            var updated = Apply(tenant, new TenantDefaults { Profile = "policy", CompareProfiles = ["second", "policy", "third", "second"] });
            Assert.Equal(["second", "third"], updated.Defaults!.CompareProfiles);
            // null keeps them, [] clears them.
            Assert.Equal(["second", "third"], Apply(updated, new TenantDefaults { RecentDays = 5 }).Defaults!.CompareProfiles);

            using var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(updated, Json.Options));
            Assert.Empty(new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "tenant.schema.json")).Validate(json.RootElement));

            // The assess job reads them from the settings: the main profile first, then the compared ones in their order.
            store.Write("t", Documents.Inventory, new InventoryBuilder().Usage("SigninLogs").Build());
            Core.Operations.AssessOperation.Run(store, "t", Baseline, _ => { }, null, AssessedAt);
            var assessment = store.Read<AssessmentDocument>("t", Documents.Assessment);
            Assert.Equal(["policy", "second", "third"], assessment.Profiles!.Select(p => p.Id));

            Assert.Null(Apply(updated, new TenantDefaults { CompareProfiles = [] }).Defaults!.CompareProfiles);
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    private static string Text<T>(T value) => JsonSerializer.Serialize(value, Json.Options);
}
