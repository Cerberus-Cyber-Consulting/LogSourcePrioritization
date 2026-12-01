using System.Text.Json;
using LogPriority.Core.Assessment;
using LogPriority.Core.Attack;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>
/// The vendored MITRE ATT&amp;CK extract (attack/enterprise-attack.json, tools/Update-Attack.ps1) and the
/// theoretical technique coverage built from the data component coverage. Facts from ATT&amp;CK 20.1:
/// T1110.003 Password Spraying uses only User Account Authentication; T1595 Active Scanning is PRE.
/// </summary>
public sealed class AttackTests
{
    private static readonly DateTime AssessedAt = new(2026, 11, 16, 7, 0, 0, DateTimeKind.Utc);
    private static readonly ResourceDependenceFile Resources =
        ResourceDependenceLoader.Load(Path.Combine(TestPaths.BaselineExtensions, ResourceDependenceLoader.FileName));
    private static AttackCatalog Catalog => AttackCatalogLoader.TryLoadFor(TestPaths.Baseline)
                                            ?? throw new InvalidOperationException("attack/enterprise-attack.json is missing");

    private static AssessmentDocument Assess(InventoryDocument inventory) =>
        AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources, inventory, null,
            new TenantDefaults(), AssessedAt, Attack: Catalog));

    [Fact]
    public void The_extract_is_complete_and_carries_mitres_notice_and_license()
    {
        var file = Catalog.File;
        Assert.Equal(Documents.SchemaVersion, file.SchemaVersion);
        Assert.Matches(@"^\d+\.\d+$", file.Source.Version);
        Assert.Matches("^[0-9a-f]{64}$", file.Source.Sha256);
        Assert.Contains("The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.", file.Notice);
        Assert.Contains("non-exclusive, royalty-free license", file.License);

        var tactics = file.Tactics.Select(t => t.ShortName).ToHashSet(StringComparer.Ordinal);
        var components = file.DataComponents.Select(c => c.Name).ToHashSet(StringComparer.Ordinal);
        Assert.True(file.Tactics.Count >= 14);
        Assert.True(file.Techniques.Count(t => t.Parent is null) > 150);
        foreach (var t in file.Techniques)
        {
            Assert.Matches(@"^T\d{4}(\.\d{3})?$", t.Id);
            Assert.NotEmpty(t.Tactics);
            Assert.All(t.Tactics, tactic => Assert.Contains(tactic, tactics));
            Assert.All(t.Analytics, a => Assert.NotEmpty(a.DataComponents));
            Assert.All(t.DataComponents(), c => Assert.Contains(c, components));
            if (t.Parent is { } parent)
                Assert.Contains(file.Techniques, p => p.Id == parent);
        }
    }

    /// <summary>A baseline upgrade or an ATT&amp;CK upgrade that renames a component must add an alias, not silently drop coverage.</summary>
    [Fact]
    public void Every_log_baseline_component_name_maps_to_an_attack_data_component()
    {
        var known = Catalog.File.DataComponents.Select(c => c.Name).ToHashSet(StringComparer.Ordinal);
        var baseline = TestBaseline.Snapshot;
        var names = baseline.Tables.Values.SelectMany(t => t.Record.MitreSources)
            .Concat(baseline.SharedSources.SelectMany(s => s.MitreSources)).Distinct(StringComparer.Ordinal);
        Assert.All(names, n => Assert.True(known.Contains(Catalog.AttackName(n)), $"'{n}' → '{Catalog.AttackName(n)}' is not an ATT&CK data component"));
        Assert.Equal("User Account Authentication", Catalog.AttackName("User Account: Authentication"));
        Assert.Equal("Process Creation", Catalog.AttackName("Process: Process Creation"));
    }

    [Fact]
    public void A_technique_is_in_scope_when_an_analytic_can_be_served_and_covered_when_one_has_all_its_data()
    {
        const string C = AttackStates.Covered, N = AttackStates.NotCovered, M = AttackStates.NotMeasured, A = AttackStates.NotApplicable;
        const string X = TechniqueCoverage.NotInBaseline;
        Assert.Equal(TechniqueStates.NoDataComponents, TechniqueCoverage.StateOf([]));
        Assert.Equal(TechniqueStates.Covered, TechniqueCoverage.StateOf([[C, N], [C, C]]));
        Assert.Equal(TechniqueStates.Partial, TechniqueCoverage.StateOf([[C, N], [A]]));
        Assert.Equal(TechniqueStates.NotCovered, TechniqueCoverage.StateOf([[N, M], [X]]));
        // Some data, but every analytic needs something no applicable source provides: out of scope.
        Assert.Equal(TechniqueStates.OutOfScope, TechniqueCoverage.StateOf([[C, A], [N, X]]));
        Assert.True(TechniqueCoverage.InReach([C, N, M]));
        Assert.False(TechniqueCoverage.InReach([C, A]));
        Assert.False(TechniqueCoverage.Complete([]));
    }

    [Fact]
    public void Techniques_are_assessed_for_all_tables_and_per_domain_with_only_that_domains_sources()
    {
        // SigninLogs active: User Account Authentication is covered, and every Password Spraying analytic needs only that.
        var a = Assess(new InventoryBuilder().Usage("SigninLogs").Build());
        var t = Assert.IsType<AttackTechniques>(a.Techniques);
        Assert.Empty(t.UnmatchedBaselineComponents);
        Assert.Equal(["all", .. a.Summary.Domains.Select(d => d.Id)], t.Scopes.Select(s => s.Id));

        var all = t.Scopes[0];
        Assert.Contains("T1110.003", all.Covered);
        var auth = all.Components.Single(c => c.Name == "User Account Authentication");
        Assert.Equal(AttackStates.Covered, auth.Status);
        Assert.Contains("SigninLogs", auth.CoveredBy);
        Assert.Contains("User Account: Authentication", auth.BaselineNames);
        Assert.Contains(all.Components, c => c.Status == TechniqueCoverage.NotInBaseline);

        var identity = t.Scopes.Single(s => s.Id == "identity");
        Assert.Contains("T1110.003", identity.Covered);
        Assert.All(identity.Components, c => Assert.True(TechniqueCoverage.Provided(c.Status), $"{c.Name} {c.Status}"));
        // The endpoint domain has no source for authentication data here: Password Spraying is not covered there.
        Assert.DoesNotContain("T1110.003", t.Scopes.Single(s => s.Id == "endpoint").Covered);

        var records = Catalog.File.Techniques.ToDictionary(r => r.Id);
        foreach (var scope in t.Scopes)
        {
            // The counts agree with the lists, per tactic too.
            var parents = new Func<List<string>, int>(ids => ids.Count(id => records[id].Parent is null));
            Assert.Equal((parents(scope.Covered), parents(scope.Partial), parents(scope.Covered) + parents(scope.Partial) + parents(scope.NotCovered)),
                (scope.Techniques.Covered, scope.Techniques.Partial, scope.Techniques.Applicable));
            Assert.Equal(scope.Techniques.Total, scope.Techniques.Applicable + scope.Techniques.OutOfScope + scope.Techniques.NoAnalytics);
            foreach (var tactic in scope.Tactics)
                Assert.Equal(scope.Covered.Count(id => records[id].Parent is null && records[id].Tactics.Contains(tactic.ShortName)), tactic.Covered);
            // A domain never sees more than all tables together: what it covers, "all" covers; what is in its scope, is in "all"'s.
            Assert.All(scope.Covered, id => Assert.Contains(id, all.Covered));
            Assert.All(scope.Partial.Concat(scope.NotCovered), id => Assert.True(all.Covered.Contains(id) || all.Partial.Contains(id) || all.NotCovered.Contains(id), id));
        }
        // Not everything is in scope: techniques that need data no applicable source provides are left out.
        Assert.True(all.Techniques.OutOfScope > 0);
    }

    [Fact]
    public void Without_an_extract_the_assessment_has_no_technique_section_and_stays_the_same()
    {
        var inventory = new InventoryBuilder().Usage("SigninLogs").Build();
        var without = AssessmentEngine.Assess(new AssessmentInput(TestBaseline.Snapshot, Resources, inventory, null, new TenantDefaults(), AssessedAt));
        var with = Assess(inventory);
        Assert.Null(without.Techniques);
        Assert.Equal(Text(without with { Techniques = null }), Text(with with { Techniques = null }));

        using var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(with, Json.Options));
        Assert.Empty(new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "assessment.schema.json")).Validate(json.RootElement));
    }

    private static string Text<T>(T value) => JsonSerializer.Serialize(value, Json.Options);
}
