using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LogPriority.Core;
using LogPriority.Core.Baseline;

namespace LogPriority.Tests;

/// <summary>
/// The vendored Log Baseline (lsp-baseline, "Tests"): it loads, its counts match its own files, its
/// cross-references hold, tampering is caught, and new upstream fields do not break loading. These
/// run against the real snapshot so an upstream update that breaks an assumption fails CI.
/// </summary>
public sealed class BaselineTests
{
    private static BaselineSnapshot Snapshot => TestBaseline.Snapshot;

    private static JsonElement Raw(string relative) =>
        JsonDocument.Parse(File.ReadAllBytes(Path.Combine(TestPaths.Baseline, relative))).RootElement.Clone();

    // ------------------------------------------------------------------ the vendored snapshot

    [Fact]
    public void Snapshot_loads_with_the_counts_of_its_own_files()
    {
        Assert.Equal(Raw("data/log-classifications.json").GetArrayLength(), Snapshot.Tables.Count);
        Assert.Equal(Raw("data/shared-table-sources.json").GetArrayLength(), Snapshot.SharedSources.Count);
        foreach (var layer in BaselineLoader.LayerNames)
            Assert.Equal(Raw($"baselines/{layer}.json").GetArrayLength(), Snapshot.Layers[layer].Count);
        Assert.Equal(Raw("data/basic-plan-tables.json").GetProperty("tables").GetArrayLength(), Snapshot.BasicPlanTables.Count);
        Assert.Equal(Raw("data/auxiliary-plan-tables.json").GetProperty("tables").GetArrayLength(), Snapshot.AuxiliaryPlanTables.Count);
        Assert.Equal(Raw("data/sources.json").GetProperty("sources").GetArrayLength(), Snapshot.Sources.Count);
        Assert.Empty(Snapshot.Warnings);
    }

    [Fact]
    public void Snapshot_info_comes_from_SNAPSHOT_json_and_agrees_with_the_manifest()
    {
        var snapshotFile = Raw("SNAPSHOT.json");
        var manifest = Raw("data/manifest.json");

        Assert.Equal(snapshotFile.GetProperty("revision").GetString(), Snapshot.Info.Revision);
        Assert.Matches("^[0-9a-f]{40}$", Snapshot.Info.Revision);
        Assert.Equal(manifest.GetProperty("dataVersion").GetString(), Snapshot.Info.DataVersion);
        Assert.Equal(manifest.GetProperty("schemaVersion").GetString(), Snapshot.Info.SchemaVersion);
        Assert.Equal("https://github.com/lnfernux/log-baseline", Snapshot.Info.Repository);
        Assert.Equal($"Log Baseline v{Snapshot.Info.DataVersion} by Truls (infernux.no), CC BY 4.0", Snapshot.AttributionLine);
    }

    [Fact]
    public void Every_layer_table_is_in_the_catalog_and_the_layers_are_cumulative()
    {
        foreach (var (layer, tables) in Snapshot.Layers)
            Assert.All(tables, t => Assert.True(Snapshot.Tables.ContainsKey(t), $"{layer}: {t} is not in the catalog"));
        Assert.Subset((ISet<string>)Snapshot.Layers["recommended"], (ISet<string>)Snapshot.Layers["minimum"]);
        Assert.Subset((ISet<string>)Snapshot.Layers["plus"], (ISet<string>)Snapshot.Layers["recommended"]);
    }

    /// <summary>replacedBy targets the catalog does not have (yet). Each entry needs a note why it is acceptable.</summary>
    private static readonly Dictionary<string, string> KnownReplacedByGaps = new(StringComparer.OrdinalIgnoreCase)
    {
        // "TableName" = "why: e.g. upstream names a table that is not in this snapshot yet",
    };

    [Fact]
    public void Every_replacedBy_target_exists_or_is_a_known_gap()
    {
        var missing = Snapshot.Tables.Values
            .SelectMany(t => (t.Record.ReplacedBy ?? []).Select(target => (t.TableName, target)))
            .Where(x => !Snapshot.Tables.ContainsKey(x.target) && !KnownReplacedByGaps.ContainsKey(x.target))
            .Select(x => $"{x.TableName} -> {x.target}")
            .ToList();

        Assert.True(missing.Count == 0, "replacedBy targets not in the catalog: " + string.Join(", ", missing));
    }

    [Fact]
    public void Every_status_comes_with_replacedBy_and_vice_versa()
    {
        Assert.All(Snapshot.Tables.Values, t => Assert.Equal(t.Record.Status is null, t.Record.ReplacedBy is null));
        Assert.All(Snapshot.Tables.Values, t => Assert.Contains(t.Record.Status, new[] { null, "legacy", "deprecated" }));
    }

    [Fact]
    public void Every_table_has_a_known_domain_and_log_type()
    {
        var domains = Snapshot.Taxonomy.Domains.Select(d => d.Id).ToHashSet();
        var logTypes = Snapshot.Taxonomy.LogTypes.Select(d => d.Id).ToHashSet();

        Assert.All(Snapshot.Tables.Values, t =>
        {
            Assert.Contains(t.DomainId, domains);
            Assert.Contains(t.LogTypeId, logTypes);
        });
    }

    [Fact]
    public void Every_source_id_resolves_to_a_provenance_record()
    {
        var ids = Snapshot.Tables.Values.SelectMany(t => t.Record.SourceIds).Concat(Snapshot.SharedSources.SelectMany(s => s.SourceIds)).Distinct();

        Assert.All(ids, id => Assert.True(Snapshot.Sources.ContainsKey(id), $"sourceId {id} is not in sources.json"));
    }

    [Theory]
    [InlineData("SigninLogs", "minimum")]
    [InlineData("MicrosoftGraphActivityLogs", "recommended")]
    [InlineData("AADNonInteractiveUserSignInLogs", "plus")]
    [InlineData("DeviceProcessEvents", null)]
    public void A_table_belongs_to_the_lowest_layer_that_lists_it(string table, string? layer)
    {
        Assert.Equal(layer, Snapshot.Tables[table].InLayer);
    }

    [Fact]
    public void Lookups_ignore_case_and_keep_the_canonical_casing()
    {
        var table = Snapshot.Tables["signinlogs"];

        Assert.Equal("SigninLogs", table.TableName);
        Assert.Contains("AZFWNETWORKRULE", Snapshot.Layers.Values.SelectMany(l => l).Concat(Snapshot.Tables.Keys), StringComparer.OrdinalIgnoreCase);
        Assert.Contains("securityincident", Snapshot.ImplicitConsumers.PlatformTables, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void Data_lake_support_comes_from_the_auxiliary_list_or_a_custom_table()
    {
        Assert.All(Snapshot.Tables.Values.Where(t => t.TableName.EndsWith("_CL", StringComparison.OrdinalIgnoreCase)), t => Assert.True(t.SupportsLake, t.TableName));
        Assert.All(Snapshot.Tables.Values.Where(t => Snapshot.AuxiliaryPlanTables.Contains(t.TableName)), t => Assert.True(t.SupportsLake, t.TableName));
        Assert.All(Snapshot.Tables.Values.Where(t => !t.TableName.EndsWith("_CL", StringComparison.OrdinalIgnoreCase) && !Snapshot.AuxiliaryPlanTables.Contains(t.TableName)),
            t => Assert.False(t.SupportsLake, t.TableName));
    }

    [Fact]
    public void Legacy_and_deprecated_follow_the_status()
    {
        Assert.Equal(Snapshot.Tables.Values.Count(t => t.Record.Status == "legacy"), Snapshot.Tables.Values.Count(t => t.IsLegacy));
        Assert.Equal(Snapshot.Tables.Values.Count(t => t.Record.Status == "deprecated"), Snapshot.Tables.Values.Count(t => t.IsDeprecated));
    }

    [Fact]
    public void Implicit_consumers_name_platform_tables_and_rule_kinds()
    {
        Assert.Contains("SecurityIncident", Snapshot.ImplicitConsumers.PlatformTables);
        Assert.Contains("SecurityAlert", Snapshot.ImplicitConsumers.RuleKinds["Fusion"]);
    }

    [Fact]
    public void Shared_sources_live_in_CommonSecurityLog_or_Syslog_and_both_are_in_the_catalog()
    {
        Assert.All(Snapshot.SharedSources, s => Assert.Contains(s.Table, new[] { "CommonSecurityLog", "Syslog" }));
        Assert.True(Snapshot.Tables.ContainsKey("CommonSecurityLog"));
        Assert.True(Snapshot.Tables.ContainsKey("Syslog"));
        Assert.Equal(Snapshot.SharedSources.Count, Snapshot.SharedSources.Select(s => s.SourceId).Distinct().Count());
    }

    // ------------------------------------------------------------------ shared-source vetting

    private sealed class RejectingVetter(string rejectSourceFilter, string throwOnFilter) : IPredicateVetter
    {
        public VettingResult Vet(string table, string filter) =>
            filter == throwOnFilter ? throw new InvalidOperationException("parser crashed")
            : filter == rejectSourceFilter ? VettingResult.Rejected("contains a pipe")
            : VettingResult.Accepted;
    }

    [Fact]
    public void A_filter_that_fails_vetting_skips_only_its_own_source()
    {
        var first = Snapshot.SharedSources[0];
        var last = Snapshot.SharedSources[^1];
        var warnings = new List<string>();

        var vetted = SharedSourceVetting.Vet(Snapshot.SharedSources, new RejectingVetter(first.Filter, last.Filter), warnings.Add);

        Assert.Equal(Snapshot.SharedSources.Count - 2, vetted.Accepted.Count);
        Assert.Equal(new[] { (first.SourceId, "contains a pipe"), (last.SourceId, "vetting failed: parser crashed") },
            vetted.Rejected.Select(r => (r.Source.SourceId, r.Reason)));
        Assert.Equal(2, warnings.Count);
        Assert.Contains(first.SourceId, warnings[0]);
    }

    // ------------------------------------------------------------------ taxonomy resolution

    private static readonly Taxonomy TestTaxonomy = new()
    {
        Domains = [new TaxonomyEntry { Id = "d-category", Label = "C" }],
        LogTypes = [new TaxonomyEntry { Id = "l-category", Label = "C" }],
        CategoryMappings = new Dictionary<string, TaxonomyAssignment> { ["Network Security"] = new() { DomainId = "d-category", LogTypeId = "l-category" } },
        TableOverrides = new Dictionary<string, TaxonomyAssignment> { ["Overridden"] = new() { DomainId = "d-table", LogTypeId = "l-table" } },
    };

    [Theory]
    [InlineData("Overridden", "Network Security", "d-record", "l-record", "d-record", "l-record")]   // the record's own ids win
    [InlineData("Overridden", "Network Security", null, null, "d-table", "l-table")]                  // then tableOverrides
    [InlineData("overridden", "Network Security", null, null, "d-table", "l-table")]                  // table names ignore case
    [InlineData("Overridden", "Network Security", "d-record", null, "d-record", "l-table")]           // each id on its own
    [InlineData("Other", "Network Security", null, null, "d-category", "l-category")]                 // then the category
    [InlineData("Other", "New Category", null, null, Taxonomy.Unmapped, Taxonomy.Unmapped)]           // else unmapped
    public void Domain_and_log_type_resolve_record_then_table_override_then_category(
        string table, string category, string? domainId, string? logTypeId, string expectedDomain, string expectedLogType)
    {
        Assert.Equal((expectedDomain, expectedLogType), TestTaxonomy.Resolve(table, category, domainId, logTypeId));
    }

    // ------------------------------------------------------------------ tampering and upstream changes

    /// <summary>A copy of the vendored snapshot to change; deleted afterwards.</summary>
    private sealed class SnapshotCopy : IDisposable
    {
        public string Root { get; } = TestPaths.CopyDirectory(TestPaths.Baseline);
        public string PathOf(string relative) => System.IO.Path.Combine(Root, relative);
        public void Dispose() => Directory.Delete(Root, recursive: true);

        /// <summary>Edits a data file and puts its new checksum in the manifest, like an upstream release would.</summary>
        public void EditAndReseal(string relative, Func<string, string> edit)
        {
            var path = PathOf(relative);
            var before = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes(edit(File.ReadAllText(path))));
            var after = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            var manifest = PathOf("data/manifest.json");
            File.WriteAllText(manifest, File.ReadAllText(manifest).Replace(before, after, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Theory]
    [InlineData("data/taxonomy.json")]
    [InlineData("data/log-classifications.json")]
    [InlineData("baselines/recommended.json")]
    public void A_changed_file_stops_the_load_and_is_named(string relative)
    {
        using var copy = new SnapshotCopy();
        File.AppendAllText(copy.PathOf(relative), " ");

        var ex = Assert.Throws<LogPriorityException>(() => BaselineLoader.Load(copy.Root));

        Assert.Contains($"{relative}: SHA-256", ex.Message);
        Assert.Contains("does not match its manifest", ex.Message);
    }

    [Fact]
    public void A_missing_file_stops_the_load_and_is_named()
    {
        using var copy = new SnapshotCopy();
        File.Delete(copy.PathOf("data/sources.json"));

        var ex = Assert.Throws<LogPriorityException>(() => BaselineLoader.Load(copy.Root));

        Assert.Contains("data/sources.json: missing", ex.Message);
    }

    [Fact]
    public void A_manifest_entry_that_is_not_a_plain_file_name_is_refused()
    {
        using var copy = new SnapshotCopy();
        var manifest = copy.PathOf("data/manifest.json");
        File.WriteAllText(manifest, File.ReadAllText(manifest).Replace("\"taxonomy.json\"", "\"../../evil.json\"", StringComparison.Ordinal));

        var ex = Assert.Throws<LogPriorityException>(() => BaselineLoader.Load(copy.Root));

        Assert.Contains("data/../../evil.json: not a plain file name", ex.Message);
    }

    [Fact]
    public void An_unknown_upstream_property_does_not_fail_loading_and_is_logged_once()
    {
        using var copy = new SnapshotCopy();
        // Two records get the new field: it is still named once.
        copy.EditAndReseal("data/log-classifications.json", text =>
        {
            var first = text.IndexOf('{', StringComparison.Ordinal);
            var second = text.IndexOf('{', first + 1);
            return text[..second].Insert(first + 1, "\"futureField\": 1, ") + text[second..].Insert(1, "\"futureField\": 2, ");
        });
        var debug = new List<string>();

        var snapshot = BaselineLoader.Load(copy.Root, debug.Add);

        Assert.Equal(Snapshot.Tables.Count, snapshot.Tables.Count);
        Assert.Equal(new[] { "futureField" }, snapshot.UnknownProperties["log-classifications.json"]);
        Assert.Single(debug, line => line.Contains("futureField", StringComparison.Ordinal));
        Assert.True(snapshot.Tables.Values.First().Record.Unknown?.ContainsKey("futureField"));
    }

    [Fact]
    public void SNAPSHOT_json_that_disagrees_with_the_manifest_stops_the_load()
    {
        using var copy = new SnapshotCopy();
        var path = copy.PathOf("SNAPSHOT.json");
        File.WriteAllText(path, File.ReadAllText(path).Replace($"\"dataVersion\": \"{Snapshot.Info.DataVersion}\"", "\"dataVersion\": \"9.9.9\"", StringComparison.Ordinal));

        var ex = Assert.Throws<LogPriorityException>(() => BaselineLoader.Load(copy.Root));

        Assert.Contains("data 9.9.9", ex.Message);
    }

    [Fact]
    public void A_folder_without_a_snapshot_says_how_to_get_one()
    {
        var empty = TestPaths.NewTempDirectory();
        try
        {
            var ex = Assert.Throws<LogPriorityException>(() => BaselineLoader.Load(empty));

            Assert.Contains("LOGPRIORITY_BASELINE", ex.Message);
            Assert.Contains("Update-Baseline.ps1", ex.Message);
        }
        finally
        {
            Directory.Delete(empty, recursive: true);
        }
    }

    // ------------------------------------------------------------------ where the snapshot is

    [Fact]
    public void LOGPRIORITY_BASELINE_overrides_the_snapshot_folder()
    {
        var settings = AppSettings.FromEnvironment(name => name == "LOGPRIORITY_BASELINE" ? "/app/baseline/log-baseline" : null);

        Assert.Equal("/app/baseline/log-baseline", settings.BaselineDir);
        Assert.Null(new AppSettings().BaselineDir);
        Assert.Equal(Path.GetFullPath("somewhere"), BaselineLocator.Find("somewhere"));
    }

    [Fact]
    public void Without_a_setting_the_snapshot_is_found_above_the_binary()
    {
        Assert.Equal(Path.GetFullPath(TestPaths.Baseline), BaselineLocator.Find(null));
    }

    // ------------------------------------------------------------------ LSP's own extension data

    [Fact]
    public void Resource_dependence_names_connectors_or_tables_of_the_baseline()
    {
        var path = Path.Combine(TestPaths.BaselineExtensions, ResourceDependenceLoader.FileName);
        var connectors = Snapshot.Tables.Values.Select(t => t.Record.Connector).ToHashSet(StringComparer.Ordinal);

        var file = ResourceDependenceLoader.Load(path);

        Assert.NotEmpty(file.Entries);
        Assert.All(file.Entries, e => Assert.True(connectors.Contains(e.ConnectorOrTable) || Snapshot.Tables.ContainsKey(e.ConnectorOrTable),
            $"{e.ConnectorOrTable} is neither a connector nor a table of the baseline"));
        // The layer tables that only exist with an Azure resource are all covered.
        foreach (var table in new[] { "AZFWThreatIntel", "AGWFirewallLogs", "AZKVAuditLogs", "StorageBlobLogs", "SQLSecurityAuditEvents", "AzureDiagnostics" })
            Assert.Contains(file.Entries, e => e.ConnectorOrTable == table || e.ConnectorOrTable == Snapshot.Tables[table].Record.Connector);
        var errors = new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "resource-dependence.schema.json"))
            .Validate(JsonDocument.Parse(File.ReadAllBytes(path)).RootElement);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
    }
}
