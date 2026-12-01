using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using LogPriority.Core.Model;

namespace LogPriority.Core.Baseline;

/// <summary>
/// Loads the vendored Log Baseline from baseline/log-baseline/ (or LOGPRIORITY_BASELINE).
/// First every file listed in data/manifest.json is checked against its SHA-256: a tampered or
/// half-updated snapshot must not silently change recommendations, so a mismatch is an error naming
/// the file. Then the files are parsed leniently (unknown upstream properties are kept aside, not
/// fatal) and the derived fields are computed: domain and log type, lowest layer, data lake support.
/// </summary>
public static partial class BaselineLoader
{
    public const string SnapshotFileName = "SNAPSHOT.json";
    public const string ManifestPath = "data/manifest.json";

    /// <summary>Layer files, smallest first (each layer contains the one before).</summary>
    public static readonly IReadOnlyList<string> LayerNames = BaselineLayers.All;

    /// <param name="directory">The snapshot folder (with data/, baselines/, SNAPSHOT.json).</param>
    /// <param name="debugLog">Receives the names of unknown upstream properties, once per file.</param>
    public static BaselineSnapshot Load(string directory, Action<string>? debugLog = null)
    {
        var root = Path.GetFullPath(directory);
        if (!File.Exists(Path.Combine(root, "data", "manifest.json")))
            throw new LogPriorityException(
                $"No Log Baseline snapshot in {root} (data/manifest.json is missing). " +
                "Run pwsh tools/Update-Baseline.ps1, or point LOGPRIORITY_BASELINE at the snapshot folder.");

        var manifest = Read<BaselineManifest>(root, ManifestPath);
        VerifyChecksums(root, manifest);

        var snapshotFile = Read<SnapshotFile>(root, SnapshotFileName);
        if (snapshotFile.DataVersion != manifest.DataVersion || snapshotFile.SchemaVersion != manifest.SchemaVersion)
            throw new LogPriorityException(
                $"{Path.Combine(root, SnapshotFileName)} says data {snapshotFile.DataVersion} / schema {snapshotFile.SchemaVersion}, " +
                $"but data/manifest.json says data {manifest.DataVersion} / schema {manifest.SchemaVersion}. Run tools/Update-Baseline.ps1 again.");
        var info = new SnapshotInfo(snapshotFile.Repository, snapshotFile.Revision, snapshotFile.CommitDate,
            manifest.DataVersion, manifest.SchemaVersion, snapshotFile.ImportedOn, root);

        var unknown = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        void Unknown(string file, IEnumerable<Dictionary<string, JsonElement>?> extensions)
        {
            var names = extensions.Where(e => e is not null).SelectMany(e => e!.Keys).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            if (names.Count == 0)
                return;
            unknown[file] = names;
            debugLog?.Invoke($"baseline: {file} has properties this version does not use: {string.Join(", ", names)}");
        }

        var records = Read<List<ClassificationRecord>>(root, "data/log-classifications.json");
        Unknown("log-classifications.json", records.Select(r => r.Unknown));
        var shared = Read<List<SharedSource>>(root, "data/shared-table-sources.json");
        Unknown("shared-table-sources.json", shared.Select(s => s.Unknown).Concat(shared.SelectMany(s => s.SplitHints ?? []).Select(h => h.Unknown)));
        var taxonomy = Read<Taxonomy>(root, "data/taxonomy.json");
        Unknown("taxonomy.json", new[] { taxonomy.Unknown }.Concat(taxonomy.Domains.Concat(taxonomy.LogTypes).Select(e => e.Unknown)));
        var basic = Read<PlanTables>(root, "data/basic-plan-tables.json");
        var auxiliary = Read<PlanTables>(root, "data/auxiliary-plan-tables.json");
        var implicitConsumers = Read<ImplicitConsumers>(root, "data/implicit-consumers.json");
        Unknown("implicit-consumers.json", new[] { implicitConsumers.Unknown });
        var sources = Read<SourcesFile>(root, "data/sources.json");
        Unknown("sources.json", sources.Sources.Select(s => s.Unknown));
        var highValueFields = Read<Dictionary<string, HighValueFieldsRecord>>(root, "data/high-value-fields.json");
        Unknown("high-value-fields.json", highValueFields.Values.Select(h => h.Unknown));

        var warnings = new List<string>();
        var layers = new Dictionary<string, IReadOnlySet<string>>(StringComparer.Ordinal);
        foreach (var layer in LayerNames)
        {
            var layerRecords = Read<List<ClassificationRecord>>(root, $"baselines/{layer}.json");
            layers[layer] = layerRecords.Select(r => r.TableName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        var auxiliarySet = auxiliary.Tables.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var tables = new Dictionary<string, BaselineTable>(StringComparer.OrdinalIgnoreCase);
        foreach (var record in records)
        {
            if (tables.ContainsKey(record.TableName))
            {
                warnings.Add($"log-classifications.json lists {record.TableName} twice; the first record is used.");
                continue;
            }
            var (domainId, logTypeId) = taxonomy.Resolve(record);
            if (domainId == Taxonomy.Unmapped || logTypeId == Taxonomy.Unmapped)
                warnings.Add($"{record.TableName}: category '{record.Category}' has no domain or log type in taxonomy.json.");
            var inLayer = LayerNames.FirstOrDefault(l => layers[l].Contains(record.TableName));
            var supportsLake = record.TableName.EndsWith("_CL", StringComparison.OrdinalIgnoreCase) || auxiliarySet.Contains(record.TableName);
            tables[record.TableName] = new BaselineTable(record, domainId, logTypeId, inLayer, supportsLake);
        }

        foreach (var (layer, names) in layers)
            foreach (var name in names.Where(n => !tables.ContainsKey(n)).Order(StringComparer.Ordinal))
                warnings.Add($"baselines/{layer}.json names {name}, which is not in log-classifications.json.");

        var sourcesById = new Dictionary<string, SourceRecord>(StringComparer.Ordinal);
        foreach (var source in sources.Sources)
            sourcesById.TryAdd(source.Id, source);

        return new BaselineSnapshot(
            info, tables, shared, layers, taxonomy,
            basic.Tables.ToHashSet(StringComparer.OrdinalIgnoreCase), auxiliarySet,
            implicitConsumers, sourcesById)
        {
            Warnings = warnings,
            UnknownProperties = unknown,
            SplitHints = highValueFields
                .Where(h => h.Value.SplitHints is { Count: > 0 })
                .ToDictionary(h => h.Key, h => h.Value.SplitHints!, StringComparer.OrdinalIgnoreCase),
        };
    }

    /// <summary>
    /// Every file in the manifest's <c>files</c> (data/) and <c>baselines</c> (baselines/) must exist
    /// and match its SHA-256. All problems are reported at once, each naming its file.
    /// </summary>
    public static void VerifyChecksums(string root, BaselineManifest manifest)
    {
        var problems = new List<string>();
        foreach (var (folder, entries) in new[] { ("data", manifest.Files), ("baselines", manifest.Baselines) })
        {
            foreach (var (name, expected) in entries)
            {
                var relative = $"{folder}/{name}";
                // The manifest is data too: a name that is not a plain file name could point outside the snapshot.
                if (!FileNamePattern().IsMatch(name))
                {
                    problems.Add($"{relative}: not a plain file name");
                    continue;
                }
                var path = Path.Combine(root, folder, name);
                if (!File.Exists(path))
                {
                    problems.Add($"{relative}: missing");
                    continue;
                }
                var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
                if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                    problems.Add($"{relative}: SHA-256 {actual} does not match the manifest ({expected})");
            }
        }
        if (problems.Count > 0)
            throw new LogPriorityException(
                $"The Log Baseline snapshot in {root} does not match its manifest, so it is not used:\n  " +
                string.Join("\n  ", problems) +
                "\nRestore the files (git checkout baseline/) or vendor the snapshot again with tools/Update-Baseline.ps1.");
    }

    private static T Read<T>(string root, string relative) where T : class
    {
        var path = Path.Combine(root, relative);
        if (!File.Exists(path))
            throw new LogPriorityException($"{path} is missing from the Log Baseline snapshot.");
        try
        {
            return JsonSerializer.Deserialize<T>(File.ReadAllBytes(path), Storage.Json.Options)
                   ?? throw new LogPriorityException($"{path} is empty.");
        }
        catch (JsonException ex)
        {
            throw new LogPriorityException($"{path} could not be read: {ex.Message}", ex);
        }
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9.-]*\\.json$")]
    private static partial Regex FileNamePattern();
}
