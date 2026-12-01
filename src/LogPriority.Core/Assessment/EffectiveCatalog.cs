using System.Text.Json;
using System.Text.RegularExpressions;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using LogPriority.Core.Profiles;

namespace LogPriority.Core.Assessment;

/// <summary>A table of the effective catalog: a baseline record, or the user's custom classification that replaces or adds one.</summary>
/// <param name="InLayer">Smallest layer the table name is in (layers are by name, so an override keeps its layer).</param>
/// <param name="Overridden">The record comes from applicability.json's customClassifications.</param>
/// <param name="Platform">A Sentinel platform table (implicit-consumers.json or the record's own flag): never missing coverage.</param>
/// <param name="InProfileLayer">In the selected profile's own layer.</param>
/// <param name="ProfileChanges">The fields the profile changed on the baseline record; null when untouched.</param>
/// <param name="ProfileAdded">A table the profile adds (not in the Log Baseline).</param>
public sealed record EffectiveTable(
    ClassificationRecord Record, string DomainId, string LogTypeId, string? InLayer, bool SupportsLake, bool Overridden, bool Platform,
    bool InProfileLayer = false, IReadOnlyList<string>? ProfileChanges = null, bool ProfileAdded = false)
{
    public string Name => Record.TableName;
    public string Connector => Record.Connector;
    public bool IsPrimary => Record.Classification == "primary";

    /// <summary>legacy or deprecated: only reported when it receives data.</summary>
    public bool IsLegacy => Record.Status is "legacy" or "deprecated";
}

/// <summary>A source inside a shared table, with its taxonomy domain. Behaves like a table of its own connector.</summary>
public sealed record EffectiveSharedSource(SharedSource Source, string DomainId)
{
    /// <summary>"CommonSecurityLog:fortigate".</summary>
    public string Key => $"{Source.Table}:{Source.SourceId}";
    public string Connector => Source.Connector;
    public bool IsPrimary => Source.Classification == "primary";
}

/// <summary>
/// The baseline catalog with the user's custom classifications applied (lsp-assessment §1). An override
/// replaces the record with the same table name (case-insensitive); a new name adds a table.
/// </summary>
public sealed class EffectiveCatalog
{
    private EffectiveCatalog(
        IReadOnlyDictionary<string, EffectiveTable> tables, IReadOnlyList<EffectiveSharedSource> sharedSources, IReadOnlyList<string> connectors)
    {
        Tables = tables;
        SharedSources = sharedSources;
        Connectors = connectors;
    }

    /// <summary>By table name, case-insensitive.</summary>
    public IReadOnlyDictionary<string, EffectiveTable> Tables { get; }

    public IReadOnlyList<EffectiveSharedSource> SharedSources { get; }

    /// <summary>Every connector of the tables and the shared-table sources, sorted (ordinal).</summary>
    public IReadOnlyList<string> Connectors { get; }

    /// <param name="profile">The tenant's baseline profile: applied after the baseline and before the tenant's own
    /// custom classifications. What no longer fits the loaded baseline is skipped with a warning.</param>
    public static EffectiveCatalog Build(BaselineSnapshot baseline, IEnumerable<JsonElement>? customClassifications, List<string>? warnings = null,
        ProfileDocument? profile = null)
    {
        var platform = baseline.ImplicitConsumers.PlatformTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var profileLayer = (profile?.Layer ?? []).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var changes = new Dictionary<string, ProfileTableChange>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, change) in profile?.Tables ?? [])
            changes.TryAdd(name, change);
        var at = profile is null ? "" : $"Profile '{profile.Id}': ";

        var tables = new Dictionary<string, EffectiveTable>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, table) in baseline.Tables)
        {
            var record = table.Record;
            List<string>? changed = null;
            if (changes.TryGetValue(name, out var change))
            {
                changed = new List<string>();
                foreach (var field in ProfileFields.All.Where(f => change.Set.ContainsKey(f)))
                {
                    if (ProfileFields.Check(field, change.Set[field], baseline) is { } problem)
                    {
                        warnings?.Add($"{at}{name}: {problem} The change is not used.");
                        continue;
                    }
                    record = ProfileFields.Apply(record, field, change.Set[field]);
                    changed.Add(field);
                }
                if (record.ValueRule is { } rule && (record.Classification == "primary") != ValueRules.Primary.Contains(rule))
                {
                    warnings?.Add($"{at}{name}: classification {record.Classification} does not go with value rule {rule}; the changes are not used.");
                    (record, changed) = (table.Record, null);
                }
            }
            var (domainId, logTypeId) = changed is { Count: > 0 } ? baseline.Taxonomy.Resolve(record) : (table.DomainId, table.LogTypeId);
            tables[name] = new EffectiveTable(record, domainId, logTypeId, table.InLayer, table.SupportsLake,
                Overridden: false, Platform: platform.Contains(name) || record.Platform == true,
                InProfileLayer: profileLayer.Contains(name), ProfileChanges: changed is { Count: > 0 } ? changed : null);
        }
        foreach (var name in changes.Keys.Where(n => !baseline.Tables.ContainsKey(n)).Order(StringComparer.OrdinalIgnoreCase))
            warnings?.Add($"{at}{name} is not in the Log Baseline {baseline.Info.DataVersion}; its changes are not used.");

        foreach (var (element, index) in (profile?.Additions ?? []).Select((e, i) => (e, i)))
        {
            var (record, errors) = CustomClassifications.Parse(element, baseline);
            if (record is null)
            {
                warnings?.Add($"{at}additions[{index}] is not used: {string.Join(" ", errors)}");
                continue;
            }
            if (baseline.Tables.ContainsKey(record.TableName))
            {
                // The profile keeps its own record; the drift check tells the user the baseline has one now.
                warnings?.Add($"{at}{record.TableName} is now in the Log Baseline; the profile's added record is used.");
            }
            var (domainId, logTypeId) = baseline.Taxonomy.Resolve(record);
            tables[record.TableName] = new EffectiveTable(record, domainId, logTypeId,
                InLayer: BaselineLayers.All.FirstOrDefault(l => baseline.Layers[l].Contains(record.TableName)),
                SupportsLake: record.TableName.EndsWith("_CL", StringComparison.OrdinalIgnoreCase) || baseline.AuxiliaryPlanTables.Contains(record.TableName),
                Overridden: false, Platform: platform.Contains(record.TableName) || record.Platform == true,
                InProfileLayer: profileLayer.Contains(record.TableName), ProfileAdded: true);
        }
        foreach (var name in profileLayer.Where(n => !tables.ContainsKey(n)).Order(StringComparer.OrdinalIgnoreCase))
            warnings?.Add($"{at}{name} in the profile layer is not in the Log Baseline {baseline.Info.DataVersion} or the profile's added tables; it is left out.");

        foreach (var (element, index) in (customClassifications ?? []).Select((e, i) => (e, i)))
        {
            var (record, errors) = CustomClassifications.Parse(element, baseline);
            if (record is null)
            {
                warnings?.Add($"customClassifications[{index}] in applicability.json is not used: {string.Join(" ", errors)}");
                continue;
            }
            var (domainId, logTypeId) = baseline.Taxonomy.Resolve(record);
            baseline.Tables.TryGetValue(record.TableName, out var original);
            // Keep the baseline's casing of an existing table, so lookups and output stay stable.
            var canonical = original is null ? record : record with { TableName = original.TableName };
            tables[canonical.TableName] = new EffectiveTable(
                canonical, domainId, logTypeId,
                InLayer: BaselineLayers.All.FirstOrDefault(l => baseline.Layers[l].Contains(canonical.TableName)),
                SupportsLake: canonical.TableName.EndsWith("_CL", StringComparison.OrdinalIgnoreCase) || baseline.AuxiliaryPlanTables.Contains(canonical.TableName),
                Overridden: true,
                Platform: platform.Contains(canonical.TableName) || canonical.Platform == true,
                InProfileLayer: profileLayer.Contains(canonical.TableName));
        }

        var shared = baseline.SharedSources
            .Select(s => new EffectiveSharedSource(s, baseline.Taxonomy.Resolve($"{s.Table}:{s.SourceId}", s.Category, null, null).DomainId))
            .ToList();
        var connectors = tables.Values.Select(t => t.Connector).Concat(shared.Select(s => s.Connector))
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        return new EffectiveCatalog(tables, shared, connectors);
    }
}

/// <summary>
/// Custom classifications: Log Horizon-compatible records in applicability.json (the shape of
/// log-classifications.json, see the baseline's custom-classifications-example.json). Checked against
/// the upstream field enums; unknown properties are refused so a typo does not silently do nothing.
/// </summary>
public static partial class CustomClassifications
{
    public const int MaxTextLength = 1000;
    public const int MaxListLength = 50;

    private static readonly HashSet<string> Required = new(StringComparer.Ordinal)
    {
        "tableName", "connector", "classification", "category", "description", "recommendedTier", "recommendedRetentionDays",
    };

    private static readonly HashSet<string> Known = new(Required, StringComparer.Ordinal)
    {
        "valueRule", "tierRule", "keywords", "mitreSources", "volumeClass", "volumeDriver", "isFree", "status", "replacedBy",
        "xdrStreamable", "defenderNative", "logAnalyticsTable", "platform", "domainId", "logTypeId", "sourceIds",
    };

    internal static readonly string[] Classifications = ["primary", "secondary"];
    internal static readonly string[] Tiers = ["analytics", "datalake"];
    internal static readonly string[] TierRules = ["T1", "T2", "T3", "T4", "T5"];
    internal static readonly string[] VolumeClasses = ["low", "medium", "high", "very-high"];
    internal static readonly string[] Statuses = ["legacy", "deprecated"];
    internal static readonly int[] RetentionDays = [90, 180, 365];

    public static bool IsTableName(string name) => TableNamePattern().IsMatch(name);

    /// <summary>The record, or null and every problem found (each naming the field).</summary>
    public static (ClassificationRecord? Record, List<string> Errors) Parse(JsonElement element, BaselineSnapshot baseline)
    {
        var errors = new List<string>();
        if (element.ValueKind != JsonValueKind.Object)
            return (null, ["must be an object."]);

        var name = element.TryGetProperty("tableName", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString()! : null;
        var at = name is null ? "" : $"{name}: ";
        void Error(string message) => errors.Add(at + message);

        foreach (var property in element.EnumerateObject())
            if (!Known.Contains(property.Name))
                Error($"unknown property '{property.Name}'.");
        foreach (var field in Required.Order(StringComparer.Ordinal))
            if (!element.TryGetProperty(field, out var value) || value.ValueKind == JsonValueKind.Null)
                Error($"{field} is required.");

        string? Text(string field)
        {
            if (!element.TryGetProperty(field, out var value) || value.ValueKind == JsonValueKind.Null)
                return null;
            if (value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(value.GetString()))
            {
                Error($"{field} must be a non-empty string.");
                return null;
            }
            var text = value.GetString()!;
            if (text.Length > MaxTextLength)
                Error($"{field} can be at most {MaxTextLength} characters.");
            return text;
        }

        void OneOf(string field, IReadOnlyCollection<string> allowed)
        {
            if (Text(field) is { } value && !allowed.Contains(value))
                Error($"{field} must be one of {string.Join(", ", allowed)}, not '{value}'.");
        }

        void Strings(string field)
        {
            if (!element.TryGetProperty(field, out var value) || value.ValueKind == JsonValueKind.Null)
                return;
            if (value.ValueKind != JsonValueKind.Array || value.EnumerateArray().Any(v => v.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(v.GetString())))
                Error($"{field} must be a list of non-empty strings.");
            else if (value.GetArrayLength() > MaxListLength)
                Error($"{field} can have at most {MaxListLength} entries.");
        }

        void Boolean(string field)
        {
            if (element.TryGetProperty(field, out var value) && value.ValueKind is not (JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null))
                Error($"{field} must be true or false.");
        }

        if (name is not null && !TableNamePattern().IsMatch(name))
            Error("tableName must be letters, digits and underscores only.");
        if (Text("connector") is { } connector && connector.Trim() != connector)
            Error("connector must not start or end with spaces.");
        Text("description");
        var classification = Text("classification");
        if (classification is not null && !Classifications.Contains(classification))
            Error($"classification must be one of {string.Join(", ", Classifications)}, not '{classification}'.");
        if (Text("valueRule") is { } rule)
        {
            var primaryRule = ValueRules.Primary.Contains(rule);
            if (!primaryRule && rule != "C9")
                Error($"valueRule must be one of C1–C9, not '{rule}'.");
            else if (classification == "primary" && !primaryRule)
                Error("a primary table has a value rule C1–C8.");
            else if (classification == "secondary" && rule != "C9")
                Error("a secondary table has value rule C9.");
        }
        OneOf("category", KnownCategories(baseline));
        OneOf("recommendedTier", Tiers);
        OneOf("tierRule", TierRules);
        OneOf("volumeClass", VolumeClasses);
        OneOf("volumeDriver", baseline.Tables.Values.Select(t => t.Record.VolumeDriver).OfType<string>().ToHashSet(StringComparer.Ordinal));
        OneOf("status", Statuses);
        OneOf("domainId", baseline.Taxonomy.Domains.Select(d => d.Id).ToList());
        OneOf("logTypeId", baseline.Taxonomy.LogTypes.Select(d => d.Id).ToList());
        if (element.TryGetProperty("recommendedRetentionDays", out var retention) && retention.ValueKind != JsonValueKind.Null &&
            !(retention.ValueKind == JsonValueKind.Number && retention.TryGetInt32(out var days) && RetentionDays.Contains(days)))
            Error("recommendedRetentionDays must be 90, 180 or 365.");
        foreach (var field in new[] { "keywords", "mitreSources", "replacedBy", "sourceIds" })
            Strings(field);
        foreach (var field in new[] { "isFree", "xdrStreamable", "defenderNative", "logAnalyticsTable", "platform" })
            Boolean(field);

        if (errors.Count > 0)
            return (null, errors);
        try
        {
            return (element.Deserialize<ClassificationRecord>(Storage.Json.Options), errors);
        }
        catch (JsonException ex)
        {
            return (null, [at + ex.Message]);
        }
    }

    /// <summary>The categories taxonomy.json maps, and those the catalog uses.</summary>
    public static IReadOnlySet<string> KnownCategories(BaselineSnapshot baseline) =>
        baseline.Taxonomy.CategoryMappings.Keys.Concat(baseline.Tables.Values.Select(t => t.Record.Category)).ToHashSet(StringComparer.Ordinal);

    [GeneratedRegex("^[A-Za-z0-9_]{1,200}$")]
    private static partial Regex TableNamePattern();
}
