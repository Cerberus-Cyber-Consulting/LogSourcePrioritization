using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Profiles;

/// <summary>The classification fields a profile may change for a baseline table, read and applied the same way everywhere.</summary>
public static class ProfileFields
{
    public const string Classification = "classification";
    public const string ValueRule = "valueRule";
    public const string TierRule = "tierRule";
    public const string RecommendedTier = "recommendedTier";
    public const string RecommendedRetentionDays = "recommendedRetentionDays";
    public const string VolumeClass = "volumeClass";
    public const string VolumeDriver = "volumeDriver";
    public const string DomainId = "domainId";
    public const string Status = "status";

    /// <summary>In the order the UI and the docs list them. Not <c>connector</c>: that would regroup recommendations and decisions.</summary>
    public static readonly IReadOnlyList<string> All =
        [Classification, ValueRule, TierRule, RecommendedTier, RecommendedRetentionDays, VolumeClass, VolumeDriver, DomainId, Status];

    /// <summary>Fields a profile may clear with null.</summary>
    private static readonly HashSet<string> Optional = new(StringComparer.Ordinal) { ValueRule, TierRule, VolumeClass, VolumeDriver, DomainId, Status };

    /// <summary>The baseline's value of a field; for the domain the resolved one (record, taxonomy override or category).</summary>
    public static JsonElement Upstream(BaselineTable table, string field) =>
        field == DomainId ? Element(table.DomainId) : Get(table.Record, field);

    public static JsonElement Get(ClassificationRecord record, string field) => field switch
    {
        Classification => Element(record.Classification),
        ValueRule => Element(record.ValueRule),
        TierRule => Element(record.TierRule),
        RecommendedTier => Element(record.RecommendedTier),
        RecommendedRetentionDays => Element(record.RecommendedRetentionDays),
        VolumeClass => Element(record.VolumeClass),
        VolumeDriver => Element(record.VolumeDriver),
        DomainId => Element(record.DomainId),
        Status => Element(record.Status),
        _ => throw new ArgumentException($"'{field}' is not a profile field.", nameof(field)),
    };

    /// <summary>The record with one field changed. The value must have passed <see cref="Check"/>.</summary>
    public static ClassificationRecord Apply(ClassificationRecord record, string field, JsonElement value)
    {
        var text = value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        return field switch
        {
            Classification => record with { Classification = text! },
            ValueRule => record with { ValueRule = text },
            TierRule => record with { TierRule = text },
            RecommendedTier => record with { RecommendedTier = text! },
            RecommendedRetentionDays => record with { RecommendedRetentionDays = value.GetInt32() },
            VolumeClass => record with { VolumeClass = text },
            VolumeDriver => record with { VolumeDriver = text },
            DomainId => record with { DomainId = text },
            // Status and replacedBy go together upstream: a status without a named replacement has an empty list.
            Status => record with { Status = text, ReplacedBy = text is null ? null : record.ReplacedBy ?? [] },
            _ => throw new ArgumentException($"'{field}' is not a profile field.", nameof(field)),
        };
    }

    /// <summary>Null when the value is allowed for the field, else the problem.</summary>
    public static string? Check(string field, JsonElement value, BaselineSnapshot baseline)
    {
        if (!All.Contains(field))
            return $"'{field}' cannot be changed by a profile (allowed: {string.Join(", ", All)}).";
        if (value.ValueKind == JsonValueKind.Null)
            return Optional.Contains(field) ? null : $"{field} cannot be empty.";
        if (field == RecommendedRetentionDays)
            return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var days) && CustomClassifications.RetentionDays.Contains(days)
                ? null : "recommendedRetentionDays must be 90, 180 or 365.";
        if (value.ValueKind != JsonValueKind.String)
            return $"{field} must be a string.";

        var text = value.GetString()!;
        IReadOnlyCollection<string> allowed = field switch
        {
            Classification => CustomClassifications.Classifications,
            ValueRule => ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9"],
            TierRule => CustomClassifications.TierRules,
            RecommendedTier => CustomClassifications.Tiers,
            VolumeClass => CustomClassifications.VolumeClasses,
            VolumeDriver => baseline.Tables.Values.Select(t => t.Record.VolumeDriver).OfType<string>().Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
            DomainId => baseline.Taxonomy.Domains.Select(d => d.Id).ToList(),
            Status => CustomClassifications.Statuses,
            _ => [],
        };
        return allowed.Contains(text) ? null : $"{field} must be one of {string.Join(", ", allowed)}, not '{text}'.";
    }

    /// <summary>"365", "T3", "none".</summary>
    public static string Text(JsonElement? value) => value is not { } v || v.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined
        ? "none"
        : v.ValueKind == JsonValueKind.String ? v.GetString()! : v.GetRawText();

    public static JsonElement Element<T>(T value) => JsonSerializer.SerializeToElement(value, Json.Options);

    /// <summary>Null and a missing value are the same here.</summary>
    public static bool Same(JsonElement? a, JsonElement? b)
    {
        var x = a is { ValueKind: not JsonValueKind.Undefined } ? a.Value : Element<string?>(null);
        var y = b is { ValueKind: not JsonValueKind.Undefined } ? b.Value : Element<string?>(null);
        return JsonElement.DeepEquals(x, y);
    }
}

/// <summary>
/// Checks a profile before it is saved (PUT /api/profiles/{id}, CLI import). Strict, unlike the
/// assessment, which skips what no longer fits the loaded baseline and reports it as a warning.
/// </summary>
public static class ProfileValidator
{
    public const int MaxNameLength = 100;
    public const int MaxDescriptionLength = 1000;
    public const int MaxNoteLength = 500;
    public const int MaxLayerTables = 1000;
    public const int MaxChangedTables = 1000;
    public const int MaxAdditions = 500;

    public static IReadOnlyList<string> Validate(ProfileDocument profile, string id, BaselineSnapshot baseline)
    {
        var errors = new List<string>();
        if (profile.SchemaVersion != Documents.SchemaVersion)
            errors.Add($"schemaVersion must be {Documents.SchemaVersion}.");
        if (!ProfileStore.IsValidId(id))
            errors.Add("The profile id must be 1 to 64 lowercase letters, digits and dashes.");
        if (profile.Id != id)
            errors.Add($"id is '{profile.Id}' but the URL is for '{id}'.");
        if (string.IsNullOrWhiteSpace(profile.Name))
            errors.Add("A profile needs a name.");
        else if (profile.Name.Trim().Length > MaxNameLength)
            errors.Add($"The name can be at most {MaxNameLength} characters.");
        if (profile.Description is { Length: > MaxDescriptionLength })
            errors.Add($"The description can be at most {MaxDescriptionLength} characters.");

        // Added tables: full records, as custom classifications, for tables the baseline does not have.
        var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (profile.Additions is null)
            errors.Add("additions must be an array (it can be empty).");
        else
        {
            if (profile.Additions.Count > MaxAdditions)
                errors.Add($"A profile can add at most {MaxAdditions} tables.");
            foreach (var (element, index) in profile.Additions.Select((e, i) => (e, i)))
            {
                var (record, problems) = CustomClassifications.Parse(element, baseline);
                errors.AddRange(problems.Select(p => $"additions[{index}]: {p}"));
                if (record is null)
                    continue;
                if (baseline.Tables.ContainsKey(record.TableName))
                    errors.Add($"additions[{index}]: {record.TableName} is in the Log Baseline; change its fields under tables instead.");
                else if (!added.Add(record.TableName))
                    errors.Add($"additions[{index}]: {record.TableName} is added twice.");
            }
        }

        if (profile.Layer is null)
            errors.Add("layer must be an array (it can be empty).");
        else
        {
            if (profile.Layer.Count > MaxLayerTables)
                errors.Add($"The profile layer can have at most {MaxLayerTables} tables.");
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var unknown = new List<string>();
            foreach (var name in profile.Layer)
            {
                if (string.IsNullOrEmpty(name) || !CustomClassifications.IsTableName(name))
                    errors.Add($"'{name}' in layer is not a table name.");
                else if (!seen.Add(name))
                    errors.Add($"{name} is in the layer twice.");
                else if (!baseline.Tables.ContainsKey(name) && !added.Contains(name))
                    unknown.Add(name);
            }
            if (unknown.Count > 0)
                errors.Add($"Not in the Log Baseline or the added tables: {string.Join(", ", unknown.Take(20))}.");
        }

        if (profile.Tables is null)
            errors.Add("tables must be an object (it can be empty).");
        else
        {
            if (profile.Tables.Count > MaxChangedTables)
                errors.Add($"A profile can change at most {MaxChangedTables} tables.");
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (name, change) in profile.Tables)
            {
                if (!seen.Add(name))
                    errors.Add($"{name} is changed twice.");
                if (!baseline.Tables.TryGetValue(name, out var table))
                {
                    errors.Add(added.Contains(name)
                        ? $"{name} is an added table: edit its record under additions."
                        : $"{name} is not in the Log Baseline; add it under additions instead.");
                    continue;
                }
                if (change?.Set is not { Count: > 0 })
                {
                    errors.Add($"{name}: set must change at least one field.");
                    continue;
                }
                var record = table.Record;
                var valid = true;
                foreach (var (field, value) in change.Set)
                {
                    if (ProfileFields.Check(field, value, baseline) is { } problem)
                    {
                        errors.Add($"{name}: {problem}");
                        valid = false;
                    }
                    else
                        record = ProfileFields.Apply(record, field, value);
                }
                if (valid && record.ValueRule is { } rule)
                {
                    if (record.Classification == "primary" && !ValueRules.Primary.Contains(rule))
                        errors.Add($"{name}: a primary table has a value rule C1–C8, not {rule}.");
                    else if (record.Classification == "secondary" && rule != "C9")
                        errors.Add($"{name}: a secondary table has value rule C9, not {rule}.");
                }
                foreach (var field in change.Upstream?.Keys ?? Enumerable.Empty<string>())
                    if (!ProfileFields.All.Contains(field))
                        errors.Add($"{name}: upstream has an unknown field '{field}'.");
                if (change.Note is { Length: > MaxNoteLength })
                    errors.Add($"{name}: the note can be at most {MaxNoteLength} characters.");
            }
        }
        return errors;
    }
}

/// <summary>How a profile is stored and described: normalised on save, its attribution, its hash.</summary>
public static class ProfileEditor
{
    /// <summary>
    /// The profile as it is written: canonical table names, sorted lists, the upstream value of every
    /// changed field filled in (kept when already there, so later baseline changes stay visible),
    /// basedOn the loaded baseline, and the attribution. Call after <see cref="ProfileValidator"/>.
    /// </summary>
    public static ProfileDocument Normalize(ProfileDocument profile, BaselineSnapshot baseline, DateTime now)
    {
        var addedNames = profile.Additions
            .Select(a => a.TryGetProperty("tableName", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString()! : null)
            .OfType<string>().ToDictionary(n => n, n => n, StringComparer.OrdinalIgnoreCase);
        string Canonical(string name) =>
            baseline.Tables.TryGetValue(name, out var t) ? t.TableName : addedNames.TryGetValue(name, out var a) ? a : name;

        var tables = new Dictionary<string, ProfileTableChange>(StringComparer.Ordinal);
        foreach (var (name, change) in profile.Tables.OrderBy(t => t.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (!baseline.Tables.TryGetValue(name, out var table) || change.Set.Count == 0)
                continue;
            var set = change.Set.OrderBy(f => ProfileFields.All.ToList().IndexOf(f.Key)).ToDictionary(f => f.Key, f => f.Value.Clone(), StringComparer.Ordinal);
            var upstream = set.Keys.ToDictionary(
                f => f,
                f => change.Upstream is not null && change.Upstream.TryGetValue(f, out var was) ? was.Clone() : ProfileFields.Upstream(table, f),
                StringComparer.Ordinal);
            tables[table.TableName] = new ProfileTableChange
            {
                Set = set,
                Upstream = upstream,
                Note = string.IsNullOrWhiteSpace(change.Note) ? null : change.Note.Trim(),
            };
        }

        var normalized = profile with
        {
            Name = profile.Name.Trim(),
            Description = string.IsNullOrWhiteSpace(profile.Description) ? null : profile.Description.Trim(),
            BasedOn = new ProfileBasedOn { Revision = baseline.Info.Revision, DataVersion = baseline.Info.DataVersion },
            UpdatedAt = now,
            Layer = profile.Layer.Select(Canonical).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList(),
            Tables = tables,
            Additions = profile.Additions.Select(a => a.Clone()).ToList(),
        };
        return normalized with { Attribution = Attribution(normalized, baseline) };
    }

    /// <summary>"3 tables changed, 1 table added, 12 tables in its own layer".</summary>
    public static string Changes(ProfileDocument profile) =>
        $"{Plural(profile.Tables.Count, "table")} changed, {Plural(profile.Additions.Count, "table")} added, " +
        $"{Plural(profile.Layer.Count, "table")} in its own layer";

    /// <summary>CC BY 4.0: name the source, link the licence and say that it was changed.</summary>
    public static string Attribution(ProfileDocument profile, BaselineSnapshot baseline) =>
        $"Adapted from the {baseline.AttributionLine} ({BaselineAttribution.RepositoryUrl}, licence {BaselineAttribution.LicenseUrl}). " +
        $"Changes in this profile: {Changes(profile)}. This profile is not the Log Baseline itself.";

    /// <summary>The line the assessment views show: "Profile 'X', adapted from the Log Baseline v0.5.1 by …: 3 tables changed, …".</summary>
    public static string AssessmentLine(ProfileDocument profile, BaselineSnapshot baseline) =>
        $"Profile '{profile.Name}', adapted from the {baseline.AttributionLine}: {Changes(profile)}";

    /// <summary>SHA-256 of the profile as serialised: which version of a profile an assessment used.</summary>
    public static string Hash(ProfileDocument profile) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(profile, Json.Options)));

    internal static string Plural(int count, string noun) =>
        count.ToString(CultureInfo.InvariantCulture) + " " + (count == 1 ? noun : noun + "s");
}

/// <summary>One thing that changed upstream since a profile change was made.</summary>
/// <param name="Kind"><see cref="ProfileDriftKinds"/>.</param>
public sealed record ProfileDriftItem(string Table, string? Field, string Kind, string Message,
    JsonElement? Profile = null, JsonElement? Was = null, JsonElement? Now = null);

public static class ProfileDriftKinds
{
    /// <summary>The Log Baseline now has the profile's value: the change can go.</summary>
    public const string Redundant = "redundant";

    /// <summary>The Log Baseline changed the field since the profile changed it, to a value other than the profile's.</summary>
    public const string Conflict = "conflict";

    /// <summary>The table is no longer in the Log Baseline: the change or layer entry is not used.</summary>
    public const string Gone = "gone";

    /// <summary>An added table is now in the Log Baseline: compare the two.</summary>
    public const string InBaseline = "in-baseline";
}

/// <summary>Compares a profile with the loaded baseline (lsp-assessment, profiles): what upstream changed since.</summary>
public static class ProfileDrift
{
    public static List<ProfileDriftItem> Check(ProfileDocument profile, BaselineSnapshot baseline)
    {
        var items = new List<ProfileDriftItem>();
        var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var element in profile.Additions)
        {
            if (!element.TryGetProperty("tableName", out var n) || n.ValueKind != JsonValueKind.String)
                continue;
            var name = n.GetString()!;
            added.Add(name);
            if (baseline.Tables.ContainsKey(name))
                items.Add(new ProfileDriftItem(name, null, ProfileDriftKinds.InBaseline,
                    $"The Log Baseline now classifies {name}; your added record is used. Compare the two and remove yours if the baseline's fits."));
        }

        foreach (var (name, change) in profile.Tables.OrderBy(t => t.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (!baseline.Tables.TryGetValue(name, out var table))
            {
                items.Add(new ProfileDriftItem(name, null, ProfileDriftKinds.Gone,
                    $"{name} is no longer in the Log Baseline {baseline.Info.DataVersion}: the change is not used."));
                continue;
            }
            foreach (var (field, mine) in change.Set)
            {
                if (!ProfileFields.All.Contains(field))
                    continue;
                var now = ProfileFields.Upstream(table, field);
                if (ProfileFields.Same(now, mine))
                    items.Add(new ProfileDriftItem(table.TableName, field, ProfileDriftKinds.Redundant,
                        $"{table.TableName}: the Log Baseline now has {field} {ProfileFields.Text(now)} as well; the change can go.", mine, null, now));
                else if (change.Upstream is not null && change.Upstream.TryGetValue(field, out var was) && !ProfileFields.Same(was, now))
                    items.Add(new ProfileDriftItem(table.TableName, field, ProfileDriftKinds.Conflict,
                        $"{table.TableName}: the Log Baseline changed {field} from {ProfileFields.Text(was)} to {ProfileFields.Text(now)}; your profile says {ProfileFields.Text(mine)}.",
                        mine, was, now));
            }
        }

        foreach (var name in profile.Layer.Where(n => !baseline.Tables.ContainsKey(n) && !added.Contains(n)).Order(StringComparer.OrdinalIgnoreCase))
            items.Add(new ProfileDriftItem(name, null, ProfileDriftKinds.Gone,
                $"{name} in the profile layer is no longer in the Log Baseline {baseline.Info.DataVersion}: it is left out of the layer."));
        return items;
    }
}

/// <summary>
/// The profiles folder: &lt;data&gt;/_profiles/&lt;id&gt;.json, written atomically with a .bak like the tenant files.
/// The underscore keeps it out of the tenant list (aliases are lowercase letters, digits and dashes).
/// </summary>
public sealed partial class ProfileStore
{
    public const string FolderName = "_profiles";

    public ProfileStore(string dataRoot)
    {
        Folder = Path.Combine(Path.GetFullPath(dataRoot), FolderName);
    }

    public string Folder { get; }

    public static bool IsValidId(string? id) => id is not null && IdPattern().IsMatch(id);

    public string PathOf(string id) => IsValidId(id)
        ? Path.Combine(Folder, id + ".json")
        : throw new LogPriorityException($"'{id}' is not a profile id: use 1 to 64 lowercase letters, digits and dashes.") { HttpStatus = 400 };

    public bool Exists(string id) => IsValidId(id) && File.Exists(PathOf(id));

    public ProfileDocument? TryRead(string id) => Exists(id) ? JsonStore.ReadFile<ProfileDocument>(PathOf(id)) : null;

    /// <summary>Every profile file, sorted by id; a file that cannot be read comes with its error instead.</summary>
    public IReadOnlyList<(string Id, ProfileDocument? Profile, string? Error)> List()
    {
        if (!Directory.Exists(Folder))
            return [];
        var result = new List<(string, ProfileDocument?, string?)>();
        foreach (var path in Directory.GetFiles(Folder).Where(p => Path.GetExtension(p) == ".json").Order(StringComparer.Ordinal))
        {
            var id = Path.GetFileNameWithoutExtension(path);
            if (!IsValidId(id))
                continue;
            try
            {
                result.Add((id, JsonStore.ReadFile<ProfileDocument>(path), null));
            }
            catch (LogPriorityException ex)
            {
                result.Add((id, null, ex.Message));
            }
        }
        return result;
    }

    public void Write(ProfileDocument profile) => JsonStore.WriteFile(PathOf(profile.Id), profile);

    /// <returns>false when there was no such profile.</returns>
    public bool Delete(string id)
    {
        var path = PathOf(id);
        if (!File.Exists(path))
            return false;
        File.Delete(path);
        if (File.Exists(path + ".bak"))
            File.Delete(path + ".bak");
        return true;
    }

    [GeneratedRegex("^[a-z0-9-]{1,64}$")]
    private static partial Regex IdPattern();
}
