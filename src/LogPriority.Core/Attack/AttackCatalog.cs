using System.Text.Json;
using LogPriority.Core.Baseline;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Attack;

/// <summary>
/// attack/enterprise-attack.json: a pinned extract of MITRE ATT&amp;CK® Enterprise made by
/// tools/Update-Attack.ps1 (tactics, techniques, and the data components of each technique's detection
/// strategies). © The MITRE Corporation, reproduced and distributed with its permission under the ATT&amp;CK
/// Terms of Use; the notice and license travel with the file. Never downloaded at runtime.
/// </summary>
public sealed record AttackFile
{
    public int SchemaVersion { get; init; }
    public required AttackSource Source { get; init; }
    public required string Notice { get; init; }
    public required string License { get; init; }
    public required string Changes { get; init; }
    public IReadOnlyList<AttackTacticRecord> Tactics { get; init; } = [];
    public IReadOnlyList<AttackDataComponentRecord> DataComponents { get; init; } = [];
    public IReadOnlyList<AttackTechniqueRecord> Techniques { get; init; } = [];
}

public sealed record AttackSource(string Name, string Version, string Url, string Sha256, string Modified, string ExtractedOn);

public sealed record AttackTacticRecord(string Id, string ShortName, string Name);

public sealed record AttackDataComponentRecord(string Id, string Name);

/// <param name="Parent">The parent technique's id for a sub-technique (T1059 for T1059.001), else null.</param>
/// <param name="Analytics">The analytics of its detection strategies: platforms and the data components each needs.</param>
public sealed record AttackTechniqueRecord(
    string Id, string Name, IReadOnlyList<string> Tactics, IReadOnlyList<string> Platforms, string? Parent, IReadOnlyList<AttackAnalyticRecord> Analytics)
{
    /// <summary>Every data component any of its analytics uses.</summary>
    public IEnumerable<string> DataComponents() => Analytics.SelectMany(a => a.DataComponents).Distinct(StringComparer.Ordinal);
}

/// <summary>One MITRE analytic, reduced to what it runs on and the data it needs.</summary>
public sealed record AttackAnalyticRecord(IReadOnlyList<string> Platforms, IReadOnlyList<string> DataComponents);

/// <summary>baseline-extensions/attack-component-aliases.json: LSP's own bridge from the Log Baseline's component names to ATT&amp;CK's.</summary>
public sealed record AttackAliasFile
{
    public int SchemaVersion { get; init; }
    public string? Description { get; init; }
    public IReadOnlyDictionary<string, string> Aliases { get; init; } = new Dictionary<string, string>();
}

/// <summary>The ATT&amp;CK extract with the alias bridge: what the assessment needs to map covered data components to techniques.</summary>
public sealed class AttackCatalog(AttackFile file, AttackAliasFile aliases)
{
    public AttackFile File { get; } = file;
    public IReadOnlyDictionary<string, string> Aliases { get; } = aliases.Aliases;

    /// <summary>The ATT&amp;CK name of a Log Baseline component: its alias, else the part after "Data source:".</summary>
    public string AttackName(string baselineComponent)
    {
        if (Aliases.TryGetValue(baselineComponent, out var alias))
            return alias;
        var colon = baselineComponent.IndexOf(':');
        return colon >= 0 ? baselineComponent[(colon + 1)..].Trim() : baselineComponent.Trim();
    }

    /// <summary>"https://attack.mitre.org/techniques/T1059/001/".</summary>
    public static string TechniqueUrl(string id) => $"https://attack.mitre.org/techniques/{id.Replace('.', '/')}/";
}

public static class AttackCatalogLoader
{
    public const string FolderName = "attack";
    public const string FileName = "enterprise-attack.json";
    public const string AliasFileName = "attack-component-aliases.json";

    private static readonly object CacheLock = new();
    private static (string Path, DateTime Written, AttackCatalog Catalog)? _cache;

    /// <summary>
    /// The extract for a loaded baseline snapshot: attack/ two levels above the snapshot folder (repository
    /// and image alike), else found above the binary or the current folder. Null when there is none: the
    /// technique view is then left out of the assessment, nothing else changes.
    /// </summary>
    public static AttackCatalog? TryLoadFor(string baselineDirectory)
    {
        var path = Find(baselineDirectory, FolderName, FileName);
        if (path is null)
            return null;
        var written = System.IO.File.GetLastWriteTimeUtc(path);
        lock (CacheLock)
        {
            if (_cache is { } cached && cached.Path == path && cached.Written == written)
                return cached.Catalog;
            var aliasPath = Find(baselineDirectory, ResourceDependenceLoader.FolderName, AliasFileName);
            var catalog = new AttackCatalog(Load<AttackFile>(path), aliasPath is null ? new AttackAliasFile() : Load<AttackAliasFile>(aliasPath));
            _cache = (path, written, catalog);
            return catalog;
        }
    }

    private static string? Find(string baselineDirectory, string folder, string file)
    {
        var next = Path.GetFullPath(Path.Combine(baselineDirectory, "..", "..", folder, file));
        if (System.IO.File.Exists(next))
            return next;
        foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
            for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, folder, file);
                if (System.IO.File.Exists(candidate))
                    return candidate;
            }
        return null;
    }

    /// <summary>Strict: both files are produced by LSP (an unknown property is a mistake).</summary>
    public static T Load<T>(string path) where T : class
    {
        try
        {
            var value = JsonSerializer.Deserialize<T>(System.IO.File.ReadAllBytes(path), Json.StrictOptions)
                        ?? throw new LogPriorityException($"{path} is empty.");
            var version = value switch { AttackFile f => f.SchemaVersion, AttackAliasFile a => a.SchemaVersion, _ => Model.Documents.SchemaVersion };
            if (version != Model.Documents.SchemaVersion)
                throw new LogPriorityException($"{path} must have \"schemaVersion\": {Model.Documents.SchemaVersion}.");
            return value;
        }
        catch (JsonException ex)
        {
            throw new LogPriorityException($"{path} is not valid: {ex.Message}", ex);
        }
    }
}
