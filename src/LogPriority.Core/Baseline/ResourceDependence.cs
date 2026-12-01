using System.Text.Json;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Baseline;

/// <summary>
/// baseline-extensions/resource-dependence.json: LSP's own list of connectors and tables that only
/// apply when an Azure resource of a given type exists (lsp-assessment §2). Not part of the Log
/// Baseline; kept apart from the vendored snapshot.
/// </summary>
public sealed record ResourceDependenceFile
{
    public int SchemaVersion { get; init; }
    public string? Description { get; init; }
    public IReadOnlyList<ResourceDependence> Entries { get; init; } = [];
}

/// <param name="ConnectorOrTable">A connector name or a table name of the baseline catalog.</param>
/// <param name="ResourceTypes">Azure resource types (lowercase, as Azure Resource Graph reports them).</param>
public sealed record ResourceDependence(string ConnectorOrTable, IReadOnlyList<string> ResourceTypes, string? Note = null);

public static class ResourceDependenceLoader
{
    public const string FileName = "resource-dependence.json";
    public const string FolderName = "baseline-extensions";

    private static readonly object CacheLock = new();
    private static (string Path, DateTime Written, ResourceDependenceFile File)? _cache;

    /// <summary>
    /// The file for a loaded snapshot: baseline-extensions/ two levels above the snapshot folder (the
    /// repository: baseline/log-baseline → baseline-extensions; the image: /app/baseline/log-baseline →
    /// /app/baseline-extensions), else found above the binary or the current folder. Cached per path.
    /// </summary>
    public static ResourceDependenceFile LoadFor(string baselineDirectory)
    {
        var path = Find(baselineDirectory);
        var written = File.GetLastWriteTimeUtc(path);
        lock (CacheLock)
        {
            if (_cache is { } cached && cached.Path == path && cached.Written == written)
                return cached.File;
            var file = Load(path);
            _cache = (path, written, file);
            return file;
        }
    }

    public static string Find(string baselineDirectory)
    {
        var next = Path.GetFullPath(Path.Combine(baselineDirectory, "..", "..", FolderName, FileName));
        if (File.Exists(next))
            return next;
        foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, FolderName, FileName);
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        throw new LogPriorityException($"Could not find {FolderName}/{FileName} next to the Log Baseline snapshot ({baselineDirectory}).");
    }

    /// <summary>Reads the file strictly (it is LSP's own: an unknown property is a mistake).</summary>
    public static ResourceDependenceFile Load(string path)
    {
        if (!File.Exists(path))
            throw new LogPriorityException($"{path} is missing.");
        try
        {
            var file = JsonSerializer.Deserialize<ResourceDependenceFile>(File.ReadAllBytes(path), Json.StrictOptions)
                       ?? throw new LogPriorityException($"{path} is empty.");
            if (file.SchemaVersion != Model.Documents.SchemaVersion)
                throw new LogPriorityException($"{path} must have \"schemaVersion\": {Model.Documents.SchemaVersion}.");
            return file;
        }
        catch (JsonException ex)
        {
            throw new LogPriorityException($"{path} is not valid: {ex.Message}", ex);
        }
    }
}
