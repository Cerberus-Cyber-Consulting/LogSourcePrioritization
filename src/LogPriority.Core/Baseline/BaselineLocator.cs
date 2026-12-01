namespace LogPriority.Core.Baseline;

/// <summary>Where the vendored snapshot is: LOGPRIORITY_BASELINE (or --baseline), else baseline/log-baseline found
/// next to the binary or above it (the repository when running from source), else the same from the current folder.</summary>
public static class BaselineLocator
{
    public static readonly string RelativePath = Path.Combine("baseline", "log-baseline");

    public static string Find(string? configured)
    {
        if (configured is not null)
            return Path.GetFullPath(configured);
        foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, RelativePath);
                if (File.Exists(Path.Combine(candidate, "data", "manifest.json")))
                    return candidate;
            }
        }
        throw new LogPriorityException(
            "Could not find the Log Baseline snapshot (baseline/log-baseline). Run from the repository, pass --baseline <dir> or set LOGPRIORITY_BASELINE.");
    }
}
