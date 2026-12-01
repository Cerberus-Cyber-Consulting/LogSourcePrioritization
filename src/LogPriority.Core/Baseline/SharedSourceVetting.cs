namespace LogPriority.Core.Baseline;

/// <summary>Whether a shared-source filter may be put into a query, and if not, why.</summary>
public sealed record VettingResult(bool Ok, string? Reason)
{
    public static readonly VettingResult Accepted = new(true, null);
    public static VettingResult Rejected(string reason) => new(false, reason);
}

/// <summary>
/// Decides whether the KQL filter of a shared-table source (<see cref="SharedSource.Filter"/>) is
/// safe to embed in a query on <paramref name="table"/>: a single boolean predicate over the table's
/// columns, no pipe, no ';', no let, no functions other than string and comparison operators
/// (lsp-inventory, stage 4).
/// </summary>
public interface IPredicateVetter
{
    VettingResult Vet(string table, string filter);
}

/// <summary>The shared sources that may be queried, and the ones skipped with their reason.</summary>
public sealed record VettedSharedSources(IReadOnlyList<SharedSource> Accepted, IReadOnlyList<(SharedSource Source, string Reason)> Rejected);

/// <summary>Runs every shared source through a vetter. A rejected filter skips that source only; it is never fatal.</summary>
public static class SharedSourceVetting
{
    /// <param name="warn">Receives one line per skipped source, naming its sourceId.</param>
    public static VettedSharedSources Vet(IEnumerable<SharedSource> sources, IPredicateVetter vetter, Action<string>? warn = null)
    {
        var accepted = new List<SharedSource>();
        var rejected = new List<(SharedSource, string)>();
        foreach (var source in sources)
        {
            VettingResult result;
            try
            {
                result = vetter.Vet(source.Table, source.Filter);
            }
            catch (Exception ex)
            {
                // A vetter bug must not take the other sources down with it.
                result = VettingResult.Rejected($"vetting failed: {ex.Message}");
            }
            if (result.Ok)
            {
                accepted.Add(source);
                continue;
            }
            var reason = result.Reason ?? "rejected";
            rejected.Add((source, reason));
            warn?.Invoke($"shared source {source.SourceId} ({source.Table}) skipped: its filter did not pass vetting ({reason}).");
        }
        return new VettedSharedSources(accepted, rejected);
    }
}
