using LogPriority.Core.Clients;
using LogPriority.Core.Model;

namespace LogPriority.Core.Inventory;

/// <summary>When a failed query may be split to find the one table that breaks it.</summary>
internal static class QueryFailures
{
    /// <summary>
    /// A 4xx that is about the query (a semantic error, an unknown table): splitting finds the culprit.
    /// Not a refusal (401/403: the whole source is refused), not throttling (429), not a server or
    /// network problem: those stop the stage or the job instead.
    /// </summary>
    public static bool IsAboutTheQuery(LogPriorityException ex) =>
        ex.HttpStatus is >= 400 and < 500 and not (401 or 403 or 429);

    public static string FirstLine(string text) => text.Split('\n')[0].Trim();
}

/// <summary>
/// Stage 3: counts rows of workspace tables that Usage did not report. Analytics tables in batches of
/// 20 (free); Basic and Auxiliary tables one per query through /search (billed per GB scanned, so the
/// caller only passes them when the user turned that on). A batch that fails because of its query is
/// split in halves down to single tables, so one bad table does not hide the others: that table gets
/// <c>activity.error</c>.
/// </summary>
public sealed class TableProber
{
    public const int BatchSize = 20;

    /// <summary>The /search endpoint covers at most 30 days.</summary>
    public const int MaxSearchDays = 30;

    private readonly LogAnalyticsClient _client;
    private readonly Action<string> _log;

    public TableProber(LogAnalyticsClient client, Action<string> log)
    {
        _client = client;
        _log = log;
    }

    /// <summary>Probe results by table name; a table probed without rows gets <c>rows: 0</c> (confirmed empty).</summary>
    public async Task<Dictionary<string, TableActivity>> ProbeAnalyticsAsync(
        string workspaceId, string workspaceName, IReadOnlyList<string> tables, int activityDays, List<string> warnings, CancellationToken cancellationToken)
    {
        var results = new Dictionary<string, TableActivity>(StringComparer.OrdinalIgnoreCase);
        foreach (var batch in tables.Chunk(BatchSize))
            await ProbeBatchAsync(workspaceId, workspaceName, batch, activityDays, results, warnings, cancellationToken);
        return results;
    }

    private async Task ProbeBatchAsync(string workspaceId, string workspaceName, IReadOnlyList<string> batch, int activityDays,
        Dictionary<string, TableActivity> results, List<string> warnings, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        QueryResult result;
        try
        {
            result = await _client.QueryAsync(workspaceId, InventoryQueries.ProbeBatch(batch, activityDays),
                InventoryQueries.Timespan(activityDays), $"Probe {batch.Count} tables ({workspaceName})", cancellationToken);
        }
        catch (LogPriorityException ex) when (QueryFailures.IsAboutTheQuery(ex))
        {
            if (batch.Count == 1)
            {
                results[batch[0]] = new TableActivity { Source = ActivitySources.Probe, Error = QueryFailures.FirstLine(ex.Message) };
                _log($"  {workspaceName}: probe of {batch[0]} failed: {QueryFailures.FirstLine(ex.Message)}");
                return;
            }
            // One table breaks the whole union: find it by halving.
            var half = batch.Count / 2;
            await ProbeBatchAsync(workspaceId, workspaceName, batch.Take(half).ToList(), activityDays, results, warnings, cancellationToken);
            await ProbeBatchAsync(workspaceId, workspaceName, batch.Skip(half).ToList(), activityDays, results, warnings, cancellationToken);
            return;
        }
        if (result.PartialError is { } partial)
            warnings.Add($"{workspaceName}: a probe returned a partial result ({partial}); counts may be low.");
        Record(batch, result, results);
    }

    /// <summary>Basic / Auxiliary tables, one /search query each (at most 30 days).</summary>
    public async Task<Dictionary<string, TableActivity>> ProbeLowCostAsync(
        string workspaceId, string workspaceName, IReadOnlyList<string> tables, int activityDays, List<string> warnings, CancellationToken cancellationToken)
    {
        var days = Math.Min(activityDays, MaxSearchDays);
        var results = new Dictionary<string, TableActivity>(StringComparer.OrdinalIgnoreCase);
        foreach (var table in tables)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var result = await _client.SearchAsync(workspaceId, InventoryQueries.ProbeSingle(table, days),
                    InventoryQueries.Timespan(days), $"Probe {table} ({workspaceName}, billed per GB scanned)", cancellationToken);
                if (result.PartialError is { } partial)
                    warnings.Add($"{workspaceName}: the probe of {table} returned a partial result ({partial}).");
                Record([table], result, results);
            }
            catch (LogPriorityException ex) when (QueryFailures.IsAboutTheQuery(ex))
            {
                results[table] = new TableActivity { Source = ActivitySources.Probe, Error = QueryFailures.FirstLine(ex.Message) };
            }
        }
        return results;
    }

    private static void Record(IReadOnlyList<string> batch, QueryResult result, Dictionary<string, TableActivity> results)
    {
        var byTable = result.Rows.Where(r => r.Text("Table") is not null)
            .GroupBy(r => r.Text("Table")!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var table in batch)
        {
            results[table] = byTable.TryGetValue(table, out var row)
                ? new TableActivity
                {
                    Source = ActivitySources.Probe,
                    Rows = row.Long("Rows") ?? 0,
                    FirstSeen = row.Timestamp("First"),
                    LastSeen = row.Timestamp("Last"),
                }
                : new TableActivity { Source = ActivitySources.Probe, Rows = 0 };
        }
    }
}

/// <summary>Advanced hunting's quota is used up: the stage fails with this, the tables measured so far are kept.</summary>
public sealed class HuntingQuotaException(string message) : LogPriorityException(message)
{
}

/// <summary>
/// Stage 6: row count and newest row of Defender XDR tables through advanced hunting, 10 tables per
/// query, over <c>Timespan = P{days}D</c>. On 429 it waits for Retry-After (30 s when the service does
/// not say) until <see cref="WaitBudget"/> is spent, then gives up with <see cref="HuntingQuotaException"/>.
/// (The HTTP pipeline has already retried each call a few times by then.) A batch that fails because
/// of its query is split down to single tables, like the probes.
/// </summary>
public sealed class XdrActivityReader
{
    public const int BatchSize = 10;
    public static readonly TimeSpan DefaultRetryAfter = TimeSpan.FromSeconds(30);

    private readonly HuntingClient _client;
    private readonly Action<string> _log;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private TimeSpan _waited;

    /// <param name="delay">For tests: how to wait (default Task.Delay).</param>
    public XdrActivityReader(HuntingClient client, Action<string> log, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _client = client;
        _log = log;
        _delay = delay ?? Task.Delay;
    }

    /// <summary>Total time spent waiting for the quota before the stage gives up.</summary>
    public TimeSpan WaitBudget { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Fills <paramref name="results"/> as batches complete, so a caller that catches
    /// <see cref="HuntingQuotaException"/> keeps what was measured before the quota ran out.
    /// </summary>
    public async Task ReadAsync(IReadOnlyList<HuntingTableInfo> tables, int days, Dictionary<string, TableActivity> results, CancellationToken cancellationToken)
    {
        foreach (var batch in tables.Where(t => t.TimeColumn is not null).Chunk(BatchSize))
            await ReadBatchAsync(batch, days, results, cancellationToken);
    }

    private async Task ReadBatchAsync(IReadOnlyList<HuntingTableInfo> batch, int days, Dictionary<string, TableActivity> results, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            QueryResult result;
            try
            {
                result = await _client.RunAsync(InventoryQueries.HuntingBatch(batch.Select(t => (t.Name, t.TimeColumn!)).ToList()),
                    InventoryQueries.Timespan(days), $"Count rows of {batch.Count} Defender XDR tables", cancellationToken);
            }
            catch (LogPriorityException ex) when (ex.HttpStatus == 429)
            {
                var wait = ex.RetryAfter ?? DefaultRetryAfter;
                if (_waited + wait > WaitBudget)
                    throw new HuntingQuotaException(
                        "Advanced hunting quota used up, try again in 15 minutes. The Defender XDR tables measured so far are kept.")
                    {
                        HttpStatus = 429,
                        Hint = "Advanced hunting limits how much each tenant may query per 15 minutes. Collect again in 15 minutes.",
                    };
                _waited += wait;
                _log($"  advanced hunting is throttled, waiting {wait.TotalSeconds:0} s");
                await _delay(wait, cancellationToken);
                continue;
            }
            catch (LogPriorityException ex) when (QueryFailures.IsAboutTheQuery(ex))
            {
                if (batch.Count == 1)
                {
                    results[batch[0].Name] = new TableActivity { Source = ActivitySources.Hunting, Error = QueryFailures.FirstLine(ex.Message) };
                    _log($"  advanced hunting: {batch[0].Name} failed: {QueryFailures.FirstLine(ex.Message)}");
                    return;
                }
                var half = batch.Count / 2;
                await ReadBatchAsync(batch.Take(half).ToList(), days, results, cancellationToken);
                await ReadBatchAsync(batch.Skip(half).ToList(), days, results, cancellationToken);
                return;
            }

            var byTable = result.Rows.Where(r => r.Text("Table") is not null)
                .GroupBy(r => r.Text("Table")!, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            foreach (var table in batch)
            {
                results[table.Name] = byTable.TryGetValue(table.Name, out var row)
                    ? new TableActivity { Source = ActivitySources.Hunting, Rows = row.Long("Rows") ?? 0, LastSeen = row.Timestamp("Last") }
                    : new TableActivity { Source = ActivitySources.Hunting, Rows = 0 };
            }
            return;
        }
    }
}
