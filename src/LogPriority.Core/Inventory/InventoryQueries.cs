using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace LogPriority.Core.Inventory;

/// <summary>
/// Every KQL text the collect job sends (lsp-inventory). The only values put into a query are table
/// names that came from ARM or the hunting schema and pass <see cref="IsSafeTableName"/>, the column
/// names Timestamp / TimeGenerated, the constant columns of <see cref="SourceDimensions"/>, vetted
/// shared-source filters, and day counts (integers). Nothing else is interpolated. The tests compare
/// the exact strings, so a change here is a deliberate one.
/// </summary>
public static partial class InventoryQueries
{
    /// <summary>A table name that may be put into KQL: letters, digits and underscores only.</summary>
    public static bool IsSafeTableName(string? name) => name is { Length: > 0 and <= 256 } && SafeName().IsMatch(name);

    /// <summary>Stage 2: one row per table (DataType) with volumes and hours in the activity window.</summary>
    /// <remarks>
    /// Quantity is MB; GB is 10^9 bytes like Azure billing (÷ 1000). <c>Plan</c> exists in Usage since
    /// mid-May 2026; <c>column_ifexists</c> keeps the query valid on a workspace that has no such column
    /// yet (VERIFY 2 and 7).
    /// </remarks>
    public static string Usage(int activityDays, int recentDays) =>
        $"""
        Usage
        | where TimeGenerated > ago({Days(activityDays)}d)
        | extend Plan = column_ifexists("Plan", "")
        | summarize GB = sum(Quantity) / 1000., BillableGB = sumif(Quantity, IsBillable == true) / 1000.,
            FirstHour = min(StartTime), LastHour = max(EndTime), ActiveDays = dcount(bin(StartTime, 1d)),
            RecentGB = sumif(Quantity, StartTime > ago({Days(recentDays)}d)) / 1000.,
            Plan = take_any(Plan), Solution = take_any(Solution)
            by DataType
        """;

    /// <summary>
    /// Stage 3, Analytics plan: up to 20 tables in one query (free). <c>isfuzzy=true</c> tolerates a
    /// table without a data store yet; only tables with rows come back.
    /// </summary>
    public static string ProbeBatch(IReadOnlyList<string> tables, int activityDays)
    {
        var text = new StringBuilder("union isfuzzy=true\n");
        for (var i = 0; i < tables.Count; i++)
        {
            var table = Name(tables[i]);
            text.Append($"  ({table} | where TimeGenerated > ago({Days(activityDays)}d)\n")
                .Append($"     | summarize Rows = count(), First = min(TimeGenerated), Last = max(TimeGenerated) | extend Table = \"{table}\")")
                .Append(i < tables.Count - 1 ? ",\n" : "\n");
        }
        return text.Append("| where Rows > 0").ToString();
    }

    /// <summary>
    /// Stage 3, Basic and Auxiliary plan (opt-in, billed per GB scanned): one table per query through
    /// the /search endpoint. VERIFY 14: whether union over several such tables is allowed.
    /// </summary>
    public static string ProbeSingle(string table, int activityDays)
    {
        var name = Name(table);
        return $"""
            {name}
            | where TimeGenerated > ago({Days(activityDays)}d)
            | summarize Rows = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
            | extend Table = "{name}"
            """;
    }

    /// <summary>
    /// Stage 6: up to 10 Defender XDR tables per advanced hunting query, count and newest row only.
    /// No time filter in the query: the request's Timespan limits the window, and Microsoft warns that
    /// a filter can make the service read the copy streamed to Sentinel instead (VERIFY 15).
    /// </summary>
    public static string HuntingBatch(IReadOnlyList<(string Table, string TimeColumn)> tables)
    {
        var text = new StringBuilder("union isfuzzy=true\n");
        for (var i = 0; i < tables.Count; i++)
        {
            var table = Name(tables[i].Table);
            var column = tables[i].TimeColumn is "Timestamp" or "TimeGenerated"
                ? tables[i].TimeColumn
                : throw new ArgumentException($"Unexpected time column '{tables[i].TimeColumn}'.", nameof(tables));
            text.Append($"  ({table} | summarize Rows = count(), Last = max({column}) | extend Table = \"{table}\")")
                .Append(i < tables.Count - 1 ? ",\n" : "");
        }
        return text.ToString();
    }

    /// <summary>The shared tables and the two columns the unmatched rows are grouped by.</summary>
    public static readonly IReadOnlyDictionary<string, (string First, string Second)> SharedTables =
        new Dictionary<string, (string, string)>(StringComparer.Ordinal)
        {
            ["CommonSecurityLog"] = ("DeviceVendor", "DeviceProduct"),
            ["Syslog"] = ("Facility", "ProcessName"),
        };

    public const string Unmatched = "unmatched";

    /// <summary>
    /// Stage 4: rows, GB and newest row per source inside a shared table. <c>case()</c> assigns a row
    /// to the <b>first</b> matching source, in the baseline's file order; rows no source matches are
    /// "unmatched". The filters must come from <see cref="Baseline.VettedSharedSources.Accepted"/>:
    /// they are put into the query as written, each in parentheses.
    /// </summary>
    public static string SharedSources(string table, IReadOnlyList<Baseline.SharedSource> vettedSources, int activityDays) =>
        $"""
        {SharedTable(table)}
        | where TimeGenerated > ago({Days(activityDays)}d)
        {SourceColumn(table, vettedSources)}
        | summarize Rows = count(), GB = sum(_BilledSize) / 1e9, Last = max(TimeGenerated) by LspSource
        """;

    /// <summary>Stage 4: the 20 biggest groups of rows that match no source (what is not classified).</summary>
    public static string SharedSourcesUnmatched(string table, IReadOnlyList<Baseline.SharedSource> vettedSources, int activityDays)
    {
        var (first, second) = SharedTables[SharedTable(table)];
        return $"""
            {table}
            | where TimeGenerated > ago({Days(activityDays)}d)
            {SourceColumn(table, vettedSources)}
            | where LspSource == "{Unmatched}"
            | summarize Rows = count() by {first}, {second}
            | top 20 by Rows
            """;
    }

    // ------------------------------------------------------------------ stage 7: log sources per table

    /// <summary>
    /// Stage 7, a workspace table: per dimension of <see cref="SourceDimensions"/> the distinct non-empty values
    /// of its column in the window (<c>S{i}</c>) and in the last <paramref name="recentDays"/> (<c>R{i}</c>). Counts
    /// only; the values never leave the workspace. Precision level 4 of dcount (error below 0.2 %; small counts are exact).
    /// </summary>
    public static string SourceCounts(string table, IReadOnlyList<SourceDimension> dimensions, int days, int recentDays) =>
        $"""
        {Name(table)}
        | where TimeGenerated > ago({Days(days)}d)
        | summarize {CountColumns(table, dimensions, "TimeGenerated", recentDays)}
        """;

    /// <summary>Stage 7, a shared table: the same counts per source inside it, with stage 4's <c>case()</c> (vetted filters only).</summary>
    public static string SharedSourceCounts(string table, IReadOnlyList<Baseline.SharedSource> vettedSources, IReadOnlyList<SourceDimension> dimensions, int days, int recentDays) =>
        $"""
        {SharedTable(table)}
        | where TimeGenerated > ago({Days(days)}d)
        {SourceColumn(table, vettedSources)}
        | summarize {CountColumns(table, dimensions, "TimeGenerated", recentDays)} by LspSource
        """;

    /// <summary>
    /// Stage 7, Defender XDR tables in advanced hunting: up to 10 tables per query, no time filter (the request's
    /// Timespan sets the window, as in stage 6), the recent count on the table's own time column.
    /// </summary>
    public static string HuntingSourceCounts(IReadOnlyList<(string Table, string TimeColumn, IReadOnlyList<SourceDimension> Dimensions)> tables, int recentDays)
    {
        var text = new StringBuilder("union isfuzzy=true\n");
        for (var i = 0; i < tables.Count; i++)
        {
            var (table, column, dimensions) = tables[i];
            if (column is not ("Timestamp" or "TimeGenerated"))
                throw new ArgumentException($"Unexpected time column '{column}'.", nameof(tables));
            text.Append($"  ({Name(table)} | summarize {CountColumns(table, dimensions, column, recentDays)} | extend Table = \"{table}\")")
                .Append(i < tables.Count - 1 ? ",\n" : "");
        }
        return text.ToString();
    }

    private static string CountColumns(string table, IReadOnlyList<SourceDimension> dimensions, string timeColumn, int recentDays)
    {
        if (dimensions.Count == 0)
            throw new ArgumentException($"{table} has no source dimensions.", nameof(dimensions));
        return string.Join(", ", dimensions.Select((d, i) =>
        {
            if (!SourceDimensions.IsSafe(d) || !string.Equals(d.Table, table, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"'{d.Key}' is not a source dimension of {table}.", nameof(dimensions));
            return $"S{i} = dcountif({d.Column}, isnotempty({d.Column}), 4), R{i} = dcountif({d.Column}, isnotempty({d.Column}) and {timeColumn} > ago({Days(recentDays)}d), 4)";
        }));
    }

    private static string SourceColumn(string table, IReadOnlyList<Baseline.SharedSource> sources)
    {
        var ofTable = sources.Where(s => s.Table == table).ToList();
        if (ofTable.Count == 0)
            return $"| extend LspSource = \"{Unmatched}\"";
        var text = new StringBuilder("| extend LspSource = case(\n");
        foreach (var source in ofTable)
        {
            if (!SourceIdPattern().IsMatch(source.SourceId) || source.SourceId == Unmatched)
                throw new ArgumentException($"'{source.SourceId}' is not a valid sourceId.", nameof(sources));
            text.Append($"    ({source.Filter}), \"{source.SourceId}\",\n");
        }
        return text.Append($"    \"{Unmatched}\")").ToString();
    }

    private static string SharedTable(string table) =>
        SharedTables.ContainsKey(table) ? table : throw new ArgumentException($"'{table}' is not a shared table.", nameof(table));

    [GeneratedRegex("^[a-z0-9-]+$")]
    private static partial Regex SourceIdPattern();

    /// <summary>ISO-8601 duration for a whole number of days (P30D).</summary>
    public static string Timespan(int days) => $"P{Days(days)}D";

    private static string Name(string table) =>
        IsSafeTableName(table) ? table : throw new ArgumentException($"'{table}' is not a safe table name.", nameof(table));

    private static string Days(int days) =>
        days is >= 1 and <= 3650 ? days.ToString(CultureInfo.InvariantCulture) : throw new ArgumentOutOfRangeException(nameof(days));

    [GeneratedRegex("^[A-Za-z0-9_]+$")]
    private static partial Regex SafeName();
}
