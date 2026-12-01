using System.Text.Json;

namespace LogPriority.Core.Clients;

/// <summary>A table in the advanced hunting schema and the time column its activity is measured on (null: none found).</summary>
public sealed record HuntingTableInfo(string Name, string? TimeColumn);

/// <summary>
/// Stage 5 of collect: the tables advanced hunting offers, via Graph
/// <c>GET beta/security/getHuntingSchemaTables</c> (no workspaceId; paged with @odata.nextLink;
/// filtered to what the signed-in user may query). Only names and the time column are kept.
/// </summary>
public sealed class HuntingSchemaClient
{
    public const string Url = ApiConnection.GraphBase + "/beta/security/getHuntingSchemaTables";

    private static readonly ApiCall Call = new(
        "Read the advanced hunting schema",
        "Graph delegated permission ThreatHunting.Read.All (admin consent) and a Defender role with advanced hunting " +
        "(Security Reader, or Unified RBAC 'Security data basics (read)')");

    private readonly ApiConnection _api;

    public HuntingSchemaClient(ApiConnection api) => _api = api;

    public async Task<List<HuntingTableInfo>> ListAsync(CancellationToken cancellationToken)
    {
        var items = await _api.GetAllPagesAsync(_api.Graph, Url, "@odata.nextLink", Call, cancellationToken);
        return Read(items);
    }

    /// <summary>
    /// <c>value[]</c> of { name, columns[] { name, dataType } }. Defender XDR tables carry Timestamp,
    /// workspace tables TimeGenerated: Timestamp wins when a table has both. Names are unique (first wins).
    /// </summary>
    public static List<HuntingTableInfo> Read(IEnumerable<JsonElement> items)
    {
        var tables = new List<HuntingTableInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            if (ApiConnection.Text(item, "name") is not { Length: > 0 } name || !seen.Add(name))
                continue;
            var columns = ApiConnection.Path(item, "columns") is { ValueKind: JsonValueKind.Array } list
                ? list.EnumerateArray().Select(c => ApiConnection.Text(c, "name")).Where(c => c is not null).ToHashSet(StringComparer.Ordinal)
                : new HashSet<string?>();
            var timeColumn = columns.Contains("Timestamp") ? "Timestamp" : columns.Contains("TimeGenerated") ? "TimeGenerated" : null;
            tables.Add(new HuntingTableInfo(name, timeColumn));
        }
        return tables;
    }
}
