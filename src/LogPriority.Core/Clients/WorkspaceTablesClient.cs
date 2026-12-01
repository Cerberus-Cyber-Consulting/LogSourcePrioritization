using System.Globalization;
using System.Text.Json;
using LogPriority.Core.Model;

namespace LogPriority.Core.Clients;

/// <summary>
/// One table definition as the ARM tables API reports it (configuration only: no columns, LSP does
/// not need them). Retention -1 means "inherits the workspace retention" (resolved by the caller).
/// </summary>
public sealed record WorkspaceTableInfo(
    string Name, string? Plan, int? RetentionInDays, int? TotalRetentionInDays, int? ArchiveRetentionInDays,
    DateTime? LastPlanModifiedDate, string? ProvisioningState, string? TableType, string? TableSubType,
    List<string>? Solutions, List<string>? Categories);

/// <summary>Stage 1 of collect: the tables of a Log Analytics workspace (ARM) and the workspace's own retention.</summary>
public sealed class WorkspaceTablesClient
{
    public const string ApiVersion = "2026-03-01";

    private static readonly ApiCall TablesCall = new(
        "List workspace tables",
        "Log Analytics Reader (or Microsoft Sentinel Reader) on the workspace (ARM user_impersonation)");

    private static readonly ApiCall WorkspaceCall = new(
        "Read workspace",
        "Log Analytics Reader (or Microsoft Sentinel Reader) on the workspace (ARM user_impersonation)");

    private readonly ApiConnection _api;

    public WorkspaceTablesClient(ApiConnection api) => _api = api;

    /// <summary>Every table definition of the workspace, following nextLink (2026-03-01 pages; 2025-02-01 did not).</summary>
    public async Task<List<WorkspaceTableInfo>> ListAsync(WorkspaceRef workspace, CancellationToken cancellationToken)
    {
        var url = $"{ApiConnection.ArmBase}{WorkspaceResourceId.From(workspace).Path}/tables?api-version={ApiVersion}";
        var items = await _api.GetAllPagesAsync(_api.Arm, url, "nextLink",
            TablesCall with { Label = $"List workspace tables ({workspace.WorkspaceName})" }, cancellationToken);
        return items.Select(Read).Where(t => t is not null).Select(t => t!).ToList();
    }

    /// <summary>The workspace's own <c>properties.retentionInDays</c>: what tables with retention -1 inherit.</summary>
    public async Task<int?> GetWorkspaceRetentionAsync(WorkspaceRef workspace, CancellationToken cancellationToken)
    {
        var url = $"{ApiConnection.ArmBase}{WorkspaceResourceId.From(workspace).Path}?api-version={ApiVersion}";
        using var json = await _api.GetJsonAsync(_api.Arm, url, WorkspaceCall with { Label = $"Read workspace {workspace.WorkspaceName}" }, cancellationToken);
        return Int(ApiConnection.Path(json.RootElement, "properties", "retentionInDays"));
    }

    /// <summary>One item of <c>value[]</c>; null when it has no name.</summary>
    public static WorkspaceTableInfo? Read(JsonElement item)
    {
        if (ApiConnection.Text(item, "name") is not { Length: > 0 } name)
            return null;
        JsonElement? P(params string[] path) => ApiConnection.Path(item, ["properties", .. path]);
        return new WorkspaceTableInfo(
            name,
            P("plan") is { ValueKind: JsonValueKind.String } plan ? plan.GetString() : null,
            Int(P("retentionInDays")),
            Int(P("totalRetentionInDays")),
            Int(P("archiveRetentionInDays")),
            P("lastPlanModifiedDate") is { ValueKind: JsonValueKind.String } changed
                && DateTimeOffset.TryParse(changed.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
                ? at.UtcDateTime : null,
            P("provisioningState") is { ValueKind: JsonValueKind.String } state ? state.GetString() : null,
            P("schema", "tableType") is { ValueKind: JsonValueKind.String } type ? type.GetString() : null,
            P("schema", "tableSubType") is { ValueKind: JsonValueKind.String } subType ? subType.GetString() : null,
            Strings(P("schema", "solutions")),
            Strings(P("schema", "categories")));
    }

    private static int? Int(JsonElement? value) =>
        value is { ValueKind: JsonValueKind.Number } number && number.TryGetInt32(out var result) ? result : null;

    private static List<string>? Strings(JsonElement? value) =>
        value is { ValueKind: JsonValueKind.Array } list
            ? list.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList()
            : null;
}
