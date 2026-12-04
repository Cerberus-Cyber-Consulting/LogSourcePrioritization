using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogPriority.Core.Model;

/// <summary>
/// applicability.json — the user's decisions, see schemas/applicability.schema.json and the
/// lsp-assessment skill (§7). Missing file = no decisions.
/// </summary>
public sealed record ApplicabilityDocument
{
    public int SchemaVersion { get; init; } = Documents.SchemaVersion;
    public required string Alias { get; init; }
    public required DateTime UpdatedAt { get; init; }

    /// <summary>Connector name (as in the baseline catalog) → the user's decision.</summary>
    public Dictionary<string, ConnectorDecision> Connectors { get; init; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Log Horizon-compatible classification records that override or add catalog tables. Kept as raw
    /// JSON until the assessment engine (M4) types and validates them against the upstream field enums.
    /// </summary>
    public List<JsonElement> CustomClassifications { get; init; } = new();

    public List<Dismissal> Dismissed { get; init; } = new();

    /// <summary>
    /// Table name ("WindowsEvent") or shared-table source key ("CommonSecurityLog:fortigate") → how many log
    /// sources should send to it. The assessment compares it with the distinct sources collect counted and
    /// gives a covered table only that share of its points. Optional (older files have none).
    /// </summary>
    public Dictionary<string, SourceExpectation> ExpectedSources { get; init; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Table name ("AADRiskyUsers") or shared-table source key ("CommonSecurityLog:fortigate") → the user says
    /// ingestion is configured. For quiet tables: without data in the window the table is "configured" (covered,
    /// counted apart); with older data it is treated as low-cadence (active, not stale). Optional (older files have none).
    /// </summary>
    public Dictionary<string, ConfiguredMark> ConfiguredTables { get; init; } = new(StringComparer.Ordinal);
}

/// <summary>The user's statement that ingestion is configured for one table or shared-table source.</summary>
public sealed record ConfiguredMark
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; init; }

    public required DateTime DecidedAt { get; init; }
}

/// <summary>The user's expected number of log sources for one table or shared-table source.</summary>
public sealed record SourceExpectation
{
    /// <summary>A dimension id of the table in LogPriority.Core.Inventory.SourceDimensions (computers, subscriptions, devices, …).</summary>
    public required string Dimension { get; init; }

    /// <summary>How many should send data: 1 to <c>ApplicabilityValidator.MaxExpectedSources</c>.</summary>
    public required int Count { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; init; }

    public required DateTime DecidedAt { get; init; }
}

public sealed record ConnectorDecision
{
    /// <summary><see cref="ConnectorStates"/>: in-use or not-in-use.</summary>
    public required string State { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; init; }

    public required DateTime DecidedAt { get; init; }
}

public static class ConnectorStates
{
    public const string InUse = "in-use";
    public const string NotInUse = "not-in-use";

    public static readonly IReadOnlyList<string> All = new[] { InUse, NotInUse };
}

/// <summary>A dismissed recommendation: kept in the assessment, hidden by default.</summary>
public sealed record Dismissal
{
    /// <summary>Recommendation id: 16 lowercase hex characters.</summary>
    public required string Id { get; init; }
    public required string Reason { get; init; }
    public required DateTime At { get; init; }
}
