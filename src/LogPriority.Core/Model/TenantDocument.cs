using System.Text.Json.Serialization;

namespace LogPriority.Core.Model;

/// <summary>tenant.json — see schemas/tenant.schema.json.</summary>
public sealed record TenantDocument
{
    public int SchemaVersion { get; init; } = Documents.SchemaVersion;
    public required string Alias { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TenantId { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DisplayName { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<WorkspaceRef>? Workspaces { get; init; }

    public required AuthSettings Auth { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public TenantDefaults? Defaults { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Demo { get; init; }
}

public sealed record WorkspaceRef
{
    public required string SubscriptionId { get; init; }
    public required string ResourceGroup { get; init; }
    public required string WorkspaceName { get; init; }
    /// <summary>Log Analytics workspace (customer) ID, a GUID.</summary>
    public required string WorkspaceId { get; init; }
}

public sealed record AuthSettings
{
    /// <summary><see cref="AuthModes"/>: pkce, microsoft-apps or offline.</summary>
    public required string Mode { get; init; }

    /// <summary>Application (client) id of the user's own app registration (pkce only). Not a secret.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientId { get; init; }
}

public static class AuthModes
{
    /// <summary>Browser sign-in (authorization code + PKCE) with the user's own app registration (recommended).</summary>
    public const string Pkce = "pkce";

    /// <summary>
    /// Quick start without an app registration: the same browser sign-in through Microsoft's public
    /// apps (Graph Command Line Tools for Graph, Azure PowerShell for ARM and Log Analytics). No clientId.
    /// </summary>
    public const string MicrosoftApps = "microsoft-apps";

    /// <summary>Demo data: nothing to sign in to.</summary>
    public const string Offline = "offline";
}

/// <summary>
/// Per-tenant windows and switches (Settings page, wizard's collect step). Null = the default in
/// <see cref="Defaults"/>; <c>TenantOperation.ApplySettings</c> checks the ranges.
/// </summary>
public sealed record TenantDefaults
{
    /// <summary>Window in which a table "receives data" (Usage and probes), 1–90 days.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? ActivityDays { get; init; }

    /// <summary>A table with data in the activity window but none in the last recentDays is stale. 1 to activityDays.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RecentDays { get; init; }

    /// <summary>Advanced hunting window for Defender XDR tables, 1–30 days (advanced hunting keeps 30 days).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? XdrActivityDays { get; init; }

    /// <summary><see cref="BaselineLayers"/>: the layer coverage is headlined against ("profile": the selected profile's own layer).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? BaselineLayer { get; init; }

    /// <summary>Id of the baseline profile in &lt;data&gt;/_profiles/ to assess against; null: the Log Baseline as published.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Profile { get; init; }

    /// <summary>
    /// Ids of more profiles to assess the tenant against side by side, each as if it were the main profile; only
    /// their figures are kept (assessment <c>profiles</c>). Never the main profile; at most <see cref="MaxCompareProfiles"/>.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? CompareProfiles { get; init; }

    /// <summary>Each compared profile is one more assessment run: keep the number small.</summary>
    public const int MaxCompareProfiles = 10;

    /// <summary>Probe Analytics tables that Usage does not report (free).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ProbeEmptyTables { get; init; }

    /// <summary>Also probe Basic and Auxiliary tables: billed per GB scanned, so off unless the user turns it on.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ProbeLowCostPlans { get; init; }

    /// <summary>The values a new tenant starts with.</summary>
    public static readonly TenantDefaults Defaults = new()
    {
        ActivityDays = 30,
        RecentDays = 7,
        XdrActivityDays = 7,
        BaselineLayer = BaselineLayers.Recommended,
        ProbeEmptyTables = true,
        ProbeLowCostPlans = false,
    };

    /// <summary>Every value filled: this record's, else the default.</summary>
    public TenantDefaults Resolved() => new()
    {
        ActivityDays = ActivityDays ?? Defaults.ActivityDays,
        RecentDays = RecentDays ?? Defaults.RecentDays,
        XdrActivityDays = XdrActivityDays ?? Defaults.XdrActivityDays,
        BaselineLayer = BaselineLayer ?? Defaults.BaselineLayer,
        ProbeEmptyTables = ProbeEmptyTables ?? Defaults.ProbeEmptyTables,
        ProbeLowCostPlans = ProbeLowCostPlans ?? Defaults.ProbeLowCostPlans,
        Profile = Profile,
        CompareProfiles = CompareProfiles,
    };
}

/// <summary>The Log Baseline's layers, smallest first.</summary>
public static class BaselineLayers
{
    public const string Minimum = "minimum";
    public const string Recommended = "recommended";
    public const string Plus = "plus";

    /// <summary>Not a Log Baseline layer: the selected profile's own layer, which a tenant can headline instead.</summary>
    public const string Profile = "profile";

    public static readonly IReadOnlyList<string> All = new[] { Minimum, Recommended, Plus };

    /// <summary>What the baselineLayer setting accepts.</summary>
    public static readonly IReadOnlyList<string> Selectable = new[] { Minimum, Recommended, Plus, Profile };
}
