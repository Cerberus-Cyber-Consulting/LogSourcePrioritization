using LogPriority.Core.Model;

namespace LogPriority.Core.Inventory;

/// <summary>Where a table's data lives, and its retention after resolving "inherit from the workspace".</summary>
public static class TableTier
{
    /// <summary>
    /// The tier of a table: analytics | basic | datalake | xdr-default. The only place this is decided.
    /// <list type="bullet">
    /// <item>Defender XDR-native and not streamed to a workspace: xdr-default (advanced hunting, 30 days).</item>
    /// <item>Otherwise the ARM plan: Basic → basic, Auxiliary → datalake, Analytics → analytics.</item>
    /// <item>An unknown or missing plan counts as analytics, the default plan of a workspace table.</item>
    /// </list>
    /// VERIFY 4: how an XDR table set to "Data lake tier" only shows in the ARM tables API. Assumed:
    /// as plan Auxiliary in the workspace list (→ datalake). If it is absent from the list instead, it
    /// is not "streamed" here and comes out as xdr-default, which hides its lake retention.
    /// VERIFY 7: the plan values are exactly Analytics, Basic, Auxiliary.
    /// </summary>
    public static string TierOf(string? plan, bool isXdrNative, bool streamed)
    {
        if (isXdrNative && !streamed)
            return TableTiers.XdrDefault;
        return plan?.ToLowerInvariant() switch
        {
            "basic" => TableTiers.Basic,
            "auxiliary" => TableTiers.DataLake,
            _ => TableTiers.Analytics,
        };
    }

    /// <summary>
    /// Retention of a workspace table. A missing or negative <paramref name="retention"/> means the
    /// table inherits the workspace retention; a missing or negative total means "no long-term
    /// retention beyond the interactive one" (VERIFY 8: -1 or the resolved value from the API).
    /// </summary>
    public static (int? Retention, int? Total, bool Inherited) ResolveRetention(int? retention, int? total, int? workspaceRetention)
    {
        var inherited = retention is null or < 0;
        var effective = inherited ? workspaceRetention : retention;
        int? effectiveTotal = total is null or < 0 ? effective : effective is { } e ? Math.Max(total.Value, e) : total;
        return (effective, effectiveTotal, inherited);
    }
}
