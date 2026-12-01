using System.Text.RegularExpressions;

namespace LogPriority.Core.Model;

/// <summary>Names of the JSON documents in a tenant folder, and the shared constants of the data contract.</summary>
public static partial class Documents
{
    /// <summary>Every file carries this schemaVersion; JsonStore rejects anything else.</summary>
    public const int SchemaVersion = 1;

    /// <summary>Connection settings, written by the setup wizard and the Settings page.</summary>
    public const string Tenant = "tenant";

    /// <summary>Facts from the tenant (tables, plans, retention, activity), written by the collect job.</summary>
    public const string Inventory = "inventory";

    /// <summary>The user's decisions (connectors in use or not, custom classifications, dismissals). The only file the API writes on request.</summary>
    public const string Applicability = "applicability";

    /// <summary>Coverage and recommendations, computed by the assess job from the three files above and the baseline.</summary>
    public const string Assessment = "assessment";

    /// <summary>All documents, in pipeline order.</summary>
    public static readonly IReadOnlyList<string> All = new[] { Tenant, Inventory, Applicability, Assessment };

    /// <summary>Documents the serve API exposes.</summary>
    public static readonly IReadOnlyList<string> Served = All;

    /// <summary>Tenant aliases are folder names: lowercase letters, digits and dashes only (no path traversal).</summary>
    public static bool IsValidAlias(string? alias) => alias is not null && AliasPattern().IsMatch(alias);

    [GeneratedRegex("^[a-z0-9-]+$")]
    private static partial Regex AliasPattern();
}
