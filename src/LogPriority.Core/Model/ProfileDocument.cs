using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogPriority.Core.Model;

/// <summary>
/// A baseline profile (data/_profiles/&lt;id&gt;.json, schemas/profile.schema.json): the user's own changes on
/// top of the vendored Log Baseline, shared by every tenant that selects it. It never copies the
/// baseline: it lists a layer of its own, per-table field changes and added tables, so a newer
/// baseline keeps applying to everything the profile does not touch. See docs/methodology.md, "Your own baseline: profiles".
/// </summary>
public sealed record ProfileDocument
{
    public int SchemaVersion { get; init; } = Documents.SchemaVersion;

    /// <summary>The file name: lowercase letters, digits and dashes.</summary>
    public required string Id { get; init; }

    public required string Name { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    /// <summary>The baseline revision the profile was last saved against (written by the app).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ProfileBasedOn? BasedOn { get; init; }

    public DateTime UpdatedAt { get; init; }

    /// <summary>The profile's own layer: tables that matter to you. Coverage is reported for it like a baseline layer.</summary>
    public List<string> Layer { get; init; } = new();

    /// <summary>Table name → the fields this profile changes for that baseline table.</summary>
    public Dictionary<string, ProfileTableChange> Tables { get; init; } = new();

    /// <summary>Tables the Log Baseline does not have, as full Log Horizon-compatible classification records.</summary>
    public List<JsonElement> Additions { get; init; } = new();

    /// <summary>Written by the app on every save: the source, its licence and that it was changed (CC BY 4.0).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Attribution { get; init; }
}

public sealed record ProfileBasedOn
{
    public required string Revision { get; init; }
    public required string DataVersion { get; init; }
}

/// <summary>The fields a profile changes for one baseline table.</summary>
public sealed record ProfileTableChange
{
    /// <summary>Field → new value (see <c>ProfileFields</c>); null clears an optional field.</summary>
    public Dictionary<string, JsonElement> Set { get; init; } = new();

    /// <summary>Field → the baseline's value when the change was made: lets the app see later what upstream changed.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, JsonElement>? Upstream { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Note { get; init; }
}
