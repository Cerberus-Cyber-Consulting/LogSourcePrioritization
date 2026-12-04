using System.Text.Json;
using System.Text.RegularExpressions;
using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;

namespace LogPriority.Core.Storage;

/// <summary>
/// Checks an applicability document received from the UI before it is written. Lives in Core so a
/// later ASP.NET Core host applies exactly the same rules as `logpriority serve`.
///
/// The rules of lsp-assessment §7: structure, states, note and reason
/// lengths, recommendation ids, and with the baseline loaded: custom classifications against the
/// upstream field enums, and connector names that exist in the effective catalog (the baseline's
/// connectors, its shared-table sources' connectors and the custom classifications' connectors).
/// </summary>
public static partial class ApplicabilityValidator
{
    public const int MaxNoteLength = 500;
    public const int MaxReasonLength = 500;
    public const int MaxConnectorNameLength = 200;

    public const int MaxCustomClassifications = 500;

    /// <summary>Returns a list of problems; empty means the document can be saved.</summary>
    /// <param name="baseline">The loaded Log Baseline; without it only the structure is checked.</param>
    public static IReadOnlyList<string> Validate(ApplicabilityDocument document, string alias, BaselineSnapshot? baseline = null)
    {
        var errors = new List<string>();
        var customConnectors = new HashSet<string>(StringComparer.Ordinal);

        if (document.SchemaVersion != Documents.SchemaVersion)
            errors.Add($"schemaVersion must be {Documents.SchemaVersion}.");
        if (document.Alias != alias)
            errors.Add($"alias is '{document.Alias}' but the URL is for '{alias}'.");

        if (document.Connectors is null)
            errors.Add("connectors must be an object (it can be empty).");
        else
        {
            foreach (var (name, decision) in document.Connectors)
            {
                if (string.IsNullOrWhiteSpace(name) || name.Length > MaxConnectorNameLength || name.Trim() != name)
                    errors.Add($"'{name}' is not a connector name.");
                if (decision is null)
                {
                    errors.Add($"{name}: decision is null.");
                    continue;
                }
                if (!ConnectorStates.All.Contains(decision.State))
                    errors.Add($"{name}: state must be '{ConnectorStates.InUse}' or '{ConnectorStates.NotInUse}', not '{decision.State}'.");
                if (decision.Note is { Length: > MaxNoteLength })
                    errors.Add($"{name}: the note can be at most {MaxNoteLength} characters.");
            }
        }

        if (document.CustomClassifications is null)
            errors.Add("customClassifications must be an array (it can be empty).");
        else
        {
            if (document.CustomClassifications.Count > MaxCustomClassifications)
                errors.Add($"customClassifications can have at most {MaxCustomClassifications} records.");
            var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (record, index) in document.CustomClassifications.Select((r, i) => (r, i)))
            {
                if (record.ValueKind != JsonValueKind.Object ||
                    !record.TryGetProperty("tableName", out var table) || table.ValueKind != JsonValueKind.String ||
                    !TableNamePattern().IsMatch(table.GetString()!))
                {
                    errors.Add($"customClassifications[{index}] needs a tableName of letters, digits and underscores.");
                    continue;
                }
                if (!tables.Add(table.GetString()!))
                    errors.Add($"customClassifications[{index}]: {table.GetString()} is classified twice.");
                if (baseline is null)
                    continue;
                var (parsed, problems) = CustomClassifications.Parse(record, baseline);
                errors.AddRange(problems.Select(p => $"customClassifications[{index}]: {p}"));
                if (parsed is not null)
                    customConnectors.Add(parsed.Connector);
            }
        }

        // Connector names must exist in the effective catalog, so a typo is refused instead of deciding nothing.
        if (baseline is not null && document.Connectors is not null)
        {
            var known = baseline.Tables.Values.Select(t => t.Record.Connector)
                .Concat(baseline.SharedSources.Select(s => s.Connector))
                .Concat(customConnectors)
                .ToHashSet(StringComparer.Ordinal);
            var unknown = document.Connectors.Keys.Where(n => !known.Contains(n)).Order(StringComparer.Ordinal).ToList();
            if (unknown.Count > 0)
                errors.Add($"Unknown connector(s), not in the Log Baseline or the custom classifications: {string.Join(", ", unknown.Take(20).Select(n => $"'{n}'"))}.");
        }

        if (document.Dismissed is null)
            errors.Add("dismissed must be an array (it can be empty).");
        else
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var dismissal in document.Dismissed)
            {
                if (dismissal is null)
                {
                    errors.Add("dismissed has a null entry.");
                    continue;
                }
                if (dismissal.Id is null || !RecommendationIdPattern().IsMatch(dismissal.Id))
                    errors.Add($"'{dismissal.Id}' is not a recommendation id (16 lowercase hex characters).");
                else if (!seen.Add(dismissal.Id))
                    errors.Add($"recommendation {dismissal.Id} is dismissed twice.");
                if (string.IsNullOrWhiteSpace(dismissal.Reason))
                    errors.Add($"{dismissal.Id}: a dismissal needs a reason.");
                else if (dismissal.Reason.Length > MaxReasonLength)
                    errors.Add($"{dismissal.Id}: the reason can be at most {MaxReasonLength} characters.");
            }
        }

        if (document.ExpectedSources is null)
            errors.Add("expectedSources must be an object (it can be empty).");
        else
        {
            if (document.ExpectedSources.Count > MaxExpectations)
                errors.Add($"expectedSources can have at most {MaxExpectations} entries.");
            foreach (var (key, expectation) in document.ExpectedSources)
                errors.AddRange(ValidateExpectation(key, expectation, baseline));
        }

        if (document.ConfiguredTables is null)
            errors.Add("configuredTables must be an object (it can be empty).");
        else
        {
            if (document.ConfiguredTables.Count > MaxConfiguredTables)
                errors.Add($"configuredTables can have at most {MaxConfiguredTables} entries.");
            foreach (var (key, mark) in document.ConfiguredTables)
                errors.AddRange(ValidateMark(key, mark, baseline));
        }

        return errors;
    }

    public const int MaxConfiguredTables = 1000;

    /// <summary>
    /// A key is a table name or "Table:sourceId" of a Log Baseline shared-table source. Table names are not checked
    /// against the catalog: a profile can add tables the validator does not see; the assessment warns about unknown ones.
    /// </summary>
    private static IEnumerable<string> ValidateMark(string key, ConfiguredMark? mark, BaselineSnapshot? baseline)
    {
        var parts = key.Split(':', 2);
        if (!TableNamePattern().IsMatch(parts[0]) || (parts.Length == 2 && !SourceIdPattern().IsMatch(parts[1])))
        {
            yield return $"configuredTables: '{key}' is not a table name or a shared-table source (Table:sourceId).";
            yield break;
        }
        if (parts.Length == 2 && baseline is not null &&
            !baseline.SharedSources.Any(s => string.Equals(s.Table, parts[0], StringComparison.OrdinalIgnoreCase) && s.SourceId == parts[1]))
            yield return $"configuredTables: '{key}' is not a source of {parts[0]} in the Log Baseline.";
        if (mark is null)
            yield return $"configuredTables: {key}: the value is null.";
        else if (mark.Note is { Length: > MaxNoteLength })
            yield return $"configuredTables: {key}: the note can be at most {MaxNoteLength} characters.";
    }

    public const int MaxExpectations = 500;
    public const int MaxExpectedSources = 1_000_000;

    /// <summary>A key is a table with source dimensions, or "Table:sourceId" of a shared-table source; the dimension must be one of that table's.</summary>
    private static IEnumerable<string> ValidateExpectation(string key, SourceExpectation? expectation, BaselineSnapshot? baseline)
    {
        var parts = key.Split(':', 2);
        var table = parts[0];
        if (!TableNamePattern().IsMatch(table) || (parts.Length == 2 && !SourceIdPattern().IsMatch(parts[1])))
        {
            yield return $"expectedSources: '{key}' is not a table name or a shared-table source (Table:sourceId).";
            yield break;
        }
        var dimensions = Inventory.SourceDimensions.Of(table);
        if (dimensions.Count == 0)
        {
            yield return $"expectedSources: {table} has no log sources to count (it is not a table that collects from many computers, subscriptions or devices).";
            yield break;
        }
        if (parts.Length == 2 && baseline is not null &&
            !baseline.SharedSources.Any(s => string.Equals(s.Table, table, StringComparison.OrdinalIgnoreCase) && s.SourceId == parts[1]))
            yield return $"expectedSources: '{key}' is not a source of {table} in the Log Baseline.";
        if (expectation is null)
        {
            yield return $"expectedSources: {key}: the value is null.";
            yield break;
        }
        if (dimensions.All(d => d.Id != expectation.Dimension))
            yield return $"expectedSources: {key}: dimension must be {string.Join(" or ", dimensions.Select(d => $"'{d.Id}'"))}, not '{expectation.Dimension}'.";
        if (expectation.Count is < 1 or > MaxExpectedSources)
            yield return $"expectedSources: {key}: count must be a whole number from 1 to {MaxExpectedSources.ToString(System.Globalization.CultureInfo.InvariantCulture)}.";
        if (expectation.Note is { Length: > MaxNoteLength })
            yield return $"expectedSources: {key}: the note can be at most {MaxNoteLength} characters.";
    }

    [GeneratedRegex("^[a-z0-9-]+$")]
    private static partial Regex SourceIdPattern();

    [GeneratedRegex("^[A-Za-z0-9_]+$")]
    private static partial Regex TableNamePattern();

    [GeneratedRegex("^[0-9a-f]{16}$")]
    private static partial Regex RecommendationIdPattern();
}
