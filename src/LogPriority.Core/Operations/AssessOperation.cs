using System.Globalization;
using LogPriority.Core.Assessment;
using LogPriority.Core.Baseline;
using LogPriority.Core.Jobs;
using LogPriority.Core.Model;
using LogPriority.Core.Profiles;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Operations;

/// <summary>The single stage of an assess job (and the last stage of a refresh job).</summary>
public static class AssessStages
{
    public const string Assessment = "Assessment";
}

/// <summary>
/// assess: recomputes assessment.json from inventory.json, applicability.json, the tenant defaults and
/// the vendored baseline (lsp-assessment). No sign-in and no network: it only reads files, so it also
/// runs from the CLI (`logpriority assess --tenant &lt;alias&gt;`) and right after an applicability save.
/// </summary>
public static class AssessOperation
{
    /// <returns>A one-line summary of what was written.</returns>
    /// <param name="now">assessedAt; the current time when null. Nothing else depends on it.</param>
    /// <param name="profile">A profile to use instead of the tenant's (CLI --profile).</param>
    /// <exception cref="LogPriorityException">No such tenant (404), or no inventory.json to assess yet (409).</exception>
    public static string Run(JsonStore store, string alias, BaselineSnapshot baseline, Action<string> log, IProgress<JobStage>? stages, DateTime? now = null,
        ProfileDocument? profile = null)
    {
        if (!Documents.IsValidAlias(alias) || store.TryRead<TenantDocument>(alias, Documents.Tenant) is not { } tenant)
            throw new LogPriorityException($"No tenant '{alias}' in {store.DataRoot}.") { HttpStatus = 404 };

        stages?.Report(new JobStage(AssessStages.Assessment, StageStates.Running));
        if (!store.Exists(alias, Documents.Inventory))
            throw new LogPriorityException($"'{alias}' has no inventory.json yet: collect from the tenant first.") { HttpStatus = 409 };

        var inventory = store.Read<InventoryDocument>(alias, Documents.Inventory);
        var applicability = store.TryRead<ApplicabilityDocument>(alias, Documents.Applicability);
        var resources = ResourceDependenceLoader.LoadFor(baseline.Info.Directory);
        var defaults = tenant.Defaults ?? new TenantDefaults();
        // The tenant's profile, unless the caller (CLI --profile) gives one. Profiles are shared: data/_profiles/.
        var requested = profile?.Id ?? defaults.Profile;
        var profiles = new ProfileStore(store.DataRoot);
        profile ??= defaults.Profile is { } id ? profiles.TryRead(id) : null;
        if (profile is not null)
            log($"  profile: {profile.Name} ({profile.Id})");
        // Compared side by side: each one is one more run of the engine.
        var compareIds = (defaults.CompareProfiles ?? []).Where(c => c != requested).Distinct(StringComparer.Ordinal).ToList();
        var compare = compareIds.Select(c => ProfileStore.IsValidId(c) ? profiles.TryRead(c) : null).OfType<ProfileDocument>().ToList();
        foreach (var p in compare)
            log($"  compared with profile: {p.Name} ({p.Id})");
        var assessment = AssessmentEngine.Assess(new AssessmentInput(
            baseline, resources, inventory, applicability, defaults, now ?? DateTime.UtcNow, profile, requested,
            Attack.AttackCatalogLoader.TryLoadFor(baseline.Info.Directory), compare, compareIds));
        store.Write(alias, Documents.Assessment, assessment);

        var summary = Summarize(assessment);
        foreach (var line in Describe(assessment))
            log("  " + line);
        var recommendations = assessment.Summary.Recommendations;
        var count = recommendations.P1 + recommendations.P2 + recommendations.P3;
        stages?.Report(new JobStage(AssessStages.Assessment, StageStates.Succeeded, $"{LayerLine(assessment)}; {count} recommendations", count));
        return summary;
    }

    /// <summary>"Assessed contoso: Recommended layer 12 of 15 tables covered (80 %), 23 recommendations (P1 2, P2 8, P3 13), 3 questions. Wrote assessment.json".</summary>
    public static string Summarize(AssessmentDocument assessment)
    {
        var r = assessment.Summary.Recommendations;
        return $"Assessed {assessment.Alias}: {LayerLine(assessment)}, {r.P1 + r.P2 + r.P3} recommendations (P1 {r.P1}, P2 {r.P2}, P3 {r.P3}), " +
               $"{r.Questions} questions. Wrote assessment.json";
    }

    private static string LayerLine(AssessmentDocument assessment)
    {
        var layer = assessment.Summary.Layers[assessment.Inputs.Layer];
        var label = assessment.Inputs.Layer == BaselineLayers.Profile && assessment.Inputs.Profile is { } p
            ? $"Profile '{p.Name}'"
            : char.ToUpperInvariant(assessment.Inputs.Layer[0]) + assessment.Inputs.Layer[1..];
        return $"{label} layer {Covered(layer.Covered, layer.Effective, layer.PartialSources)} of {layer.Applicable} tables covered{Percent(layer.Percent)}";
    }

    /// <summary>"10", or "9.5 (10 with data, 1 short of log sources)" when a table has fewer log sources than expected: the percentage uses the effective figure.</summary>
    private static string Covered(int covered, double effective, int partial) =>
        partial == 0 ? covered.ToString(CultureInfo.InvariantCulture)
            : $"{effective.ToString("0.#", CultureInfo.InvariantCulture)} ({covered} with data, {partial} short of log sources)";

    private static string Percent(double? percent) =>
        percent is { } p ? $" ({p.ToString("0.#", CultureInfo.InvariantCulture)} %)" : "";

    /// <summary>The job log lines: layer coverage, domains, warnings. Counts first, percentages next to them.</summary>
    public static IEnumerable<string> Describe(AssessmentDocument assessment)
    {
        foreach (var layer in BaselineLayers.All.Concat(assessment.Summary.Layers.Profile is null ? [] : [BaselineLayers.Profile]))
        {
            var l = assessment.Summary.Layers[layer];
            yield return $"{layer}: {Covered(l.Covered, l.Effective, l.PartialSources)} of {l.Applicable} covered{Percent(l.Percent)}, {l.Stale} stale, " +
                         $"{l.NotMeasured} not measured, {l.NeedsConfirmation} to confirm, {l.NotApplicable} not applicable, {l.Unknown} unknown";
        }
        foreach (var p in assessment.Profiles ?? [])
            yield return $"profile '{p.Name}'{(p.Main ? " (main)" : " (compared)")}: " + (p.Layer is { } pl
                ? $"its layer {Covered(pl.Covered, pl.Effective, pl.PartialSources)} of {pl.Applicable} covered{Percent(pl.Percent)}"
                : "no tables in its layer") +
                (p.Index.Value is { } pv ? $", coverage index {pv.ToString("0.00", CultureInfo.InvariantCulture)}" : "");
        var index = assessment.Summary.Index;
        if (index.Value is { } value)
            yield return $"coverage index {value.ToString("0.00", CultureInfo.InvariantCulture)} ({index.CoveredWeight.ToString("0.#", CultureInfo.InvariantCulture)} of {index.ApplicableWeight} weight)";
        var c = assessment.Summary.Connectors;
        yield return $"connectors: {c.Detected} detected, {c.Confirmed} confirmed, {c.Expected} expected, {c.NeedsConfirmation} to confirm, {c.NotInUse} not in use";
        foreach (var warning in assessment.Warnings)
            yield return "warning: " + warning;
    }
}
