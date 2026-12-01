using LogPriority.Core.Attack;
using LogPriority.Core.Model;
using LogPriority.Core.Reports;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Operations;

/// <summary>A rendered report and the file name to save it under.</summary>
public sealed record ReportResult(string Html, string FileName);

/// <summary>
/// report: renders a tenant's assessment.json as a self-contained HTML report (<see cref="HtmlReport"/>). Reads
/// files only (no sign-in, no network, nothing written), so the UI (GET /api/tenants/{alias}/report) and the CLI
/// (`logpriority report --tenant &lt;alias&gt;`) give the same report.
/// </summary>
public static class ReportOperation
{
    /// <param name="baselineDirectory">The loaded baseline snapshot's folder: the ATT&amp;CK extract is found next to it (technique names). Null: none.</param>
    /// <param name="now">The report's "Generated" time.</param>
    /// <exception cref="LogPriorityException">No such tenant (404), or not assessed yet (409).</exception>
    public static ReportResult Build(JsonStore store, string alias, string? baselineDirectory, DateTime now)
    {
        if (!Documents.IsValidAlias(alias) || store.TryRead<TenantDocument>(alias, Documents.Tenant) is not { } tenant)
            throw new LogPriorityException($"No tenant '{alias}' in {store.DataRoot}.") { HttpStatus = 404 };
        if (store.TryRead<AssessmentDocument>(alias, Documents.Assessment) is not { } assessment)
            throw new LogPriorityException($"'{alias}' has not been assessed yet: collect and assess first, then make the report.") { HttpStatus = 409 };

        var attack = baselineDirectory is null ? null : AttackCatalogLoader.TryLoadFor(baselineDirectory)?.File;
        // Names only from the extract the assessment was made with: another version may have other ids.
        if (attack is not null && assessment.Techniques?.Version != attack.Source.Version)
            attack = null;

        var html = HtmlReport.Render(new ReportInput { Assessment = assessment, Tenant = tenant, Attack = attack, GeneratedAt = now });
        return new ReportResult(html, HtmlReport.FileName(assessment));
    }
}
