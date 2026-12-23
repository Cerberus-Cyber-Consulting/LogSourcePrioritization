using System.Net;
using LogPriority.Cli;
using LogPriority.Cli.Commands;
using LogPriority.Core;
using LogPriority.Core.Attack;
using LogPriority.Core.Model;
using LogPriority.Core.Operations;
using LogPriority.Core.Reports;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>The HTML report: renders the demo assessment as is, stands on its own, and carries the attributions.</summary>
public sealed class ReportTests : IDisposable
{
    private static readonly DateTime Generated = new(2026, 11, 20, 9, 30, 0, DateTimeKind.Utc);
    private readonly string _data = TestPaths.NewTempDirectory();

    public void Dispose() => Directory.Delete(_data, recursive: true);

    private static AssessmentDocument Demo() => new JsonStore(TestPaths.Samples).Read<AssessmentDocument>("contoso-demo", Documents.Assessment);
    private static TenantDocument DemoTenant() => new JsonStore(TestPaths.Samples).Read<TenantDocument>("contoso-demo", Documents.Tenant);
    private static AttackFile Attack() => AttackCatalogLoader.TryLoadFor(TestPaths.Baseline)!.File;

    private static string Render(AssessmentDocument? assessment = null, AttackFile? attack = null, bool withAttack = true) =>
        HtmlReport.Render(new ReportInput
        {
            Assessment = assessment ?? Demo(), Tenant = DemoTenant(), Attack = withAttack ? attack ?? Attack() : null, GeneratedAt = Generated, Version = "1.2.3",
        });

    [Fact]
    public void Has_the_three_requested_parts_and_the_recommendations()
    {
        var html = Render();

        Assert.Contains("<section id=\"coverage\">", html);
        Assert.Contains("<section id=\"attack\">", html);
        Assert.Contains("<section id=\"sources\">", html);
        Assert.Contains("<section id=\"recommendations\">", html);
        Assert.Contains("<title>Log source coverage report: Contoso</title>", html);
    }

    [Fact]
    public void Coverage_figures_come_from_the_assessment_with_counts_next_to_every_percentage()
    {
        var a = Demo();
        var html = Render(a);
        var layer = a.Summary.Layers[a.Inputs.Layer];

        Assert.Contains($"{layer.Covered} of {layer.Applicable} ({layer.Percent!.Value.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture)} %)", html);
        foreach (var domain in a.Summary.Domains)
            Assert.Contains(WebUtility.HtmlEncode(domain.Label), html);
        // A domain without applicable sources says so instead of 0 %.
        if (a.Summary.Domains.Any(d => d.Applicable == 0))
            Assert.Contains("no applicable sources", html);
        foreach (var u in a.Summary.Attack.Uncovered)
            Assert.Contains(WebUtility.HtmlEncode(u.Component), html);
    }

    [Fact]
    public void Attack_overview_lists_tactics_and_technique_names_and_never_calls_it_detection_coverage()
    {
        var a = Demo();
        var html = Render(a);
        var all = a.Techniques!.Scopes[0];

        foreach (var tactic in all.Tactics)
            Assert.Contains(WebUtility.HtmlEncode(tactic.Name), html);
        var name = Attack().Techniques.First(t => t.Id == all.Covered.First(id => !id.Contains('.'))).Name;
        Assert.Contains(WebUtility.HtmlEncode(name), html);
        // Every technique in scope but not covered is listed in "within reach".
        foreach (var id in all.Partial.Concat(all.NotCovered))
            Assert.Contains($"<span class=\"mono\">{id}</span>", html);
        Assert.Contains("not detection coverage", html);
        Assert.DoesNotContain("detection coverage:", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sources_list_every_applicable_and_decided_connector_with_its_tables()
    {
        var a = Demo();
        var html = Render(a);

        foreach (var c in a.Connectors.Where(c => c.Applicability != ApplicabilityStates.Unknown))
        {
            Assert.Contains(WebUtility.HtmlEncode(c.Name), html);
            foreach (var t in a.Tables.Where(t => t.Connector == c.Name))
                Assert.Contains($"<td class=\"primary mono\">{WebUtility.HtmlEncode(t.Name)}</td>", html);
        }
        // Unknown connectors are counted, not listed.
        Assert.Contains($"{a.Summary.Connectors.Unknown} other connectors", html);
        Assert.Contains("Not collected", html);
        Assert.Contains("Active", html);
    }

    [Fact]
    public void Open_recommendations_are_listed_and_dismissed_ones_counted()
    {
        var a = Demo();
        var html = Render(a);

        foreach (var r in a.Recommendations.Where(r => r.Dismissed is null))
            Assert.Contains(WebUtility.HtmlEncode(r.Action), html);
        var dismissed = a.Recommendations.Where(r => r.Dismissed is not null).ToList();
        foreach (var r in dismissed)
            Assert.DoesNotContain(WebUtility.HtmlEncode(r.Action), html);
        if (dismissed.Count > 0)
            Assert.Contains($"{dismissed.Count} dismissed", html);
    }

    [Fact]
    public void Carries_the_log_baseline_attribution_and_mitres_notice_and_license()
    {
        var a = Demo();
        var html = Render(a);
        var attack = Attack();

        Assert.Contains(WebUtility.HtmlEncode(a.Baseline.Attribution), html);
        Assert.Contains("creativecommons.org/licenses/by/4.0", html);
        Assert.Contains(WebUtility.HtmlEncode(attack.Notice), html);
        Assert.Contains(WebUtility.HtmlEncode(attack.License), html);
        Assert.Contains("not affiliated with or endorsed by MITRE", html);
    }

    [Fact]
    public void Stands_on_its_own_without_scripts_or_external_resources()
    {
        var html = Render();

        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<link", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("src=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("@import", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("url(", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Is_deterministic()
    {
        Assert.Equal(Render(), Render());
    }

    [Fact]
    public void Encodes_every_value_from_the_files()
    {
        var a = Demo();
        var evil = "<img onerror=alert(1)>";
        var first = a.Connectors.First(c => c.Applicability == ApplicabilityStates.InUse);
        var tampered = a with
        {
            Connectors = a.Connectors.Select(c => c == first ? c with { Note = evil, Reason = evil } : c).ToList(),
            Warnings = [evil],
        };

        var html = Render(tampered);

        Assert.DoesNotContain(evil, html);
        Assert.Contains(WebUtility.HtmlEncode(evil), html);
    }

    [Fact]
    public void Without_the_extract_it_shows_the_figures_without_technique_names()
    {
        var a = Demo();
        var html = Render(a, withAttack: false);
        var name = Attack().Techniques.First(t => t.Id == a.Techniques!.Scopes[0].Covered[0]).Name;

        Assert.Contains("not listed by name", html);
        Assert.DoesNotContain($"</span> {WebUtility.HtmlEncode(name)}</span>", html);
        Assert.Contains(WebUtility.HtmlEncode(a.Techniques!.Notice), html);
    }

    [Fact]
    public void Without_technique_figures_the_attack_section_says_so()
    {
        var html = Render(Demo() with { Techniques = null }, withAttack: false);

        Assert.Contains("No MITRE ATT&amp;CK extract was installed", html);
        Assert.DoesNotContain("not affiliated with or endorsed by MITRE", html);
    }

    // ------------------------------------------------------------------ operation, CLI and serve

    private void CopyDemo(string alias = "contoso-demo", bool withAssessment = true)
    {
        foreach (var file in Directory.GetFiles(Path.Combine(TestPaths.Samples, "contoso-demo"), "*.json"))
        {
            if (!withAssessment && Path.GetFileName(file) == "assessment.json")
                continue;
            var target = Path.Combine(_data, alias, Path.GetFileName(file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target);
        }
    }

    [Fact]
    public void Profiles_are_named_and_a_compared_profile_has_its_own_row_and_attribution()
    {
        var a = Demo();
        var layer = a.Summary.Layers.Recommended;
        var compared = new ProfileCoverage
        {
            Id = "other", Name = "Other <policy>", Main = false, Sha256 = new string('0', 64),
            Attribution = "Profile 'Other <policy>', adapted from the Log Baseline", LayerTables = 3,
            Layer = layer with { Covered = 2, Applicable = 3, Percent = 66.7 }, Index = a.Summary.Index, Recommendations = a.Summary.Recommendations,
        };
        var html = Render(a with { Profiles = [compared] });

        Assert.Contains("Profile: Other &lt;policy&gt; (compared)", html);
        Assert.Contains("Profile &#39;Other &lt;policy&gt;&#39;, adapted from the Log Baseline (compared)", html);
        Assert.Contains("a compared profile's row is assessed as if it were the main profile", html.Replace("&#39;", "'", StringComparison.Ordinal));
        Assert.DoesNotContain("your profile", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Operation_refuses_an_unknown_or_unassessed_tenant()
    {
        CopyDemo("fresh", withAssessment: false);
        var store = new JsonStore(_data);

        Assert.Equal(404, Assert.Throws<LogPriorityException>(() => ReportOperation.Build(store, "nobody", null, Generated)).HttpStatus);
        Assert.Equal(409, Assert.Throws<LogPriorityException>(() => ReportOperation.Build(store, "fresh", null, Generated)).HttpStatus);
    }

    [Fact]
    public void Operation_names_the_file_after_the_assessment_date()
    {
        CopyDemo();

        var report = ReportOperation.Build(new JsonStore(_data), "contoso-demo", TestPaths.Baseline, Generated);

        Assert.Equal($"lsp-report-contoso-demo-{Demo().AssessedAt:yyyyMMdd}.html", report.FileName);
        Assert.Contains("2026-11-20 09:30 UTC", report.Html);
    }

    [Fact]
    public void Operation_drops_technique_names_from_another_attack_version()
    {
        CopyDemo();
        var store = new JsonStore(_data);
        var a = store.Read<AssessmentDocument>("contoso-demo", Documents.Assessment);
        store.Write("contoso-demo", Documents.Assessment, a with { Techniques = a.Techniques! with { Version = "1.0" } });

        var html = ReportOperation.Build(store, "contoso-demo", TestPaths.Baseline, Generated).Html;

        Assert.Contains("not listed by name", html);
    }

    [Fact]
    public void Cli_writes_the_report_to_the_given_file()
    {
        CopyDemo();
        var output = Path.Combine(_data, "out", "report.html");
        var cli = CliArgs.Parse(["report", "--tenant", "contoso-demo", "--data", _data, "--baseline", TestPaths.Baseline, "--out", output], AppSettings.FromEnvironment(_ => null));
        var console = new StringWriter();

        Assert.Equal(0, ReportCommand.Run(cli, console, Generated));

        Assert.Contains(output, console.ToString());
        var html = File.ReadAllText(output);
        Assert.StartsWith("<!doctype html>", html);
        Assert.Contains("MITRE ATT&amp;CK overview", html);
    }

    [Fact]
    public async Task Serve_returns_the_report_as_a_page_or_a_download()
    {
        CopyDemo();
        CopyDemo("fresh", withAssessment: false);
        using var server = TestServer.Start(_data);
        using var http = TestServer.Browser(server);

        var page = await http.GetAsync("/api/tenants/contoso-demo/report");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal("text/html", page.Content.Headers.ContentType?.MediaType);
        Assert.Null(page.Content.Headers.ContentDisposition);
        Assert.Contains("Log source coverage report", await page.Content.ReadAsStringAsync());

        var download = await http.GetAsync("/api/tenants/contoso-demo/report?download=1");
        Assert.Equal("attachment", download.Content.Headers.ContentDisposition?.DispositionType);
        Assert.StartsWith("lsp-report-contoso-demo-", download.Content.Headers.ContentDisposition?.FileName?.Trim('"'));

        Assert.Equal(HttpStatusCode.Conflict, (await http.GetAsync("/api/tenants/fresh/report")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/api/tenants/nobody/report")).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await http.PostAsync("/api/tenants/contoso-demo/report", new StringContent(""))).StatusCode);
    }

    [Fact]
    public async Task Serve_makes_the_report_of_a_read_only_demo_tenant()
    {
        var empty = TestPaths.NewTempDirectory();
        try
        {
            using var server = TestServer.Start(empty, samples: TestPaths.Samples);
            using var http = TestServer.Browser(server);

            var response = await http.GetAsync("/api/tenants/contoso-demo/report");

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Contains("Contoso", await response.Content.ReadAsStringAsync());
        }
        finally
        {
            Directory.Delete(empty, recursive: true);
        }
    }
}
