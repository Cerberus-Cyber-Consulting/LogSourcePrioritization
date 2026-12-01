using System.Net;
using System.Text;
using System.Text.Json;
using LogPriority.Cli.Commands;
using LogPriority.Cli.Serve;
using LogPriority.Core;
using LogPriority.Core.Model;

namespace LogPriority.Tests;

/// <summary>
/// Drives the real HttpListener server over loopback. Uses a temp copy of samples/ so the PUT test
/// never touches the committed sample.
/// </summary>
public sealed class ServeTests : IDisposable
{
    private readonly string _data = TestPaths.NewTempDirectory();
    private readonly StaticServer _server;
    private readonly HttpClient _http;

    public ServeTests()
    {
        foreach (var file in Directory.GetFiles(Path.Combine(TestPaths.Samples, "contoso-demo")))
        {
            var target = Path.Combine(_data, "contoso-demo", Path.GetFileName(file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target);
        }
        _server = TestServer.Start(_data);
        // Session cookie, CSRF token and Origin, like the UI; AuthTests checks writes without them are refused.
        _http = TestServer.Browser(_server);
    }

    public void Dispose()
    {
        _http.Dispose();
        _server.Dispose();
        Directory.Delete(_data, recursive: true);
    }

    [Fact]
    public async Task Root_serves_index_html()
    {
        var response = await _http.GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith("text/html", response.Content.Headers.ContentType?.ToString());
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/ui/app.js")]
    public async Task Ui_files_are_revalidated_on_every_load_so_an_upgrade_is_never_hidden_by_the_cache(string path)
    {
        var first = await _http.GetAsync(path);
        Assert.Equal("no-cache", first.Headers.CacheControl?.ToString());
        var etag = Assert.IsType<System.Net.Http.Headers.EntityTagHeaderValue>(first.Headers.ETag);

        using var again = new HttpRequestMessage(HttpMethod.Get, path);
        again.Headers.IfNoneMatch.Add(etag);
        var second = await _http.SendAsync(again);
        Assert.Equal(HttpStatusCode.NotModified, second.StatusCode);
    }

    [Theory]
    [InlineData("/ui/brand/fonts/Montserrat-VariableFont_wght.ttf", "font/ttf")]
    [InlineData("/ui/brand/fonts/jetbrains-mono-latin-400-normal.woff2", "font/woff2")]
    [InlineData("/ui/brand/img/favicon.svg", "image/svg+xml")]
    [InlineData("/ui/brand/preview.html", "text/html; charset=utf-8")]
    public async Task Brand_files_are_served_with_their_content_type(string path, string contentType)
    {
        var response = await _http.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(contentType, response.Content.Headers.ContentType?.ToString());
    }

    [Fact]
    public async Task Tenants_lists_the_sample_tenant_with_its_files()
    {
        var response = await _http.GetAsync("/api/tenants");
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var tenant = Assert.Single(json.RootElement.EnumerateArray());
        Assert.Equal("contoso-demo", tenant.GetProperty("alias").GetString());
        var files = tenant.GetProperty("files").EnumerateArray().Select(f => f.GetString()).ToList();
        Assert.Contains("tenant", files);
    }

    [Fact]
    public async Task Document_route_returns_the_file()
    {
        var text = await _http.GetStringAsync("/api/tenants/contoso-demo/tenant");
        using var json = JsonDocument.Parse(text);

        Assert.Equal("contoso-demo", json.RootElement.GetProperty("alias").GetString());
    }

    [Fact]
    public async Task Healthz_reports_ok_and_the_version_to_loopback_callers()
    {
        var response = await _http.GetAsync("/healthz");
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("ok", json.RootElement.GetProperty("status").GetString());
        Assert.Equal(AppInfo.Version, json.RootElement.GetProperty("version").GetString());
    }

    [Fact]
    public async Task Health_command_sees_a_running_server()
    {
        Assert.True(await HealthCommand.CheckAsync(new Uri(_server.BaseUrl).Port, TimeSpan.FromSeconds(3)));
    }

    [Fact]
    public async Task Health_command_fails_when_nothing_listens()
    {
        Assert.False(await HealthCommand.CheckAsync(TestServer.FreePort(), TimeSpan.FromSeconds(3)));
    }

    [Fact]
    public async Task App_route_returns_version_and_update_check_state()
    {
        var response = await _http.GetAsync("/api/app");
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(AppInfo.Version, json.RootElement.GetProperty("version").GetString());
        Assert.Equal("enabled", json.RootElement.GetProperty("updateCheck").GetString());
        Assert.Equal(JsonValueKind.Null, json.RootElement.GetProperty("update").ValueKind);
    }

    [Fact]
    public async Task App_route_reports_a_disabled_update_check()
    {
        var data = TestPaths.NewTempDirectory();
        try
        {
            using var server = TestServer.Start(data, updateCheck: false);
            using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };
            using var json = JsonDocument.Parse(await http.GetStringAsync("/api/app"));

            Assert.Equal("disabled", json.RootElement.GetProperty("updateCheck").GetString());
        }
        finally
        {
            Directory.Delete(data, recursive: true);
        }
    }

    [Theory]
    [InlineData("/api/tenants/contoso-demo/raw")]              // not a served document
    [InlineData("/api/tenants/nobody/tenant")]                 // unknown tenant
    [InlineData("/api/tenants/..%2Fsamples/tenant")]           // traversal via encoded slash
    [InlineData("/ui/..%2F..%2FREADME.md")]                    // traversal out of ui/
    [InlineData("/ui/../README.md")]
    [InlineData("/nothing-here")]
    public async Task Unknown_or_unsafe_paths_are_404(string path)
    {
        var response = await _http.GetAsync(path);

        // HTTP.sys (under HttpListener) rejects some encoded traversals itself with 403 before our
        // code runs; anything that reaches us gets 404. Either way nothing outside ui/ is served.
        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.Forbidden });
    }

    [Fact]
    public async Task Collected_documents_cannot_be_written()
    {
        foreach (var document in new[] { "tenant", "inventory", "assessment" })
        {
            var response = await _http.PutAsync($"/api/tenants/contoso-demo/{document}", new StringContent("{}"));

            Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        }
    }

    [Fact]
    public async Task Baseline_route_serves_the_catalog_with_an_etag()
    {
        var response = await _http.GetAsync("/api/baseline");
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var root = json.RootElement;
        var snapshot = TestBaseline.Snapshot;

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal($"\"{snapshot.Info.Revision}-{AppInfo.Version}\"", response.Headers.ETag?.ToString());
        Assert.Contains("no-cache", response.Headers.CacheControl?.ToString());
        Assert.Equal(snapshot.Info.Revision, root.GetProperty("info").GetProperty("revision").GetString());
        Assert.Equal(snapshot.Tables.Count, root.GetProperty("info").GetProperty("counts").GetProperty("tables").GetInt32());
        Assert.Equal(snapshot.AttributionLine, root.GetProperty("attribution").GetProperty("line").GetString());
        Assert.Equal("CC BY 4.0", root.GetProperty("attribution").GetProperty("license").GetString());
        Assert.Equal(8, root.GetProperty("layers").GetProperty("minimum").GetArrayLength());
        Assert.Equal(snapshot.Taxonomy.Domains.Count, root.GetProperty("domains").GetArrayLength());
        Assert.Equal(snapshot.SharedSources.Count, root.GetProperty("sharedSources").GetArrayLength());
        var tables = root.GetProperty("tables");
        Assert.Equal(snapshot.Tables.Count, tables.GetArrayLength());
        var signin = tables.EnumerateArray().Single(t => t.GetProperty("tableName").GetString() == "SigninLogs");
        Assert.Equal(("minimum", "identity"), (signin.GetProperty("inLayer").GetString(), signin.GetProperty("domainId").GetString()));
        // Reduced for the UI: no keywords, no filters, no unknown upstream properties.
        Assert.False(signin.TryGetProperty("keywords", out _));
        Assert.False(root.GetProperty("sharedSources")[0].TryGetProperty("filter", out _));
        // Connectors with their keywords (the Sources view searches them), shared-source connectors included.
        var connectors = root.GetProperty("connectors").EnumerateArray().ToList();
        var fortigate = connectors.Single(c => c.GetProperty("name").GetString() == "Fortinet FortiGate (CEF via AMA)");
        Assert.NotEmpty(fortigate.GetProperty("keywords").EnumerateArray());
        Assert.All(fortigate.GetProperty("keywords").EnumerateArray(), k => Assert.Equal(k.GetString()!.ToLowerInvariant(), k.GetString()));
        Assert.Contains(connectors, c => c.GetProperty("name").GetString() == "Microsoft Entra ID");
    }

    [Theory]
    [InlineData("/ui/theme.js", "text/javascript")]
    [InlineData("/ui/views.js", "text/javascript")]
    [InlineData("/ui/brand/logpriority-theme-light.css", "text/css")]
    public async Task The_assessment_view_assets_are_served_and_loaded_by_the_page(string path, string contentType)
    {
        var response = await _http.GetAsync(path);
        var index = await _http.GetStringAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith(contentType, response.Content.Headers.ContentType?.MediaType);
        Assert.Contains($"\"{path}\"", index);
    }

    [Fact]
    public async Task Baseline_route_answers_304_to_a_known_etag()
    {
        var first = await _http.GetAsync("/api/baseline");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/baseline");
        request.Headers.IfNoneMatch.Add(first.Headers.ETag!);

        var second = await _http.SendAsync(request);

        Assert.Equal(HttpStatusCode.NotModified, second.StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await _http.PostAsync("/api/baseline", new StringContent("{}"))).StatusCode);
    }

    [Fact]
    public async Task Baseline_route_without_a_loaded_snapshot_is_503()
    {
        var data = TestPaths.NewTempDirectory();
        try
        {
            using var server = TestServer.Start(data, baseline: false);
            using var http = new HttpClient { BaseAddress = new Uri(server.BaseUrl) };

            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await http.GetAsync("/api/baseline")).StatusCode);
        }
        finally
        {
            Directory.Delete(data, recursive: true);
        }
    }

    [Fact]
    public async Task Attack_serves_the_mitre_extract_with_its_notice()
    {
        var response = await _http.GetAsync("/api/attack");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Contains("The MITRE Corporation", json.RootElement.GetProperty("notice").GetString());
        Assert.True(json.RootElement.GetProperty("techniques").GetArrayLength() > 200);

        using var again = new HttpRequestMessage(HttpMethod.Get, "/api/attack");
        again.Headers.IfNoneMatch.Add(response.Headers.ETag!);
        Assert.Equal(HttpStatusCode.NotModified, (await _http.SendAsync(again)).StatusCode);
    }

    // ------------------------------------------------------------------ profiles

    private const string ProfileBody = """
        { "schemaVersion": 1, "id": "policy", "name": "Contoso policy", "updatedAt": "2026-11-13T10:00:00Z",
          "layer": [ "signinlogs", "IntuneAuditLogs" ],
          "tables": { "SigninLogs": { "set": { "recommendedRetentionDays": 180 }, "note": "policy §4" } },
          "additions": [] }
        """;

    [Fact]
    public async Task Profiles_are_saved_normalised_listed_downloaded_and_deleted()
    {
        var created = await _http.PutAsync("/api/profiles/policy?create=1", new StringContent(ProfileBody, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        using (var saved = JsonDocument.Parse(await created.Content.ReadAsStringAsync()))
        {
            var root = saved.RootElement;
            Assert.Equal("IntuneAuditLogs,SigninLogs", string.Join(",", root.GetProperty("layer").EnumerateArray().Select(e => e.GetString())));
            Assert.Equal(365, root.GetProperty("tables").GetProperty("SigninLogs").GetProperty("upstream").GetProperty("recommendedRetentionDays").GetInt32());
            Assert.Contains("Adapted from the Log Baseline", root.GetProperty("attribution").GetString());
        }
        Assert.True(File.Exists(Path.Combine(_data, "_profiles", "policy.json")));

        var again = await _http.PutAsync("/api/profiles/policy?create=1", new StringContent(ProfileBody, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        var invalid = await _http.PutAsync("/api/profiles/policy", new StringContent(ProfileBody.Replace("180", "30", StringComparison.Ordinal), Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Contains("90, 180 or 365", await invalid.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("/api/profiles/Not_An_Id")).StatusCode);

        using (var list = JsonDocument.Parse(await _http.GetStringAsync("/api/profiles")))
        {
            var p = Assert.Single(list.RootElement.GetProperty("profiles").EnumerateArray());
            Assert.Equal(("policy", 2, 1), (p.GetProperty("id").GetString(), p.GetProperty("layerTables").GetInt32(), p.GetProperty("changedTables").GetInt32()));
            Assert.Empty(p.GetProperty("drift").EnumerateArray());
        }
        // The profiles folder is not a tenant.
        Assert.DoesNotContain("_profiles", await _http.GetStringAsync("/api/tenants"));

        var download = await _http.GetAsync("/api/profiles/policy?download=1");
        Assert.Equal("attachment; filename=\"lsp-profile-policy.json\"", download.Content.Headers.ContentDisposition?.ToString());

        // In use by a tenant: refused until another profile is selected.
        var tenantFile = Path.Combine(_data, "contoso-demo", "tenant.json");
        var tenant = Core.Storage.JsonStore.ReadFile<TenantDocument>(tenantFile);
        Core.Storage.JsonStore.WriteFile(tenantFile, tenant with { Defaults = new TenantDefaults { Profile = "policy" } });
        var inUse = await _http.DeleteAsync("/api/profiles/policy");
        Assert.Equal(HttpStatusCode.Conflict, inUse.StatusCode);
        Assert.Contains("used by contoso-demo", await inUse.Content.ReadAsStringAsync());
        Core.Storage.JsonStore.WriteFile(tenantFile, tenant);

        Assert.Equal(HttpStatusCode.NoContent, (await _http.DeleteAsync("/api/profiles/policy")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("/api/profiles/policy")).StatusCode);
    }

    // ------------------------------------------------------------------ applicability

    private const string Applicability = """
        { "schemaVersion": 1, "alias": "contoso-demo", "updatedAt": "2026-11-13T10:00:00Z",
          "connectors": {
            "Azure Firewall": { "state": "not-in-use", "note": "Fortinet only", "decidedAt": "2026-11-13T10:00:00Z" },
            "Fortinet FortiGate (CEF via AMA)": { "state": "in-use", "decidedAt": "2026-11-13T10:00:00Z" } },
          "customClassifications": [ { "tableName": "ContosoApp_CL", "connector": "Contoso App (custom)", "classification": "primary", "valueRule": "C6",
            "category": "Application Logs", "description": "Contoso app audit", "recommendedTier": "analytics", "recommendedRetentionDays": 180 } ],
          "dismissed": [ { "id": "3f2a9c0d1e4b5a67", "reason": "accepted risk, see ticket SEC-12", "at": "2026-11-13T10:00:00Z" } ] }
        """;

    [Fact]
    public async Task Put_applicability_writes_atomically_and_keeps_a_backup()
    {
        var first = await _http.PutAsync("/api/tenants/contoso-demo/applicability", new StringContent(Applicability, Encoding.UTF8, "application/json"));
        var second = await _http.PutAsync("/api/tenants/contoso-demo/applicability", new StringContent(Applicability, Encoding.UTF8, "application/json"));

        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (first.StatusCode, second.StatusCode));
        var saved = Core.Storage.JsonStore.ReadFile<ApplicabilityDocument>(Path.Combine(_data, "contoso-demo", "applicability.json"));
        Assert.Equal(("not-in-use", "Fortinet only"), (saved.Connectors["Azure Firewall"].State, saved.Connectors["Azure Firewall"].Note));
        Assert.Equal("ContosoApp_CL", saved.CustomClassifications.Single().GetProperty("tableName").GetString());
        Assert.Equal("3f2a9c0d1e4b5a67", saved.Dismissed.Single().Id);
        Assert.True(File.Exists(Path.Combine(_data, "contoso-demo", "applicability.json.bak")));
        // Saving triggers nothing: the UI starts the assess job.
        Assert.Empty(_server.Jobs.ForTenant("contoso-demo"));
        using var served = JsonDocument.Parse(await _http.GetStringAsync("/api/tenants/contoso-demo/applicability"));
        Assert.Equal("contoso-demo", served.RootElement.GetProperty("alias").GetString());
    }

    [Theory]
    [InlineData("\"alias\": \"contoso-demo\"", "\"alias\": \"other\"", "the URL is for 'contoso-demo'")]
    [InlineData("\"state\": \"in-use\"", "\"state\": \"maybe\"", "state must be")]
    [InlineData("\"3f2a9c0d1e4b5a67\"", "\"NOT-AN-ID\"", "not a recommendation id")]
    [InlineData("\"accepted risk, see ticket SEC-12\"", "\" \"", "needs a reason")]
    [InlineData("\"tableName\": \"ContosoApp_CL\"", "\"tableName\": \"x; drop\"", "tableName")]
    [InlineData("\"Azure Firewall\":", "\"Azure Firewal\":", "Unknown connector(s), not in the Log Baseline or the custom classifications: 'Azure Firewal'")]
    [InlineData("\"valueRule\": \"C6\"", "\"valueRule\": \"C9\"", "a primary table has a value rule C1–C8")]
    [InlineData("\"category\": \"Application Logs\"", "\"category\": \"Apps\"", "category must be one of")]
    [InlineData("\"connectors\": {", "\"extra\": true, \"connectors\": {", "Invalid applicability document")]
    public async Task Put_applicability_rejects_bad_documents(string find, string replace, string mentions)
    {
        var body = Applicability.Replace(find, replace, StringComparison.Ordinal);
        Assert.NotEqual(Applicability, body);
        var file = Path.Combine(_data, "contoso-demo", "applicability.json");
        var before = File.ReadAllBytes(file);

        var response = await _http.PutAsync("/api/tenants/contoso-demo/applicability", new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains(mentions, await response.Content.ReadAsStringAsync());
        Assert.Equal(before, File.ReadAllBytes(file));
    }

    [Fact]
    public async Task Put_applicability_for_an_unknown_tenant_is_404()
    {
        var response = await _http.PutAsync("/api/tenants/nobody/applicability",
            new StringContent(Applicability.Replace("contoso-demo", "nobody", StringComparison.Ordinal), Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.False(Directory.Exists(Path.Combine(_data, "nobody")));
    }

    // ------------------------------------------------------------------ write guard and jobs

    [Theory]
    [InlineData("PUT", "/api/tenants/contoso-demo/settings")]
    [InlineData("PUT", "/api/tenants/contoso-demo/applicability")]
    [InlineData("POST", "/api/tenants/contoso-demo/jobs")]
    [InlineData("POST", "/api/jobs/abc/cancel")]
    public async Task Writes_without_session_token_and_origin_are_refused(string method, string path)
    {
        // A page on another site can send a simple POST/PUT, but neither our Origin nor the CSRF token.
        using var plain = new HttpClient { BaseAddress = new Uri(_server.BaseUrl) };
        var request = new HttpRequestMessage(new HttpMethod(method), path) { Content = new StringContent("""{"kind":"collect"}""", Encoding.UTF8, "text/plain") };

        var response = await plain.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("Refused", await response.Content.ReadAsStringAsync());
        Assert.Empty(_server.Jobs.ForTenant("contoso-demo"));
    }

    [Fact]
    public async Task A_job_runs_in_the_background_and_reports_its_failure()
    {
        var started = await PostJob("""{ "kind": "collect" }""");

        Assert.Equal(HttpStatusCode.Accepted, started.Status);
        var job = await _server.Jobs.WaitAsync(started.Id, TimeSpan.FromSeconds(10));
        Assert.Equal("failed", job.State);
        Assert.Contains("demo data", job.Error);

        using var fetched = JsonDocument.Parse(await _http.GetStringAsync($"/api/jobs/{started.Id}"));
        Assert.Equal("failed", fetched.RootElement.GetProperty("state").GetString());
        using var list = JsonDocument.Parse(await _http.GetStringAsync("/api/tenants/contoso-demo/jobs"));
        Assert.Equal(started.Id, list.RootElement[0].GetProperty("id").GetString());
    }

    [Fact]
    public async Task Assess_job_without_an_inventory_says_to_collect_first()
    {
        File.Delete(Path.Combine(_data, "contoso-demo", "inventory.json"));
        var started = await PostJob("""{ "kind": "assess" }""");
        var job = await _server.Jobs.WaitAsync(started.Id, TimeSpan.FromSeconds(10));

        Assert.Equal("failed", job.State);
        Assert.Contains("collect from the tenant first", job.Error);
        Assert.Equal(("Assessment", "failed"), (job.Stages.Single().Name, job.Stages.Single().State));
    }

    [Fact]
    public async Task Assess_job_writes_the_assessment_from_the_files()
    {
        var file = Path.Combine(_data, "contoso-demo", "assessment.json");
        var before = Core.Storage.JsonStore.ReadFile<AssessmentDocument>(file);

        var started = await PostJob("""{ "kind": "assess" }""");
        var job = await _server.Jobs.WaitAsync(started.Id, TimeSpan.FromSeconds(10));

        Assert.True(job.State == "succeeded", job.Error);
        var stage = job.Stages.Single();
        Assert.Equal(("Assessment", "succeeded"), (stage.Name, stage.State));
        Assert.StartsWith("Recommended layer 10 of 11 tables covered", stage.Detail);
        var after = Core.Storage.JsonStore.ReadFile<AssessmentDocument>(file);
        Assert.True(after.AssessedAt > before.AssessedAt);
        Assert.Equal(before.Recommendations.Select(r => r.Id), after.Recommendations.Select(r => r.Id));
        Assert.Contains(job.Log, line => line.Contains("Marked not in use, but its tables receive data", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ CLI verbs

    [Fact]
    public void Assess_command_runs_the_same_operation_as_the_job()
    {
        var cli = Cli.CliArgs.Parse(new[] { "assess", "--tenant", "contoso-demo", "--data", _data, "--baseline", TestPaths.Baseline });
        var inventory = Path.Combine(_data, "contoso-demo", "inventory.json");
        File.Move(inventory, inventory + ".moved");
        var noInventory = Assert.Throws<LogPriorityException>(() => AssessCommand.Run(cli, TextWriter.Null));
        File.Move(inventory + ".moved", inventory);
        var output = new StringWriter();

        Assert.Contains("collect from the tenant first", noInventory.Message);
        Assert.Equal(0, AssessCommand.Run(cli, output));
        Assert.Contains("Assessed contoso-demo: Recommended layer 10 of 11 tables covered (90.9 %)", output.ToString());
        Assert.Contains("Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0", output.ToString());
        Assert.Throws<LogPriorityException>(() => AssessCommand.Run(Cli.CliArgs.Parse(new[] { "assess", "--data", _data })));
    }

    [Fact]
    public void Baseline_info_prints_the_revision_counts_and_attribution()
    {
        var output = new StringWriter();

        var exit = BaselineCommand.Run(Cli.CliArgs.Parse(new[] { "baseline", "info", "--baseline", TestPaths.Baseline }), output);

        var text = output.ToString();
        Assert.Equal(0, exit);
        Assert.StartsWith(TestBaseline.Snapshot.AttributionLine, text);
        Assert.Contains($"revision        {TestBaseline.Snapshot.Info.Revision}", text);
        Assert.Contains($"tables          {TestBaseline.Snapshot.Tables.Count} (", text);
        Assert.Contains("checksums       verified", text);
        Assert.Contains("Caveat:", text);
    }

    [Fact]
    public void Baseline_info_fails_on_a_tampered_snapshot_and_names_the_file()
    {
        var copy = TestPaths.CopyDirectory(TestPaths.Baseline);
        try
        {
            File.AppendAllText(Path.Combine(copy, "data", "sources.json"), " ");

            var ex = Assert.Throws<LogPriorityException>(() =>
                BaselineCommand.Run(Cli.CliArgs.Parse(new[] { "baseline", "info", "--baseline", copy }), TextWriter.Null));

            Assert.Contains("data/sources.json", ex.Message);
        }
        finally
        {
            Directory.Delete(copy, recursive: true);
        }
    }

    // ------------------------------------------------------------------ add tenant

    private const string ClientId = "bbbbbbbb-2222-4bbb-8bbb-222222222222";

    [Theory]
    [InlineData("""{ "alias": "Bad Alias", "tenantId": "00000000-0000-0000-0000-000000000000", "clientId": "bbbbbbbb-2222-4bbb-8bbb-222222222222" }""", "alias")]
    [InlineData("""{ "alias": "contoso", "tenantId": "not-a-guid", "clientId": "bbbbbbbb-2222-4bbb-8bbb-222222222222" }""", "tenant id")]
    [InlineData("""{ "alias": "contoso", "tenantId": "00000000-0000-0000-0000-000000000000" }""", "client id")]
    [InlineData("""{ "alias": "contoso", "tenantId": "00000000-0000-0000-0000-000000000000", "clientId": "not-a-guid" }""", "client id")]
    [InlineData("""{ "alias": "contoso", "tenantId": "00000000-0000-0000-0000-000000000000", "clientId": "bbbbbbbb-2222-4bbb-8bbb-222222222222", "auth": "cli" }""", "Invalid tenant request")]
    public async Task Add_tenant_refuses_bad_input_before_any_sign_in(string body, string mentions)
    {
        var response = await _http.PostAsync("/api/tenants", new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains(mentions, await response.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
        Assert.False(Directory.Exists(Path.Combine(_data, "contoso")));
    }

    [Fact]
    public async Task Add_tenant_refuses_an_alias_of_another_tenant()
    {
        var response = await _http.PostAsync("/api/tenants", new StringContent(
            $$"""{ "alias": "contoso-demo", "tenantId": "00000000-0000-0000-0000-000000000000", "clientId": "{{ClientId}}" }""", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task Add_tenant_writes_nothing_when_the_tenant_does_not_exist()
    {
        // Live 2026-10-26: a user's Object ID entered as tenant ID. The anonymous tenant check (stubbed here:
        // no live calls in tests) must refuse in one sentence before any sign-in, writing nothing.
        _server.TenantDiscoveryHttp = new HttpClient(new StubHandler(HttpStatusCode.BadRequest,
            """{"error":"invalid_tenant","error_description":"AADSTS90002: Tenant '00000000-0000-0000-0000-000000000000' not found."}"""));
        var response = await _http.PostAsync("/api/tenants", new StringContent(
            $$"""{ "alias": "contoso", "tenantId": "00000000-0000-0000-0000-000000000000", "clientId": "{{ClientId}}", "displayName": "Contoso" }""",
            Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var error = await response.Content.ReadAsStringAsync();
        Assert.Contains("does not exist in Entra ID", error);
        Assert.Contains("Object ID", error);
        Assert.False(File.Exists(Path.Combine(_data, "contoso", "tenant.json")));
    }

    [Fact]
    public async Task Add_tenant_writes_tenant_json_with_the_pkce_sign_in()
    {
        _server.TenantDiscoveryHttp = new HttpClient(new StubHandler(HttpStatusCode.OK, """{"issuer":"https://login.microsoftonline.com/x/v2.0"}"""));

        var response = await _http.PostAsync("/api/tenants", new StringContent(
            $$"""{ "alias": "contoso", "tenantId": "AAAAAAAA-1111-4AAA-8AAA-111111111111", "clientId": "{{ClientId}}" }""", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var tenant = Core.Storage.JsonStore.ReadFile<TenantDocument>(Path.Combine(_data, "contoso", "tenant.json"));
        Assert.Equal((AuthModes.Pkce, ClientId, "aaaaaaaa-1111-4aaa-8aaa-111111111111"), (tenant.Auth.Mode, tenant.Auth.ClientId, tenant.TenantId));
    }

    /// <summary>Answers every request with one canned response.</summary>
    private sealed class StubHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
    }

    private async Task<(HttpStatusCode Status, string Id)> PostJob(string body)
    {
        var response = await _http.PostAsync("/api/tenants/contoso-demo/jobs", new StringContent(body, Encoding.UTF8, "application/json"));
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return (response.StatusCode, json.RootElement.GetProperty("id").GetString()!);
    }

}
