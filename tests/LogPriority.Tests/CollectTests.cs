using System.Net;
using System.Text.Json;
using LogPriority.Core;
using LogPriority.Core.Auth;
using LogPriority.Core.Clients;
using LogPriority.Core.Inventory;
using LogPriority.Core.Jobs;
using LogPriority.Core.Model;
using LogPriority.Core.Operations;
using LogPriority.Core.Storage;

namespace LogPriority.Tests;

/// <summary>
/// The collect job (lsp-inventory) against canned responses: stages, refusal semantics, write-once,
/// the exact KQL sent, the table-name allow-list, probes and their split, advanced hunting throttling.
/// No live calls: every request goes to <see cref="FakeApi"/>.
/// </summary>
public sealed class CollectTests : IDisposable
{
    private const string WorkspaceId = "22222222-2222-2222-2222-222222222222";
    private readonly string _root = TestPaths.NewTempDirectory();

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private static TenantDocument Tenant(TenantDefaults? defaults = null, bool withWorkspace = true) => new()
    {
        Alias = "contoso",
        TenantId = "aaaaaaaa-1111-4aaa-8aaa-111111111111",
        Auth = new AuthSettings { Mode = AuthModes.Pkce, ClientId = "bbbbbbbb-2222-4bbb-8bbb-222222222222" },
        Workspaces = withWorkspace
            ? [new WorkspaceRef { SubscriptionId = "11111111-1111-1111-1111-111111111111", ResourceGroup = "rg-sentinel", WorkspaceName = "law-Sentinel", WorkspaceId = WorkspaceId }]
            : [],
        Defaults = defaults,
    };

    /// <summary>Every source answers. Specific routes before general ones: the first match wins.</summary>
    private static FakeApi HappyApi(FakeApi? api = null) => (api ?? new FakeApi())
        .Route("skipToken=page2", "tables-page2.json")
        .Route("/law-Sentinel/tables?api-version=2026-03-01", "tables-page1.json")
        .Route("/workspaces/law-Sentinel?api-version=2026-03-01", "workspace.json")
        .RouteQueryFixture($"/v1/workspaces/{WorkspaceId}/query", "Usage\n", "usage-result.json")
        .RouteQueryFixture($"/v1/workspaces/{WorkspaceId}/query", ", 4) by LspSource", "shared-source-counts-result.json")
        .RouteQueryFixture($"/v1/workspaces/{WorkspaceId}/query", "dcountif(", "source-counts-result.json")
        .RouteQueryFixture("runHuntingQuery", "dcountif(", "hunting-source-counts-result.json")
        .RouteQueryFixture($"/v1/workspaces/{WorkspaceId}/query", "where LspSource == \"unmatched\"", "shared-unmatched-result.json")
        .RouteQueryFixture($"/v1/workspaces/{WorkspaceId}/query", "extend LspSource = case(", "shared-result.json")
        .RouteQueryFixture($"/v1/workspaces/{WorkspaceId}/query", "union isfuzzy=true", "probe-result.json")
        .Route("getHuntingSchemaTables", "hunting-schema.json")
        .Route("runHuntingQuery", "hunting-result.json");

    private sealed class Recorder : IProgress<JobStage>
    {
        public Dictionary<string, JobStage> Stages { get; } = new();
        public List<string> Order { get; } = new();
        public void Report(JobStage value)
        {
            if (!Stages.ContainsKey(value.Name))
                Order.Add(value.Name);
            Stages[value.Name] = value;
        }
    }

    private sealed class Waits
    {
        public List<TimeSpan> Delays { get; } = new();
        public Task Delay(TimeSpan wait, CancellationToken _) { Delays.Add(wait); return Task.CompletedTask; }
    }

    private async Task<(string Summary, Recorder Stages, InventoryDocument? Inventory)> Collect(FakeApi api, TenantDocument? tenant = null, Waits? waits = null,
        LogPriority.Core.Baseline.BaselineSnapshot? baseline = null)
    {
        var store = new JsonStore(_root);
        var stages = new Recorder();
        var summary = await CollectOperation.RunAsync(store, tenant ?? Tenant(), api.Connection,
            new CollectOptions(baseline ?? TestBaseline.Snapshot, Delay: (waits ?? new Waits()).Delay), _ => { }, stages, CancellationToken.None);
        return (summary, stages, store.TryRead<InventoryDocument>("contoso", Documents.Inventory));
    }

    private static InventoryTable Table(InventoryDocument inventory, string name, string origin = TableOrigins.Workspace) =>
        inventory.Tables.Single(t => t.Name == name && t.Origin == origin);

    // ------------------------------------------------------------------ the whole run

    /// <summary>refresh = collect, then assess: what collect writes is what assess reads, and the result keeps the contract.</summary>
    [Fact]
    public async Task A_collected_inventory_is_assessed_into_a_valid_assessment()
    {
        var (_, _, inventory) = await Collect(HappyApi());
        var store = new JsonStore(_root);
        store.Write("contoso", Documents.Tenant, Tenant());

        var summary = AssessOperation.Run(store, "contoso", TestBaseline.Snapshot, _ => { }, null);

        Assert.StartsWith("Assessed contoso: Recommended layer", summary);
        var assessment = store.Read<AssessmentDocument>("contoso", Documents.Assessment);
        Assert.Equal(inventory!.CollectedAt, assessment.Inputs.InventoryCollectedAt);
        Assert.Contains(assessment.Tables, t => t.Status == TableStatuses.Active);
        using var json = JsonDocument.Parse(File.ReadAllBytes(store.DocumentPath("contoso", Documents.Assessment)));
        var errors = new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "assessment.schema.json")).Validate(json.RootElement);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(20)));
    }

    [Fact]
    public async Task A_full_collection_writes_the_inventory_with_every_stage()
    {
        using var api = HappyApi();

        var (summary, stages, inventory) = await Collect(api);

        Assert.Equal(CollectStages.All, stages.Order);
        Assert.All(CollectStages.All, s => Assert.Equal(StageStates.Succeeded, stages.Stages[s].State));
        Assert.Equal("2 sources with data in 1 workspace", stages.Stages[CollectStages.SharedSources].Detail);
        Assert.Equal("11 tables in 1 workspace", stages.Stages[CollectStages.WorkspaceTables].Detail); // ARM lists 11; Usage adds OldTable_CL
        Assert.Equal("6 tables with data in 1 workspace", stages.Stages[CollectStages.WorkspaceIngestion].Detail);
        Assert.Equal("3 tables probed, 1 with data", stages.Stages[CollectStages.TableProbes].Detail);
        Assert.Equal("5 Defender XDR tables (6 in advanced hunting)", stages.Stages[CollectStages.XdrTables].Detail);
        Assert.Equal("3 tables with rows in 7 days", stages.Stages[CollectStages.XdrActivity].Detail);
        Assert.NotNull(inventory);
        Assert.Equal("Collected 12 workspace tables (7 with data) and 5 Defender XDR tables (3 with data)", summary);

        Assert.Equal(new InventoryWindow { ActivityDays = 30, RecentDays = 7, XdrActivityDays = 7 }, inventory!.Window);
        Assert.Equal(90, inventory.Workspaces.Single().RetentionInDays);
        Assert.Equal(new InventoryCounts
        {
            WorkspaceTables = 12, WorkspaceTablesWithData = 7, RestoredOrSearchTables = 2,
            HuntingTables = 6, XdrTables = 5, XdrTablesWithData = 3,
        }, inventory.Counts);

        // Usage: GB rounded to 3 decimals; retention -1 inherits the workspace's 90 days.
        var signin = Table(inventory, "SigninLogs");
        Assert.Equal((ActivitySources.Usage, 41.203, 9.812, 30), (signin.Activity.Source, signin.Activity.Gb, signin.Activity.RecentGb, signin.Activity.ActiveDays));
        Assert.Equal(new DateTime(2026, 11, 13, 9, 0, 0, DateTimeKind.Utc), signin.Activity.LastSeen);
        Assert.Equal((90, 90, true, TableTiers.Analytics), (signin.RetentionInDays, signin.TotalRetentionInDays, signin.RetentionInherited, signin.Tier));
        Assert.Equal(("Microsoft", "DataCollectionRuleBased"), (signin.TableType, signin.TableSubType));
        Assert.Equal((180, 365, (bool?)null), (Table(inventory, "AuditLogs").RetentionInDays, Table(inventory, "AuditLogs").TotalRetentionInDays, Table(inventory, "AuditLogs").RetentionInherited));

        // Probes: rows for a table Usage did not report, 0 = confirmed empty.
        Assert.Equal((ActivitySources.Probe, 1200L), (Table(inventory, "SecurityEvent").Activity.Source, Table(inventory, "SecurityEvent").Activity.Rows));
        Assert.Equal((ActivitySources.Probe, 0L), (Table(inventory, "AzureActivity").Activity.Source, Table(inventory, "AzureActivity").Activity.Rows));
        Assert.Equal(0L, Table(inventory, "ContosoAudit_CL").Activity.Rows);

        // Not measured, each with the reason.
        Assert.Null(Table(inventory, "WeirdTable").Activity.Source);
        Assert.Contains("not in the baseline catalog", Table(inventory, "WeirdTable").Activity.Error);
        Assert.Equal(TableTiers.Basic, Table(inventory, "MyApp_CL").Tier);
        Assert.Contains("Basic plan, not probed", Table(inventory, "MyApp_CL").Activity.Error);
        Assert.Equal(TableTiers.DataLake, Table(inventory, "ContainerLogV2").Tier);

        // Usage reports a table ARM did not list; restored, search and unsafe names are left out.
        Assert.Equal(ActivitySources.Usage, Table(inventory, "OldTable_CL").Activity.Source);
        Assert.DoesNotContain(inventory.Tables, t => t.Name.EndsWith("_RST") || t.Name.EndsWith("_SRCH") || t.Name == "Bad-Name");
        Assert.Contains(inventory.Warnings, w => w.Contains("'Bad-Name'"));

        // Defender XDR: native tables only (SigninLogs is a workspace table), streaming linked.
        var device = Table(inventory, "DeviceProcessEvents", TableOrigins.Xdr);
        Assert.Equal((ActivitySources.Hunting, 1834522L, "Timestamp", TableTiers.XdrDefault), (device.Activity.Source, device.Activity.Rows, device.TimeColumn, device.Tier));
        var streamed = Assert.Single(device.StreamedTo!);
        Assert.Equal(("law-Sentinel", "Analytics", TableTiers.Analytics, 90, 180), (streamed.Workspace, streamed.Plan, streamed.Tier, streamed.RetentionInDays, streamed.TotalRetentionInDays));
        Assert.Equal(0L, Table(inventory, "IdentityLogonEvents", TableOrigins.Xdr).Activity.Rows); // camelCase result keys
        Assert.Null(Table(inventory, "EmailEvents", TableOrigins.Xdr).StreamedTo);
        Assert.DoesNotContain(inventory.Tables, t => t.Name == "SigninLogs" && t.Origin == TableOrigins.Xdr);
        Assert.Contains("no Timestamp or TimeGenerated", Table(inventory, "ContosoTimeless", TableOrigins.Xdr).Activity.Error);

        // Shared tables: every CommonSecurityLog source of the baseline is listed (0 = measured, none),
        // unmatched rows come with their biggest vendor/product groups. Syslog is on the Basic plan: not scanned.
        var cef = inventory.SharedSources.Where(s => s.Table == "CommonSecurityLog").ToList();
        Assert.Equal(TestBaseline.Snapshot.SharedSources.Count(s => s.Table == "CommonSecurityLog") + 1, cef.Count);
        var fortigate = cef.Single(s => s.SourceId == "fortigate");
        Assert.Equal((1200000L, 3.1, "law-Sentinel"), (fortigate.Rows, fortigate.Gb, fortigate.Workspace));
        Assert.Equal(new DateTime(2026, 11, 13, 9, 40, 0, DateTimeKind.Utc), fortigate.LastSeen);
        Assert.Equal(0L, cef.Single(s => s.SourceId == "acronis").Rows);
        var unmatched = cef[^1];
        Assert.Equal(("unmatched", 900L), (unmatched.SourceId, unmatched.Rows));
        Assert.Equal(new[] { ("Contoso", "Gateway", 850L), ("Fabrikam", "Edge", 50L) },
            unmatched.TopUnmatched!.Select(g => (g.Vendor!, g.Product!, g.Rows)));
        var syslog = inventory.SharedSources.Where(s => s.Table == "Syslog").ToList();
        Assert.Equal(TestBaseline.Snapshot.SharedSources.Count(s => s.Table == "Syslog") + 1, syslog.Count);
        Assert.All(syslog, s => Assert.Null(s.Rows));
        Assert.All(syslog, s => Assert.Contains("Basic plan", s.Error));
        Assert.DoesNotContain(api.Calls, c => c.Url.Contains("/search?"));

        // Log sources: counts per dimension (window, recent days), whole table and per source; a Basic table is not counted.
        Assert.Equal("3 tables counted", stages.Stages[CollectStages.LogSources].Detail);
        Assert.Equal(new[] { ("hosts", 12L, 11L), ("devices", 4L, 3L) },
            Table(inventory, "CommonSecurityLog").Sources!.Select(c => (c.Dimension, c.Seen!.Value, c.Recent!.Value)));
        Assert.Equal(new[] { ("hosts", 4L, 4L), ("devices", 4L, 3L) }, fortigate.Sources!.Select(c => (c.Dimension, c.Seen!.Value, c.Recent!.Value)));
        Assert.Equal(new[] { 0L, 0L }, cef.Single(s => s.SourceId == "acronis").Sources!.Select(c => c.Seen!.Value)); // no rows: no sources
        Assert.Equal((12L, 11L, 30, 7), (Table(inventory, "SecurityEvent").Sources![0].Seen!.Value, Table(inventory, "SecurityEvent").Sources![0].Recent!.Value,
            Table(inventory, "SecurityEvent").Sources![0].Days, Table(inventory, "SecurityEvent").Sources![0].RecentDays));
        Assert.Equal((405L, 400L, 7), (device.Sources![0].Seen!.Value, device.Sources[0].Recent!.Value, device.Sources[0].Days));
        Assert.Contains("Basic plan", Assert.Single(Table(inventory, "Syslog").Sources!).Error);
        Assert.Null(Table(inventory, "SigninLogs").Sources); // a table without a source column

        // The written file is the contract.
        var errors = new MiniJsonSchema(Path.Combine(TestPaths.Schemas, "inventory.schema.json"))
            .Validate(JsonDocument.Parse(File.ReadAllBytes(Path.Combine(_root, "contoso", "inventory.json"))).RootElement);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(20)));
    }

    // ------------------------------------------------------------------ the exact KQL

    [Fact]
    public async Task The_queries_sent_are_exactly_the_golden_ones()
    {
        using var api = HappyApi();

        await Collect(api);

        Assert.Equal(
            new[]
            {
                """
                Usage
                | where TimeGenerated > ago(30d)
                | extend Plan = column_ifexists("Plan", "")
                | summarize GB = sum(Quantity) / 1000., BillableGB = sumif(Quantity, IsBillable == true) / 1000.,
                    FirstHour = min(StartTime), LastHour = max(EndTime), ActiveDays = dcount(bin(StartTime, 1d)),
                    RecentGB = sumif(Quantity, StartTime > ago(7d)) / 1000.,
                    Plan = take_any(Plan), Solution = take_any(Solution)
                    by DataType
                """,
                """
                union isfuzzy=true
                  (SecurityEvent | where TimeGenerated > ago(30d)
                     | summarize Rows = count(), First = min(TimeGenerated), Last = max(TimeGenerated) | extend Table = "SecurityEvent"),
                  (AzureActivity | where TimeGenerated > ago(30d)
                     | summarize Rows = count(), First = min(TimeGenerated), Last = max(TimeGenerated) | extend Table = "AzureActivity"),
                  (ContosoAudit_CL | where TimeGenerated > ago(30d)
                     | summarize Rows = count(), First = min(TimeGenerated), Last = max(TimeGenerated) | extend Table = "ContosoAudit_CL")
                | where Rows > 0
                """,
                """
                union isfuzzy=true
                  (DeviceProcessEvents | summarize Rows = count(), Last = max(Timestamp) | extend Table = "DeviceProcessEvents"),
                  (IdentityLogonEvents | summarize Rows = count(), Last = max(Timestamp) | extend Table = "IdentityLogonEvents"),
                  (EmailEvents | summarize Rows = count(), Last = max(Timestamp) | extend Table = "EmailEvents"),
                  (AlertEvidence | summarize Rows = count(), Last = max(Timestamp) | extend Table = "AlertEvidence")
                """,
            }.Select(q => q.ReplaceLineEndings("\n")),
            api.Queries.Where(q => !q.Contains("LspSource") && !q.Contains("dcountif")).Select(q => q.ReplaceLineEndings("\n")));
        Assert.Contains(api.Calls, c => c.Url.Contains("/query") && c.Body!.Contains("\"timespan\":\"P30D\""));

        // Stage 7: log sources of the tables with data, counted only (distinct non-empty values of the catalog's columns).
        var counts = api.Queries.Where(q => q.Contains("dcountif")).Select(q => q.ReplaceLineEndings("\n")).ToList();
        Assert.Equal(
            new[]
            {
                """
                SecurityEvent
                | where TimeGenerated > ago(30d)
                | summarize S0 = dcountif(Computer, isnotempty(Computer), 4), R0 = dcountif(Computer, isnotempty(Computer) and TimeGenerated > ago(7d), 4)
                """,
                """
                CommonSecurityLog
                | where TimeGenerated > ago(30d)
                | summarize S0 = dcountif(Computer, isnotempty(Computer), 4), R0 = dcountif(Computer, isnotempty(Computer) and TimeGenerated > ago(7d), 4), S1 = dcountif(DeviceName, isnotempty(DeviceName), 4), R1 = dcountif(DeviceName, isnotempty(DeviceName) and TimeGenerated > ago(7d), 4)
                """,
                InventoryQueries.SharedSourceCounts("CommonSecurityLog", TestBaseline.Snapshot.SharedSources.Where(s => s.Table == "CommonSecurityLog").ToList(),
                    SourceDimensions.Of("CommonSecurityLog"), 30, 7),
                """
                union isfuzzy=true
                  (DeviceProcessEvents | summarize S0 = dcountif(DeviceId, isnotempty(DeviceId), 4), R0 = dcountif(DeviceId, isnotempty(DeviceId) and Timestamp > ago(7d), 4) | extend Table = "DeviceProcessEvents")
                """,
            }.Select(q => q.ReplaceLineEndings("\n")),
            counts);
        Assert.EndsWith("| summarize S0 = dcountif(Computer, isnotempty(Computer), 4), R0 = dcountif(Computer, isnotempty(Computer) and TimeGenerated > ago(7d), 4), " +
                        "S1 = dcountif(DeviceName, isnotempty(DeviceName), 4), R1 = dcountif(DeviceName, isnotempty(DeviceName) and TimeGenerated > ago(7d), 4) by LspSource", counts[2]);
        Assert.Contains(api.Calls, c => c.Url.Contains("runHuntingQuery") && c.Body!.Contains("\"Timespan\":\"P7D\""));

        // The shared-table queries: every vetted CommonSecurityLog filter, in the baseline's file order.
        var shared = api.Queries.Where(q => q.Contains("LspSource") && !q.Contains("dcountif")).Select(q => q.ReplaceLineEndings("\n")).ToList();
        Assert.Equal(2, shared.Count);
        var expectedCases = string.Join("", TestBaseline.Snapshot.SharedSources.Where(s => s.Table == "CommonSecurityLog")
            .Select(s => $"    ({s.Filter}), \"{s.SourceId}\",\n"));
        Assert.Equal(InventoryQueries.SharedSources("CommonSecurityLog",
            TestBaseline.Snapshot.SharedSources.Where(s => s.Table == "CommonSecurityLog").ToList(), 30).ReplaceLineEndings("\n"), shared[0]);
        Assert.Contains(expectedCases, shared[0]);
        Assert.Contains("| where LspSource == \"unmatched\"\n| summarize Rows = count() by DeviceVendor, DeviceProduct\n| top 20 by Rows", shared[1]);
    }

    private static readonly IReadOnlyList<LogPriority.Core.Baseline.SharedSource> TwoSources =
    [
        new() { SourceId = "acronis", DisplayName = "A", Table = "CommonSecurityLog", Filter = "DeviceVendor =~ \"Acronis\"", Connector = "c",
                Classification = "primary", Category = "Security Alerts", Description = "d", RecommendedTier = "analytics" },
        new() { SourceId = "trendmicro-deep-security", DisplayName = "T", Table = "CommonSecurityLog",
                Filter = "(DeviceVendor =~ \"Trend Micro\" or DeviceVendor =~ \"TrendMicro\") and DeviceProduct startswith \"Deep Security\"",
                Connector = "c", Classification = "primary", Category = "Security Alerts", Description = "d", RecommendedTier = "analytics" },
    ];

    [Fact]
    public void The_shared_source_query_is_one_case_per_table_with_unmatched_last()
    {
        Assert.Equal("""
            CommonSecurityLog
            | where TimeGenerated > ago(30d)
            | extend LspSource = case(
                (DeviceVendor =~ "Acronis"), "acronis",
                ((DeviceVendor =~ "Trend Micro" or DeviceVendor =~ "TrendMicro") and DeviceProduct startswith "Deep Security"), "trendmicro-deep-security",
                "unmatched")
            | summarize Rows = count(), GB = sum(_BilledSize) / 1e9, Last = max(TimeGenerated) by LspSource
            """.ReplaceLineEndings("\n"), InventoryQueries.SharedSources("CommonSecurityLog", TwoSources, 30).ReplaceLineEndings("\n"));
    }

    [Fact]
    public void The_unmatched_query_groups_Syslog_by_facility_and_process()
    {
        Assert.Equal("""
            Syslog
            | where TimeGenerated > ago(14d)
            | extend LspSource = "unmatched"
            | where LspSource == "unmatched"
            | summarize Rows = count() by Facility, ProcessName
            | top 20 by Rows
            """.ReplaceLineEndings("\n"), InventoryQueries.SharedSourcesUnmatched("Syslog", TwoSources, 14).ReplaceLineEndings("\n"));
        Assert.Throws<ArgumentException>(() => InventoryQueries.SharedSources("SecurityEvent", TwoSources, 30));
        Assert.Throws<ArgumentException>(() => InventoryQueries.SharedSources("CommonSecurityLog", [TwoSources[0] with { SourceId = "Bad Id\"" }], 30));
    }

    [Fact]
    public async Task The_windows_come_from_the_tenant_settings()
    {
        using var api = HappyApi();

        await Collect(api, Tenant(new TenantDefaults { ActivityDays = 14, RecentDays = 3, XdrActivityDays = 5 }));

        Assert.Contains("ago(14d)", api.Queries[0]);
        Assert.Contains("StartTime > ago(3d)", api.Queries[0]);
        Assert.Contains(api.Calls, c => c.Url.Contains("/query") && c.Body!.Contains("\"timespan\":\"P14D\""));
        Assert.Contains(api.Calls, c => c.Url.Contains("runHuntingQuery") && c.Body!.Contains("\"Timespan\":\"P5D\""));
    }

    [Fact]
    public async Task No_query_ever_names_a_table_outside_the_allow_list()
    {
        using var api = HappyApi();

        await Collect(api);

        Assert.DoesNotContain(api.Queries, q => q.Contains("Bad-Name", StringComparison.Ordinal));
        var names = api.Queries.SelectMany(q => System.Text.RegularExpressions.Regex.Matches(q, "Table = \"([^\"]*)\"").Select(m => m.Groups[1].Value));
        Assert.All(names, n => Assert.True(InventoryQueries.IsSafeTableName(n), n));
    }

    [Theory]
    [InlineData("SigninLogs", true)]
    [InlineData("MyApp_CL", true)]
    [InlineData("Bad-Name", false)]
    [InlineData("T | take 1", false)]
    [InlineData("T;drop", false)]
    [InlineData("Tâble", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Table_names_are_allowed_into_KQL_only_as_letters_digits_and_underscores(string? name, bool safe)
    {
        Assert.Equal(safe, InventoryQueries.IsSafeTableName(name));
        if (!safe && name is not null)
            Assert.Throws<ArgumentException>(() => InventoryQueries.ProbeBatch([name], 30));
    }

    // ------------------------------------------------------------------ probes

    [Fact]
    public async Task Probes_turned_off_skip_the_stage_and_say_why_per_table()
    {
        using var api = HappyApi();

        var (_, stages, inventory) = await Collect(api, Tenant(new TenantDefaults { ProbeEmptyTables = false }));

        Assert.Equal((StageStates.Skipped, "Turned off in Settings"), (stages.Stages[CollectStages.TableProbes].State, stages.Stages[CollectStages.TableProbes].Detail));
        Assert.DoesNotContain(api.Queries, q => q.Contains("| where Rows > 0"));
        Assert.Contains("turned off in Settings", Table(inventory!, "SecurityEvent").Activity.Error);
    }

    [Fact]
    public async Task Basic_and_Auxiliary_tables_are_probed_one_by_one_through_search_only_when_turned_on()
    {
        using var api = HappyApi(new FakeApi().RouteQueryFixture("/search?timespan=P30D", "MyApp_CL", "probe-result.json")
            .RouteQuery("/search?timespan=P30D", "ContainerLogV2", HttpStatusCode.OK, """{ "tables": [] }""")
            .RouteQuery("/search?timespan=P30D", "where LspSource == \"unmatched\"", HttpStatusCode.OK, """{ "tables": [] }""")
            .RouteQueryFixture("/search?timespan=P30D", "Syslog\n", "shared-result.json"));

        var (_, _, inventory) = await Collect(api, Tenant(new TenantDefaults { ProbeLowCostPlans = true }));

        // Two Basic/Auxiliary probes, Syslog (Basic) scanned for its sources (query plus unmatched query), and its log
        // sources counted (whole table, then per source).
        var searches = api.Calls.Where(c => c.Url.Contains("/search?")).ToList();
        Assert.Equal(6, searches.Count);
        Assert.All(Table(inventory!, "Syslog").Sources!, c => Assert.Null(c.Error));
        Assert.All(inventory!.SharedSources.Where(s => s.Table == "Syslog"), s => Assert.NotNull(s.Rows));
        Assert.Equal(900L, inventory.SharedSources.Single(s => s.Table == "Syslog" && s.SourceId == "unmatched").Rows);
        Assert.Contains("""
            MyApp_CL
            | where TimeGenerated > ago(30d)
            | summarize Rows = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
            | extend Table = "MyApp_CL"
            """.ReplaceLineEndings("\n"), api.Queries.Select(q => q.ReplaceLineEndings("\n")));
        Assert.Equal((ActivitySources.Probe, 0L), (Table(inventory!, "ContainerLogV2").Activity.Source, Table(inventory!, "ContainerLogV2").Activity.Rows));
    }

    [Fact]
    public async Task A_failing_probe_batch_is_split_until_the_one_bad_table_is_found()
    {
        const string semanticError = """{"error":{"code":"BadArgumentError","message":"The request had some invalid properties","innererror":{"code":"SemanticError","message":"'Broken_CL' could not be resolved"}}}""";
        using var api = new FakeApi()
            .RouteQuery("/query", "Broken_CL", HttpStatusCode.BadRequest, semanticError)
            .RouteQueryFixture("/query", "union isfuzzy=true", "probe-result.json");
        var warnings = new List<string>();

        var results = await new TableProber(new LogAnalyticsClient(api.Connection), _ => { })
            .ProbeAnalyticsAsync(WorkspaceId, "law-Sentinel", ["SecurityEvent", "AzureActivity", "Broken_CL", "AuditLogs", "Syslog"], 30, warnings, CancellationToken.None);

        Assert.Contains("could not be resolved", results["Broken_CL"].Error);
        Assert.Null(results["Broken_CL"].Rows);
        Assert.Equal(1200L, results["SecurityEvent"].Rows);
        Assert.All(new[] { "AzureActivity", "AuditLogs", "Syslog" }, t => Assert.Equal(0L, results[t].Rows));
        // 5 tables fail → [2 ok | 3 fail] → the 3 split into [Broken_CL alone, fails | 2 ok]: 5 queries.
        Assert.Contains(api.Queries, q => q.Contains("(Broken_CL") && !q.Contains("(AuditLogs") && !q.Contains("(AzureActivity"));
        Assert.Equal(5, api.Queries.Count);
    }

    // ------------------------------------------------------------------ advanced hunting throttling

    [Fact]
    public async Task Advanced_hunting_429_waits_for_Retry_After_and_retries()
    {
        using var api = HappyApi(new FakeApi().RouteQuery("runHuntingQuery", "union", HttpStatusCode.TooManyRequests,
            File.ReadAllText(Path.Combine(FakeApi.Fixtures, "hunting-429.json")), times: 1, retryAfter: TimeSpan.FromSeconds(7)));
        var waits = new Waits();

        var (_, stages, inventory) = await Collect(api, waits: waits);

        Assert.Equal(new[] { TimeSpan.FromSeconds(7) }, waits.Delays);
        Assert.Equal(StageStates.Succeeded, stages.Stages[CollectStages.XdrActivity].State);
        Assert.Equal(1834522L, Table(inventory!, "DeviceProcessEvents", TableOrigins.Xdr).Activity.Rows);
    }

    [Fact]
    public async Task When_the_hunting_quota_stays_used_up_the_stage_fails_and_the_rest_is_written()
    {
        using var api = HappyApi(new FakeApi().RouteQuery("runHuntingQuery", "union", HttpStatusCode.TooManyRequests,
            File.ReadAllText(Path.Combine(FakeApi.Fixtures, "hunting-429.json")), retryAfter: TimeSpan.FromSeconds(50)));
        var waits = new Waits();

        var (summary, stages, inventory) = await Collect(api, waits: waits);

        // Budget 2 minutes: 50 + 50 s, the third wait would pass it.
        Assert.Equal(new[] { TimeSpan.FromSeconds(50), TimeSpan.FromSeconds(50) }, waits.Delays);
        var stage = stages.Stages[CollectStages.XdrActivity];
        Assert.Equal(StageStates.Failed, stage.State);
        Assert.Contains("try again in 15 minutes", stage.Detail);
        Assert.Contains("15 minutes", stage.Hint);
        Assert.EndsWith("Not collected: Defender XDR activity", summary);
        Assert.Null(Table(inventory!, "DeviceProcessEvents", TableOrigins.Xdr).Activity.Source);
        Assert.Equal(ActivitySources.Usage, Table(inventory!, "SigninLogs").Activity.Source);
    }

    [Fact]
    public async Task The_transport_honours_Retry_After_and_caps_each_wait()
    {
        var waits = new Waits();
        var answers = new Queue<HttpResponseMessage>(new[]
        {
            Throttled(TimeSpan.FromSeconds(3)), Throttled(TimeSpan.FromSeconds(900)), new HttpResponseMessage(HttpStatusCode.OK),
        });
        using var handler = new BearerTokenHandler((_, _) => Task.FromResult("token"), null, waits.Delay) { InnerHandler = new QueueHandler(answers) };
        using var client = new HttpClient(handler);

        var response = await client.GetAsync("https://graph.microsoft.com/v1.0/x");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new[] { TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(60) }, waits.Delays);

        static HttpResponseMessage Throttled(TimeSpan retryAfter)
        {
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(retryAfter);
            return response;
        }
    }

    private sealed class QueueHandler(Queue<HttpResponseMessage> answers) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(answers.Dequeue());
    }

    [Fact]
    public async Task A_429_that_reaches_a_client_carries_its_Retry_After()
    {
        using var api = new FakeApi().RouteQuery("runHuntingQuery", "T", HttpStatusCode.TooManyRequests, "{}", retryAfter: TimeSpan.FromSeconds(42));

        var ex = await Assert.ThrowsAsync<LogPriorityException>(() => new HuntingClient(api.Connection).RunAsync("T", "P1D", "test", CancellationToken.None));

        Assert.Equal((429, TimeSpan.FromSeconds(42)), (ex.HttpStatus, ex.RetryAfter));
    }

    // ------------------------------------------------------------------ refusals and failures

    private const string Forbidden = """{"error":{"code":"AuthorizationFailed","message":"The client does not have authorization to perform action."}}""";

    [Fact]
    public async Task A_refused_hunting_schema_fails_its_stage_and_the_workspace_tables_are_written()
    {
        using var api = HappyApi(new FakeApi().RouteBody("getHuntingSchemaTables", HttpStatusCode.Forbidden, Forbidden));

        var (summary, stages, inventory) = await Collect(api);

        Assert.Equal(StageStates.Failed, stages.Stages[CollectStages.XdrTables].State);
        Assert.Contains("ThreatHunting.Read.All", stages.Stages[CollectStages.XdrTables].Hint);
        Assert.Equal((StageStates.Skipped, "Needs the Defender XDR tables"), (stages.Stages[CollectStages.XdrActivity].State, stages.Stages[CollectStages.XdrActivity].Detail));
        Assert.EndsWith("Not collected: Defender XDR tables", summary);
        Assert.DoesNotContain(inventory!.Tables, t => t.Origin == TableOrigins.Xdr);
        Assert.Equal(12, inventory.Counts.WorkspaceTables);
        Assert.DoesNotContain(api.Requests, u => u.Contains("runHuntingQuery"));
    }

    [Fact]
    public async Task A_refused_hunting_query_fails_only_the_activity_stage()
    {
        using var api = HappyApi(new FakeApi().RouteBody("runHuntingQuery", HttpStatusCode.Forbidden, Forbidden));

        var (_, stages, inventory) = await Collect(api);

        Assert.Equal(StageStates.Succeeded, stages.Stages[CollectStages.XdrTables].State);
        Assert.Equal(StageStates.Failed, stages.Stages[CollectStages.XdrActivity].State);
        Assert.Equal(5, inventory!.Counts.XdrTables);
        Assert.All(inventory.Tables.Where(t => t.Origin == TableOrigins.Xdr), t => Assert.Null(t.Activity.Source));
    }

    [Fact]
    public async Task A_refused_Usage_query_fails_ingestion_skips_probes_for_that_workspace_and_says_why()
    {
        using var api = HappyApi(new FakeApi().RouteBody("/query", HttpStatusCode.Forbidden, Forbidden));

        var (_, stages, inventory) = await Collect(api);

        Assert.Equal(StageStates.Failed, stages.Stages[CollectStages.WorkspaceIngestion].State);
        Assert.Contains("law-Sentinel", stages.Stages[CollectStages.WorkspaceIngestion].Detail);
        Assert.Equal(StageStates.Skipped, stages.Stages[CollectStages.TableProbes].State);
        Assert.Contains("Usage table could not be read", Table(inventory!, "SigninLogs").Activity.Error);
        Assert.Equal(StageStates.Succeeded, stages.Stages[CollectStages.XdrActivity].State);
    }

    [Fact]
    public async Task A_filter_that_fails_vetting_skips_only_its_own_source()
    {
        // A snapshot whose fortigate filter tries to append to the query.
        var baseline = TestBaseline.Snapshot with
        {
            SharedSources = TestBaseline.Snapshot.SharedSources
                .Select(s => s.SourceId == "fortigate" ? s with { Filter = s.Filter + " | take 1" } : s).ToList(),
        };
        using var api = HappyApi();

        var (_, stages, inventory) = await Collect(api, baseline: baseline);

        var query = api.Queries.Single(q => q.Contains("extend LspSource") && !q.Contains("where LspSource ==") && !q.Contains("dcountif"));
        Assert.DoesNotContain("take 1", query);
        Assert.DoesNotContain("\"fortigate\"", query);
        Assert.Contains("\"paloalto-panos\"", query);
        var fortigate = inventory!.SharedSources.Single(s => s.SourceId == "fortigate");
        Assert.Null(fortigate.Rows);
        Assert.Contains("did not pass vetting", fortigate.Error);
        Assert.Equal(300L, inventory.SharedSources.Single(s => s.SourceId == "paloalto-panos").Rows);
        Assert.Contains(inventory.Warnings, w => w.Contains("fortigate") && w.Contains("skipped"));
        Assert.Equal(StageStates.Succeeded, stages.Stages[CollectStages.SharedSources].State);
    }

    [Fact]
    public async Task A_refused_shared_table_query_fails_only_its_stage()
    {
        using var api = HappyApi(new FakeApi().RouteQuery("/query", "extend LspSource", HttpStatusCode.Forbidden, Forbidden));

        var (summary, stages, inventory) = await Collect(api);

        Assert.Equal(StageStates.Failed, stages.Stages[CollectStages.SharedSources].State);
        Assert.Contains("law-Sentinel", stages.Stages[CollectStages.SharedSources].Detail);
        // The same refusal stops the per-source count of stage 7 in that workspace.
        Assert.EndsWith("Not collected: Shared table sources, Log sources", summary);
        Assert.DoesNotContain(inventory!.SharedSources, s => s.Table == "CommonSecurityLog");
        Assert.Equal(StageStates.Succeeded, stages.Stages[CollectStages.XdrActivity].State);
    }

    [Fact]
    public async Task Without_data_in_the_shared_tables_the_stage_is_skipped()
    {
        using var api = HappyApi(new FakeApi().RouteBody("/query", HttpStatusCode.OK, """{ "tables": [] }"""));

        var (_, stages, inventory) = await Collect(api);

        Assert.Equal((StageStates.Skipped, "No data in CommonSecurityLog or Syslog"),
            (stages.Stages[CollectStages.SharedSources].State, stages.Stages[CollectStages.SharedSources].Detail));
        Assert.Empty(inventory!.SharedSources);
    }

    [Fact]
    public async Task Workspace_tables_and_hunting_schema_both_refused_fails_the_run_and_writes_nothing()
    {
        using var api = new FakeApi()
            .RouteBody("/workspaces/law-Sentinel", HttpStatusCode.Forbidden, Forbidden)
            .RouteBody("getHuntingSchemaTables", HttpStatusCode.Forbidden, Forbidden);

        var ex = await Assert.ThrowsAsync<LogPriorityException>(() => Collect(api));

        Assert.Contains("Nothing was written", ex.Message);
        Assert.Equal(403, ex.HttpStatus);
        Assert.NotNull(ex.Hint);
        Assert.False(Directory.Exists(Path.Combine(_root, "contoso")));
    }

    [Fact]
    public async Task A_session_that_ends_stops_the_run_before_anything_is_written()
    {
        var signedOut = new LogPriorityException("Signed out of 'contoso': the refresh token expired.") { HttpStatus = 401 };
        using var api = HappyApi(new FakeApi().Throw("runHuntingQuery", signedOut));

        var ex = await Assert.ThrowsAsync<LogPriorityException>(() => Collect(api));

        Assert.Same(signedOut, ex);
        Assert.False(File.Exists(Path.Combine(_root, "contoso", "inventory.json")));
    }

    [Fact]
    public async Task Without_a_workspace_only_Defender_XDR_is_collected()
    {
        using var api = HappyApi();

        var (_, stages, inventory) = await Collect(api, Tenant(withWorkspace: false));

        Assert.All(CollectStages.PerWorkspace, s => Assert.Equal((StageStates.Skipped, CollectStages.NoWorkspace), (stages.Stages[s].State, stages.Stages[s].Detail)));
        Assert.DoesNotContain(api.Requests, u => u.Contains("management.azure.com") || u.Contains("loganalytics"));
        // SigninLogs is in no selected workspace and not marked defenderNative: it counts as XDR here.
        Assert.Equal(6, inventory!.Counts.XdrTables);
        Assert.Equal(0, inventory.Counts.WorkspaceTables);
    }

    // ------------------------------------------------------------------ readers and rules

    [Fact]
    public void The_tables_reader_keeps_configuration_not_columns()
    {
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(FakeApi.Fixtures, "tables-page1.json")));

        var table = WorkspaceTablesClient.Read(json.RootElement.GetProperty("value")[1])!;

        Assert.Equal(new WorkspaceTableInfo("AuditLogs", "Analytics", 180, 365, 185, new DateTime(2026, 9, 1, 10, 0, 0, DateTimeKind.Utc),
            "Succeeded", "Microsoft", "DataCollectionRuleBased", table.Solutions, table.Categories), table);
        Assert.Equal(new[] { "LogManagement" }, table.Solutions);
    }

    [Fact]
    public void The_hunting_schema_reader_picks_Timestamp_before_TimeGenerated()
    {
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(FakeApi.Fixtures, "hunting-schema.json")));

        var tables = HuntingSchemaClient.Read(json.RootElement.GetProperty("value").EnumerateArray().Select(e => e.Clone()));

        Assert.Equal("Timestamp", tables.Single(t => t.Name == "AlertEvidence").TimeColumn);
        Assert.Equal("TimeGenerated", tables.Single(t => t.Name == "SigninLogs").TimeColumn);
        Assert.Null(tables.Single(t => t.Name == "ContosoTimeless").TimeColumn);
    }

    [Theory]
    [InlineData("Analytics", false, false, TableTiers.Analytics)]
    [InlineData("Basic", false, false, TableTiers.Basic)]
    [InlineData("Auxiliary", false, false, TableTiers.DataLake)]
    [InlineData(null, false, false, TableTiers.Analytics)]
    [InlineData("Something new", false, false, TableTiers.Analytics)]
    [InlineData(null, true, false, TableTiers.XdrDefault)]
    [InlineData("Analytics", true, true, TableTiers.Analytics)]
    [InlineData("Auxiliary", true, true, TableTiers.DataLake)]
    public void TierOf_is_the_one_place_tiers_are_decided(string? plan, bool xdrNative, bool streamed, string tier)
    {
        Assert.Equal(tier, TableTier.TierOf(plan, xdrNative, streamed));
    }

    [Theory]
    [InlineData(-1, -1, 90, 90, 90, true)]     // inherits the workspace
    [InlineData(null, null, 90, 90, 90, true)]
    [InlineData(30, 365, 90, 30, 365, false)]
    [InlineData(180, -1, 90, 180, 180, false)] // no long-term retention beyond the interactive one
    [InlineData(-1, 730, null, null, 730, true)]
    public void Retention_minus_one_inherits_the_workspace(int? retention, int? total, int? workspace, int? expected, int? expectedTotal, bool inherited)
    {
        Assert.Equal((expected, expectedTotal, inherited), TableTier.ResolveRetention(retention, total, workspace));
    }
}
