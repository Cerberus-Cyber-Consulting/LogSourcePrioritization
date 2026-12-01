using LogPriority.Core.Auth;
using LogPriority.Core.Baseline;
using LogPriority.Core.Clients;
using LogPriority.Core.Inventory;
using LogPriority.Core.Jobs;
using LogPriority.Core.Model;
using LogPriority.Core.Storage;

namespace LogPriority.Core.Operations;

/// <param name="Baseline">The vendored Log Baseline: which tables are worth probing, which are Defender XDR-native.</param>
/// <param name="SaveRaw">Save every response body under data/&lt;alias&gt;/raw/.</param>
/// <param name="Delay">For tests: how to wait when advanced hunting is throttled (default Task.Delay).</param>
public sealed record CollectOptions(
    BaselineSnapshot Baseline, bool SaveRaw = false, bool FreshSignIn = false, Func<TimeSpan, CancellationToken, Task>? Delay = null);

/// <summary>The stages of a collect (and refresh) job, in the order the wizard lists them (lsp-inventory).</summary>
public static class CollectStages
{
    public const string WorkspaceTables = "Workspace tables";
    public const string WorkspaceIngestion = "Workspace ingestion";
    public const string TableProbes = "Table probes";
    public const string SharedSources = "Shared table sources";
    public const string XdrTables = "Defender XDR tables";
    public const string XdrActivity = "Defender XDR activity";
    public const string LogSources = "Log sources";

    public static readonly IReadOnlyList<string> All = new[]
    {
        WorkspaceTables, WorkspaceIngestion, TableProbes, SharedSources, XdrTables, XdrActivity, LogSources,
    };

    /// <summary>Stages 1–4 run per selected workspace; 5–6 once per tenant.</summary>
    public static readonly IReadOnlyList<string> PerWorkspace = new[] { WorkspaceTables, WorkspaceIngestion, TableProbes, SharedSources };

    public const string NotImplemented = "Not implemented yet";
    public const string NoWorkspace = "No Sentinel workspace selected";

    /// <summary>Lists every stage as pending, so the UI shows the whole list from the start.</summary>
    public static void Announce(IProgress<JobStage> stages)
    {
        foreach (var name in All)
            stages.Report(new JobStage(name, StageStates.Pending));
    }
}

/// <summary>
/// collect: reads the tenant's workspace tables and Defender XDR tables and measures which ones receive
/// data → inventory.json (lsp-inventory). Run as a serve job (it needs the sign-in in the TokenStore).
///
/// A source the account may not read (403, or 401 with a hint) fails only its own stage (or its own
/// workspace within a stage); the others go on and the file is written with what was read. If neither
/// workspace tables nor the Defender XDR tables could be read there is nothing to assess: the run fails
/// and writes nothing. Anything else (signed out, network, a bug) fails the whole run before the file is
/// written, so a failure halfway never leaves a half-updated tenant folder. The file is written once,
/// atomically, at the end.
/// </summary>
public static class CollectOperation
{
    private sealed class NoStages : IProgress<JobStage>
    {
        public void Report(JobStage value) { }
    }

    /// <returns>A one-line summary of what was written.</returns>
    public static async Task<string> RunAsync(JsonStore store, TokenStore tokens, string alias, CollectOptions options, Action<string> log,
        IProgress<JobStage>? stages, Action<string>? httpLog, CancellationToken cancellationToken)
    {
        var tenant = store.TryRead<TenantDocument>(alias, Documents.Tenant)
            ?? throw new LogPriorityException($"No tenant '{alias}' in {store.DataRoot}. Add it in the UI first.");
        if (tenant.Auth.Mode == AuthModes.Offline)
            throw new LogPriorityException($"'{alias}' is demo data: there is no tenant to collect from.");

        // Raw responses go to data/<alias>/raw/<timestamp>/: tenant data, git-ignored, never served.
        RawResponseLog? raw = null;
        if (options.SaveRaw)
        {
            raw = new RawResponseLog(Path.Combine(store.TenantDirectory(alias), "raw", DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")));
            log($"saving raw responses to {raw.Folder}");
        }

        using var api = TenantConnection.Connect(tenant, tokens, log, httpLog, raw, options.FreshSignIn);
        return await RunAsync(store, tenant, api, options, log, stages, cancellationToken);
    }

    /// <summary>The collection itself, on an already connected <paramref name="api"/> (tests pass a fake one).</summary>
    public static async Task<string> RunAsync(JsonStore store, TenantDocument tenant, ApiConnection api, CollectOptions options,
        Action<string> log, IProgress<JobStage>? stages, CancellationToken cancellationToken)
    {
        stages ??= new NoStages();
        CollectStages.Announce(stages);
        var run = new CollectRun(tenant, api, options, log, stages, cancellationToken);
        var inventory = await run.ExecuteAsync();

        store.Write(tenant.Alias, Documents.Inventory, inventory);
        log($"wrote {store.DocumentPath(tenant.Alias, Documents.Inventory)} ({inventory.Tables.Count} tables)");
        foreach (var warning in inventory.Warnings)
            log($"warning: {warning}");

        var c = inventory.Counts;
        var text = $"Collected {c.WorkspaceTables} workspace tables ({c.WorkspaceTablesWithData} with data) and " +
                   $"{c.XdrTables} Defender XDR tables ({c.XdrTablesWithData} with data)";
        return run.Failed.Count > 0 ? $"{text}. Not collected: {string.Join(", ", run.Failed)}" : text;
    }

    /// <summary>
    /// The account or app may not read this source (403), or the service refused the token for it
    /// (401 from an API, which carries a hint). A 401 without a hint is the session itself ending
    /// (signed out): that stops the whole run.
    /// </summary>
    internal static bool IsRefused(LogPriorityException ex) => ex.HttpStatus == 403 || (ex.HttpStatus == 401 && ex.Hint is not null);

    internal static string FirstLine(string text) => text.Split('\n')[0].Trim();
}

/// <summary>One collect run: the stages in order, then inventory.json in memory.</summary>
internal sealed class CollectRun
{
    private readonly TenantDocument _tenant;
    private readonly ApiConnection _api;
    private readonly CollectOptions _options;
    private readonly Action<string> _log;
    private readonly IProgress<JobStage> _stages;
    private readonly CancellationToken _token;
    private readonly int _activityDays, _recentDays, _xdrDays;
    private readonly bool _probeEmpty, _probeLowCost;
    private readonly List<string> _warnings = new();
    private readonly List<SharedSourceActivity> _shared = new();
    private VettedSharedSources? _vetted;

    // Stage 7: distinct log sources per (workspace, table), per (workspace, shared table, sourceId) and per Defender XDR table.
    private readonly Dictionary<(string Workspace, string Table), List<SourceCount>> _tableSources = new();
    private readonly Dictionary<(string Workspace, string Table, string SourceId), List<SourceCount>> _sharedSourceCounts = new();
    private readonly Dictionary<string, List<SourceCount>> _xdrSources = new(StringComparer.OrdinalIgnoreCase);

    // Per workspace: what stage 1 read (null = refused), Usage rows, probe results and why a step was refused.
    private readonly Dictionary<string, WorkspaceState> _workspaces = new(StringComparer.Ordinal);

    public List<string> Failed { get; } = new();

    public CollectRun(TenantDocument tenant, ApiConnection api, CollectOptions options, Action<string> log, IProgress<JobStage> stages, CancellationToken token)
    {
        _tenant = tenant;
        _api = api;
        _options = options;
        _log = log;
        _stages = stages;
        _token = token;
        var defaults = (tenant.Defaults ?? new TenantDefaults()).Resolved();
        _activityDays = defaults.ActivityDays!.Value;
        _recentDays = Math.Min(defaults.RecentDays!.Value, _activityDays);
        _xdrDays = Math.Clamp(defaults.XdrActivityDays!.Value, 1, 30);
        _probeEmpty = defaults.ProbeEmptyTables!.Value;
        _probeLowCost = defaults.ProbeLowCostPlans!.Value;
    }

    private sealed class WorkspaceState(WorkspaceRef reference)
    {
        public WorkspaceRef Ref { get; } = reference;
        public int? Retention { get; set; }
        public List<WorkspaceTableInfo>? Tables { get; set; }
        public Dictionary<string, QueryRow>? Usage { get; set; }
        public Dictionary<string, TableActivity> Probes { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? TablesRefused { get; set; }
        public string? UsageRefused { get; set; }
        public string? ProbesRefused { get; set; }
        public string? ProbesSkipped { get; set; }
        public string? SharedRefused { get; set; }
        public string? SourcesRefused { get; set; }
        public int RestoredOrSearch { get; set; }
    }

    private void Report(string name, string state, string? detail = null, int? count = null, string? hint = null) =>
        _stages.Report(new JobStage(name, state, detail, count, hint));

    /// <summary>
    /// "1 table", "3 tables", "2 Defender XDR tables", "4 sources with data": the noun (the last word,
    /// or the word before " with ") takes the plural.
    /// </summary>
    internal static string Plural(int n, string phrase)
    {
        var with = phrase.IndexOf(" with ", StringComparison.Ordinal);
        var (noun, rest) = with < 0 ? (phrase, "") : (phrase[..with], phrase[with..]);
        return $"{n} {noun}{(n == 1 ? "" : "s")}{rest}";
    }

    public async Task<InventoryDocument> ExecuteAsync()
    {
        foreach (var workspace in _tenant.Workspaces ?? new List<WorkspaceRef>())
            _workspaces.TryAdd(workspace.WorkspaceName, new WorkspaceState(workspace));

        if (_workspaces.Count == 0)
        {
            foreach (var name in CollectStages.PerWorkspace)
                Report(name, StageStates.Skipped, CollectStages.NoWorkspace);
            _log("note: tenant.json has no workspaces, so only Defender XDR tables are collected.");
        }
        else
        {
            await WorkspaceTablesAsync();
            await WorkspaceIngestionAsync();
            await TableProbesAsync();
            await SharedSourcesAsync();
        }

        var hunting = await XdrTablesAsync();
        var workspaceTablesRead = _workspaces.Values.Any(w => w.Tables is not null);
        if (!workspaceTablesRead && hunting is null)
        {
            // Nothing to assess: a failed run, not a partial one. Nothing is written.
            Report(CollectStages.XdrActivity, StageStates.Skipped, "Needs the Defender XDR tables");
            Report(CollectStages.LogSources, StageStates.Skipped, "Needs the workspace or Defender XDR tables");
            throw new LogPriorityException(
                $"Neither the workspace tables nor the Defender XDR tables could be read ({string.Join(", ", Failed)} refused).\n  Nothing was written.")
            {
                HttpStatus = 403,
                Hint = "Check the roles of the account you signed in with: Log Analytics Reader or Microsoft Sentinel Reader on the workspace, " +
                       "and a Defender XDR role with advanced hunting (Security Reader).",
            };
        }

        var xdrNative = hunting is null ? new List<HuntingTableInfo>() : hunting.Where(IsXdrNative).ToList();
        var xdrActivity = await XdrActivityAsync(hunting, xdrNative);
        await LogSourcesAsync(xdrNative, xdrActivity);

        return Build(hunting, xdrNative, xdrActivity);
    }

    // ------------------------------------------------------------------ stage 1: workspace tables

    private async Task WorkspaceTablesAsync()
    {
        Report(CollectStages.WorkspaceTables, StageStates.Running);
        var client = new WorkspaceTablesClient(_api);
        string? hint = null;
        foreach (var ws in _workspaces.Values)
        {
            _token.ThrowIfCancellationRequested();
            try
            {
                ws.Retention = await client.GetWorkspaceRetentionAsync(ws.Ref, _token);
                var all = await client.ListAsync(ws.Ref, _token);
                var kept = new List<WorkspaceTableInfo>();
                foreach (var table in all)
                {
                    if (table.TableType is "RestoredLogs" or "SearchResults" ||
                        table.Name.EndsWith("_RST", StringComparison.OrdinalIgnoreCase) || table.Name.EndsWith("_SRCH", StringComparison.OrdinalIgnoreCase))
                    {
                        ws.RestoredOrSearch++;
                        continue;
                    }
                    // Only names that are safe to put into KQL enter the inventory (and so any query).
                    if (!InventoryQueries.IsSafeTableName(table.Name))
                    {
                        _warnings.Add($"{ws.Ref.WorkspaceName}: table name '{table.Name}' is not a plain name and was left out.");
                        continue;
                    }
                    kept.Add(table);
                }
                ws.Tables = kept;
                _log($"  {ws.Ref.WorkspaceName}: {kept.Count} tables ({ws.RestoredOrSearch} restored or search results left out), " +
                     $"workspace retention {ws.Retention?.ToString() ?? "unknown"} days");
            }
            catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
            {
                ws.TablesRefused = CollectOperation.FirstLine(ex.Message);
                hint ??= ex.Hint;
                _log($"{CollectStages.WorkspaceTables} ({ws.Ref.WorkspaceName}): {ex.Message}");
            }
        }
        ReportPerWorkspace(CollectStages.WorkspaceTables, w => w.TablesRefused, w => w.Tables?.Count ?? 0, "table", hint);
    }

    // ------------------------------------------------------------------ stage 2: workspace ingestion (Usage)

    private async Task WorkspaceIngestionAsync()
    {
        var readable = _workspaces.Values.Where(w => w.Tables is not null).ToList();
        if (readable.Count == 0)
        {
            Report(CollectStages.WorkspaceIngestion, StageStates.Skipped, "Needs the workspace tables");
            return;
        }
        Report(CollectStages.WorkspaceIngestion, StageStates.Running);
        var client = new LogAnalyticsClient(_api);
        string? hint = null;
        foreach (var ws in readable)
        {
            _token.ThrowIfCancellationRequested();
            try
            {
                var result = await client.QueryAsync(ws.Ref.WorkspaceId, InventoryQueries.Usage(_activityDays, _recentDays),
                    InventoryQueries.Timespan(_activityDays), $"Read ingestion per table ({ws.Ref.WorkspaceName})", _token);
                if (result.PartialError is { } partial)
                    _warnings.Add($"{ws.Ref.WorkspaceName}: the Usage query returned a partial result ({partial}); some tables may show no data.");
                ws.Usage = result.Rows.Where(r => r.Text("DataType") is { Length: > 0 })
                    .GroupBy(r => r.Text("DataType")!, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
                _log($"  {ws.Ref.WorkspaceName}: {ws.Usage.Count} tables with ingestion in {_activityDays} days");
            }
            catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
            {
                ws.UsageRefused = CollectOperation.FirstLine(ex.Message);
                hint ??= ex.Hint;
                _log($"{CollectStages.WorkspaceIngestion} ({ws.Ref.WorkspaceName}): {ex.Message}");
            }
        }
        ReportPerWorkspace(CollectStages.WorkspaceIngestion, w => w.Tables is null ? null : w.UsageRefused,
            w => w.Usage?.Count ?? 0, "table with data", hint, only: readable);
    }

    // ------------------------------------------------------------------ stage 3: table probes

    /// <summary>
    /// Tables worth probing in a workspace: present in stage 1, not reported by Usage, in the baseline
    /// catalog or custom (_CL), on the Analytics plan (Basic/Auxiliary only when the user turned on
    /// the billed probes).
    /// </summary>
    private (List<string> Analytics, List<string> LowCost) ProbeCandidates(WorkspaceState ws)
    {
        var analytics = new List<string>();
        var lowCost = new List<string>();
        foreach (var table in ws.Tables!)
        {
            if (ws.Usage!.ContainsKey(table.Name))
                continue;
            if (!_options.Baseline.Tables.ContainsKey(table.Name) && !table.Name.EndsWith("_CL", StringComparison.OrdinalIgnoreCase))
                continue;
            var tier = TableTier.TierOf(table.Plan, isXdrNative: false, streamed: false);
            if (tier == TableTiers.Analytics)
                analytics.Add(table.Name);
            else if (_probeLowCost)
                lowCost.Add(table.Name);
        }
        return (analytics, lowCost);
    }

    private async Task TableProbesAsync()
    {
        if (!_probeEmpty)
        {
            foreach (var ws in _workspaces.Values)
                ws.ProbesSkipped = "table probes are turned off in Settings";
            Report(CollectStages.TableProbes, StageStates.Skipped, "Turned off in Settings");
            return;
        }
        // Probes need the table list, and Usage first (same rights: if Usage was refused, so are probes).
        var probeable = _workspaces.Values.Where(w => w.Tables is not null && w.Usage is not null).ToList();
        if (probeable.Count == 0)
        {
            Report(CollectStages.TableProbes, StageStates.Skipped, "Needs the workspace tables and ingestion");
            return;
        }
        Report(CollectStages.TableProbes, StageStates.Running);
        var prober = new TableProber(new LogAnalyticsClient(_api), _log);
        string? hint = null;
        var probed = 0;
        foreach (var ws in probeable)
        {
            _token.ThrowIfCancellationRequested();
            var (analytics, lowCost) = ProbeCandidates(ws);
            try
            {
                foreach (var (table, activity) in await prober.ProbeAnalyticsAsync(ws.Ref.WorkspaceId, ws.Ref.WorkspaceName, analytics, _activityDays, _warnings, _token))
                    ws.Probes[table] = activity;
                if (lowCost.Count > 0)
                {
                    _log($"  {ws.Ref.WorkspaceName}: probing {Plural(lowCost.Count, "Basic/Auxiliary table")} (billed per GB scanned)");
                    foreach (var (table, activity) in await prober.ProbeLowCostAsync(ws.Ref.WorkspaceId, ws.Ref.WorkspaceName, lowCost, _activityDays, _warnings, _token))
                        ws.Probes[table] = activity;
                }
                probed += analytics.Count + lowCost.Count;
                _log($"  {ws.Ref.WorkspaceName}: probed {analytics.Count + lowCost.Count} tables, " +
                     $"{ws.Probes.Values.Count(a => a.Rows > 0)} with data");
            }
            catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
            {
                ws.ProbesRefused = CollectOperation.FirstLine(ex.Message);
                hint ??= ex.Hint;
                _log($"{CollectStages.TableProbes} ({ws.Ref.WorkspaceName}): {ex.Message}");
            }
        }
        ReportPerWorkspace(CollectStages.TableProbes, w => w.ProbesRefused, w => w.Probes.Values.Count(a => a.Rows > 0), "probed table with data", hint, only: probeable,
            detailOverride: $"{Plural(probed, "table")} probed, {probeable.Sum(w => w.Probes.Values.Count(a => a.Rows > 0))} with data");
    }

    /// <summary>
    /// One stage over several workspaces: succeeded when every workspace worked; failed (the job goes
    /// on) when one or more were refused, with the refused workspaces named in the detail.
    /// </summary>
    private void ReportPerWorkspace(string stage, Func<WorkspaceState, string?> refused, Func<WorkspaceState, int> count, string noun,
        string? hint, IReadOnlyList<WorkspaceState>? only = null, string? detailOverride = null)
    {
        var scope = only ?? _workspaces.Values.ToList();
        var refusedOnes = scope.Where(w => refused(w) is not null).ToList();
        var total = scope.Where(w => refused(w) is null).Sum(count);
        var detail = detailOverride ?? $"{Plural(total, noun)} in {Plural(scope.Count - refusedOnes.Count, "workspace")}";
        if (refusedOnes.Count == 0)
        {
            Report(stage, StageStates.Succeeded, detail, total);
            return;
        }
        Failed.Add(stage);
        var names = string.Join(", ", refusedOnes.Select(w => w.Ref.WorkspaceName));
        Report(stage, StageStates.Failed, refusedOnes.Count == scope.Count ? $"Refused: {names}" : $"{detail}; refused: {names}", total,
            hint ?? "Needs Log Analytics Reader or Microsoft Sentinel Reader on the workspace.");
    }

    // ------------------------------------------------------------------ stage 4: shared table sources

    /// <summary>
    /// Per workspace and shared table (CommonSecurityLog, Syslog) that received data in stage 2/3:
    /// one case() query attributing rows to the baseline's sources (vetted filters only), and when
    /// rows match no source, a second query for the biggest unmatched groups. Analytics plan only;
    /// Basic/Auxiliary through /search when the user turned on the billed probes.
    /// </summary>
    private async Task SharedSourcesAsync()
    {
        var scannable = _workspaces.Values.Where(w => w.Tables is not null && w.Usage is not null).ToList();
        if (scannable.Count == 0)
        {
            Report(CollectStages.SharedSources, StageStates.Skipped, "Needs the workspace tables and ingestion");
            return;
        }

        // Which (workspace, table) pairs have data at all; the rest has nothing to attribute.
        var targets = new List<(WorkspaceState Ws, WorkspaceTableInfo Table)>();
        foreach (var ws in scannable)
            foreach (var name in InventoryQueries.SharedTables.Keys)
                if (ws.Tables!.FirstOrDefault(t => string.Equals(t.Name, name, StringComparison.OrdinalIgnoreCase)) is { } table
                    && (ws.Usage!.ContainsKey(name) || ws.Probes.TryGetValue(name, out var probe) && probe.Rows > 0))
                    targets.Add((ws, table));
        if (targets.Count == 0)
        {
            Report(CollectStages.SharedSources, StageStates.Skipped, "No data in CommonSecurityLog or Syslog");
            return;
        }

        Report(CollectStages.SharedSources, StageStates.Running);
        var vetted = _vetted = SharedSourceVetting.Vet(_options.Baseline.SharedSources, new KustoPredicateVetter(), _warnings.Add);
        var client = new LogAnalyticsClient(_api);
        string? hint = null;
        foreach (var (ws, table) in targets)
        {
            _token.ThrowIfCancellationRequested();
            var name = InventoryQueries.SharedTables.Keys.First(k => string.Equals(k, table.Name, StringComparison.OrdinalIgnoreCase));
            var accepted = vetted.Accepted.Where(s => s.Table == name).ToList();
            var rejected = vetted.Rejected.Where(r => r.Source.Table == name).ToList();
            var tier = TableTier.TierOf(table.Plan, false, false);
            if (tier != TableTiers.Analytics && !_probeLowCost)
            {
                var reason = $"Not measured: {name} is on the {table.Plan} plan; scanning it is billed per GB scanned (Settings can turn it on)";
                RecordSources(ws, name, accepted.Select(s => s.SourceId).Concat(rejected.Select(r => r.Source.SourceId)).Append(InventoryQueries.Unmatched), reason);
                continue;
            }
            // The /search endpoint (Basic, Auxiliary) covers at most 30 days.
            var lowCost = tier != TableTiers.Analytics;
            var days = lowCost ? Math.Min(_activityDays, TableProber.MaxSearchDays) : _activityDays;
            Task<QueryResult> Run(string query, string label) => lowCost
                ? client.SearchAsync(ws.Ref.WorkspaceId, query, InventoryQueries.Timespan(days), $"{label} (billed per GB scanned)", _token)
                : client.QueryAsync(ws.Ref.WorkspaceId, query, InventoryQueries.Timespan(days), label, _token);
            try
            {
                var result = await Run(InventoryQueries.SharedSources(name, accepted, days), $"Attribute {name} rows to sources ({ws.Ref.WorkspaceName})");
                if (result.PartialError is { } partial)
                    _warnings.Add($"{ws.Ref.WorkspaceName}: the {name} source query returned a partial result ({partial}).");
                var bySource = result.Rows.Where(r => r.Text("LspSource") is not null)
                    .GroupBy(r => r.Text("LspSource")!, StringComparer.Ordinal)
                    .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
                var found = new List<SharedSourceActivity>();
                foreach (var sourceId in accepted.Select(s => s.SourceId).Append(InventoryQueries.Unmatched))
                {
                    var row = bySource.GetValueOrDefault(sourceId);
                    found.Add(new SharedSourceActivity
                    {
                        Table = name, Workspace = ws.Ref.WorkspaceName, SourceId = sourceId,
                        Rows = row?.Long("Rows") ?? 0,
                        Gb = row?.Double("GB") is { } gb ? Math.Round(gb, 3) : null,
                        LastSeen = row?.Timestamp("Last"),
                    });
                }

                var unmatched = found[^1];
                if (unmatched.Rows > 0)
                {
                    var top = await Run(InventoryQueries.SharedSourcesUnmatched(name, accepted, days), $"Top unmatched {name} rows ({ws.Ref.WorkspaceName})");
                    var (first, second) = InventoryQueries.SharedTables[name];
                    found[^1] = unmatched with
                    {
                        TopUnmatched = top.Rows.Select(r => name == "Syslog"
                            ? new UnmatchedGroup { Facility = r.Text(first), ProcessName = r.Text(second), Rows = r.Long("Rows") ?? 0 }
                            : new UnmatchedGroup { Vendor = r.Text(first), Product = r.Text(second), Rows = r.Long("Rows") ?? 0 }).ToList(),
                    };
                }
                // Recorded only when both queries worked: a refusal halfway leaves nothing for this table.
                _shared.AddRange(found);
                foreach (var (source, reason) in rejected)
                    RecordSources(ws, name, [source.SourceId], $"Not measured: its filter did not pass vetting ({reason})");
                _log($"  {ws.Ref.WorkspaceName}: {name}: {found.Count(s => s.SourceId != InventoryQueries.Unmatched && s.Rows > 0)} sources with data, " +
                     $"{unmatched.Rows} unmatched rows");
            }
            catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
            {
                ws.SharedRefused = CollectOperation.FirstLine(ex.Message);
                hint ??= ex.Hint;
                _log($"{CollectStages.SharedSources} ({ws.Ref.WorkspaceName}): {ex.Message}");
            }
            catch (LogPriorityException ex) when (QueryFailures.IsAboutTheQuery(ex))
            {
                // Vetted filters should not fail; if one table's query does anyway, the rest goes on.
                var reason = $"Not measured: the {name} source query failed ({CollectOperation.FirstLine(ex.Message)})";
                _warnings.Add($"{ws.Ref.WorkspaceName}: {reason}");
                RecordSources(ws, name, accepted.Select(s => s.SourceId).Concat(rejected.Select(r => r.Source.SourceId)).Append(InventoryQueries.Unmatched), reason);
            }
        }
        var scanned = targets.Select(t => t.Ws).Distinct().ToList();
        ReportPerWorkspace(CollectStages.SharedSources, w => w.SharedRefused,
            w => _shared.Count(s => s.Workspace == w.Ref.WorkspaceName && s.SourceId != InventoryQueries.Unmatched && s.Rows > 0),
            "source with data", hint, only: scanned);
    }

    private void RecordSources(WorkspaceState ws, string table, IEnumerable<string> sourceIds, string error)
    {
        foreach (var sourceId in sourceIds)
            _shared.Add(new SharedSourceActivity { Table = table, Workspace = ws.Ref.WorkspaceName, SourceId = sourceId, Rows = null, Error = error });
    }

    // ------------------------------------------------------------------ stage 5: Defender XDR tables

    private async Task<List<HuntingTableInfo>?> XdrTablesAsync()
    {
        Report(CollectStages.XdrTables, StageStates.Running);
        try
        {
            var tables = await new HuntingSchemaClient(_api).ListAsync(_token);
            var unsafeNames = tables.Where(t => !InventoryQueries.IsSafeTableName(t.Name)).ToList();
            foreach (var table in unsafeNames)
                _warnings.Add($"advanced hunting: table name '{table.Name}' is not a plain name and was left out.");
            tables = tables.Except(unsafeNames).ToList();
            var native = tables.Count(IsXdrNative);
            Report(CollectStages.XdrTables, StageStates.Succeeded, $"{Plural(native, "Defender XDR table")} ({tables.Count} in advanced hunting)", native);
            _log($"  advanced hunting: {tables.Count} tables, {native} Defender XDR-native");
            return tables;
        }
        catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
        {
            Failed.Add(CollectStages.XdrTables);
            Report(CollectStages.XdrTables, StageStates.Failed, CollectOperation.FirstLine(ex.Message), null, ex.Hint);
            _log($"{CollectStages.XdrTables}: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// Defender XDR-native: the baseline marks it defenderNative, or no selected workspace has a table
    /// with that name. VERIFY 5: whether the hunting schema without workspaceId also lists workspace tables.
    /// </summary>
    private bool IsXdrNative(HuntingTableInfo table) =>
        _options.Baseline.Tables.TryGetValue(table.Name, out var known) && known.Record.DefenderNative == true
        || !_workspaces.Values.Any(w => w.Tables?.Any(t => string.Equals(t.Name, table.Name, StringComparison.OrdinalIgnoreCase)) == true);

    // ------------------------------------------------------------------ stage 6: Defender XDR activity

    private async Task<Dictionary<string, TableActivity>> XdrActivityAsync(List<HuntingTableInfo>? hunting, List<HuntingTableInfo> xdrNative)
    {
        var results = new Dictionary<string, TableActivity>(StringComparer.OrdinalIgnoreCase);
        if (hunting is null)
        {
            Report(CollectStages.XdrActivity, StageStates.Skipped, "Needs the Defender XDR tables");
            return results;
        }
        Report(CollectStages.XdrActivity, StageStates.Running);
        var reader = new XdrActivityReader(new HuntingClient(_api), _log, _options.Delay);
        try
        {
            await reader.ReadAsync(xdrNative, _xdrDays, results, _token);
            var withData = results.Values.Count(a => a.Rows > 0);
            Report(CollectStages.XdrActivity, StageStates.Succeeded, $"{Plural(withData, "table")} with rows in {_xdrDays} days", withData);
        }
        catch (HuntingQuotaException ex)
        {
            Failed.Add(CollectStages.XdrActivity);
            Report(CollectStages.XdrActivity, StageStates.Failed, $"{FirstLine(ex)} ({results.Count} of {xdrNative.Count} tables measured)", results.Count, ex.Hint);
            _log($"{CollectStages.XdrActivity}: {ex.Message}");
        }
        catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
        {
            Failed.Add(CollectStages.XdrActivity);
            Report(CollectStages.XdrActivity, StageStates.Failed, FirstLine(ex), null, ex.Hint);
            _log($"{CollectStages.XdrActivity}: {ex.Message}");
        }
        return results;
    }

    private static string FirstLine(Exception ex) => CollectOperation.FirstLine(ex.Message);

    // ------------------------------------------------------------------ stage 7: log sources

    private static bool HasData(WorkspaceState ws, string table) =>
        ws.Usage?.ContainsKey(table) == true || ws.Probes.TryGetValue(table, out var probe) && probe.Rows > 0;

    /// <summary>
    /// Distinct log sources (computers, subscriptions, devices: the columns of <see cref="SourceDimensions"/>) in
    /// the tables that have data: workspace tables per workspace (shared tables also per source inside them, with
    /// stage 4's vetted filters), Defender XDR tables in advanced hunting. Counts only. Analytics tables are free to
    /// query; Basic and Auxiliary only when the user turned on the billed probes. Feeds the expected-sources share
    /// of the assessment; the user's expected numbers are not needed here, so they can change without collecting.
    /// </summary>
    private async Task LogSourcesAsync(List<HuntingTableInfo> xdrNative, Dictionary<string, TableActivity> xdrActivity)
    {
        var workspaceTargets = new List<(WorkspaceState Ws, WorkspaceTableInfo Table, List<SourceDimension> Dimensions)>();
        foreach (var ws in _workspaces.Values.Where(w => w.Tables is not null && w.Usage is not null))
            foreach (var table in ws.Tables!)
            {
                var dimensions = SourceDimensions.Of(table.Name).Where(d => !d.Hunting).ToList();
                if (dimensions.Count > 0 && HasData(ws, table.Name))
                    workspaceTargets.Add((ws, table, dimensions));
            }
        var xdrTargets = xdrNative
            .Where(t => t.TimeColumn is not null && xdrActivity.TryGetValue(t.Name, out var activity) && activity.Rows > 0)
            .Select(t => (Table: t, Dimensions: SourceDimensions.Of(t.Name).Where(d => d.Hunting).ToList()))
            .Where(t => t.Dimensions.Count > 0)
            .ToList();
        if (workspaceTargets.Count == 0 && xdrTargets.Count == 0)
        {
            Report(CollectStages.LogSources, StageStates.Skipped, "No table with data has log sources to count");
            return;
        }

        Report(CollectStages.LogSources, StageStates.Running);
        var client = new LogAnalyticsClient(_api);
        string? hint = null;
        foreach (var (ws, table, dimensions) in workspaceTargets)
        {
            _token.ThrowIfCancellationRequested();
            if (ws.SourcesRefused is not null)
                continue;
            var shared = InventoryQueries.SharedTables.Keys.FirstOrDefault(k => string.Equals(k, table.Name, StringComparison.OrdinalIgnoreCase));
            List<SharedSource> accepted = shared is null || _vetted is null ? [] : _vetted.Accepted.Where(s => s.Table == shared).ToList();
            var lowCost = TableTier.TierOf(table.Plan, false, false) != TableTiers.Analytics;
            var days = lowCost ? Math.Min(_activityDays, TableProber.MaxSearchDays) : _activityDays;
            var recent = Math.Min(_recentDays, days);
            if (lowCost && !_probeLowCost)
            {
                var reason = $"Not counted: {table.Plan} plan; querying it is billed per GB scanned (Settings can turn it on)";
                _tableSources[(ws.Ref.WorkspaceName, table.Name)] = NotCounted(dimensions, days, recent, reason);
                foreach (var sourceId in accepted.Select(s => s.SourceId).Append(InventoryQueries.Unmatched))
                    _sharedSourceCounts[(ws.Ref.WorkspaceName, shared!, sourceId)] = NotCounted(dimensions, days, recent, reason);
                continue;
            }
            Task<QueryResult> Run(string query, string label) => lowCost
                ? client.SearchAsync(ws.Ref.WorkspaceId, query, InventoryQueries.Timespan(days), $"{label} (billed per GB scanned)", _token)
                : client.QueryAsync(ws.Ref.WorkspaceId, query, InventoryQueries.Timespan(days), label, _token);
            try
            {
                var result = await Run(InventoryQueries.SourceCounts(table.Name, dimensions, days, recent), $"Count log sources in {table.Name} ({ws.Ref.WorkspaceName})");
                if (result.PartialError is { } partial)
                    _warnings.Add($"{ws.Ref.WorkspaceName}: the log source count of {table.Name} returned a partial result ({partial}); it may be low.");
                _tableSources[(ws.Ref.WorkspaceName, table.Name)] = Counts(dimensions, result.Rows.FirstOrDefault(), days, recent);
                if (shared is not null && _vetted is not null)
                {
                    var perSource = await Run(InventoryQueries.SharedSourceCounts(shared, accepted, dimensions, days, recent),
                        $"Count log sources per source in {shared} ({ws.Ref.WorkspaceName})");
                    var bySource = perSource.Rows.Where(r => r.Text("LspSource") is not null)
                        .GroupBy(r => r.Text("LspSource")!, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
                    foreach (var sourceId in accepted.Select(s => s.SourceId).Append(InventoryQueries.Unmatched))
                        _sharedSourceCounts[(ws.Ref.WorkspaceName, shared, sourceId)] = Counts(dimensions, bySource.GetValueOrDefault(sourceId), days, recent);
                }
                var counted = _tableSources[(ws.Ref.WorkspaceName, table.Name)];
                _log($"  {ws.Ref.WorkspaceName}: {table.Name}: {string.Join(", ", counted.Select(c => $"{c.Recent} {c.Dimension} in {recent} days, {c.Seen} in {days}"))}");
            }
            catch (LogPriorityException ex) when (CollectOperation.IsRefused(ex))
            {
                ws.SourcesRefused = CollectOperation.FirstLine(ex.Message);
                hint ??= ex.Hint;
                _log($"{CollectStages.LogSources} ({ws.Ref.WorkspaceName}): {ex.Message}");
            }
            catch (LogPriorityException ex) when (QueryFailures.IsAboutTheQuery(ex))
            {
                // A column missing in this workspace's copy of the table, say: only this table is not counted.
                var reason = $"Not counted: the query failed ({CollectOperation.FirstLine(ex.Message)})";
                _warnings.Add($"{ws.Ref.WorkspaceName}: {table.Name}: {reason}");
                _tableSources[(ws.Ref.WorkspaceName, table.Name)] = NotCounted(dimensions, days, recent, reason);
            }
        }

        string? xdrProblem = null;
        if (xdrTargets.Count > 0)
        {
            var hunting = new HuntingClient(_api);
            var recent = Math.Min(_recentDays, _xdrDays);
            try
            {
                foreach (var batch in xdrTargets.Chunk(XdrActivityReader.BatchSize))
                    await HuntingCountsAsync(hunting, batch, recent);
            }
            catch (LogPriorityException ex) when (ex.HttpStatus == 429 || CollectOperation.IsRefused(ex))
            {
                xdrProblem = ex.HttpStatus == 429 ? "advanced hunting quota used up" : CollectOperation.FirstLine(ex.Message);
                hint ??= ex.HttpStatus == 429 ? "Advanced hunting limits how much each tenant may query per 15 minutes. Collect again in 15 minutes." : ex.Hint;
                _log($"{CollectStages.LogSources} (advanced hunting): {ex.Message}");
                foreach (var (table, dimensions) in xdrTargets.Where(t => !_xdrSources.ContainsKey(t.Table.Name)))
                    _xdrSources[table.Name] = NotCounted(dimensions, _xdrDays, recent, $"Not counted: {xdrProblem}");
            }
        }

        var countedTables = _tableSources.Values.Concat(_xdrSources.Values).Count(c => c.All(s => s.Error is null));
        var refused = workspaceTargets.Select(t => t.Ws).Distinct().Where(w => w.SourcesRefused is not null).Select(w => w.Ref.WorkspaceName).ToList();
        if (xdrProblem is not null)
            refused.Add($"advanced hunting ({xdrProblem})");
        var detail = $"{Plural(countedTables, "table")} counted";
        if (refused.Count == 0)
        {
            Report(CollectStages.LogSources, StageStates.Succeeded, detail, countedTables);
            return;
        }
        Failed.Add(CollectStages.LogSources);
        Report(CollectStages.LogSources, StageStates.Failed, $"{detail}; not counted: {string.Join(", ", refused)}", countedTables,
            hint ?? "Needs Log Analytics Reader or Microsoft Sentinel Reader on the workspace, and a Defender XDR role with advanced hunting.");
    }

    /// <summary>One advanced hunting batch; a batch that fails because of its query is split down to single tables.</summary>
    private async Task HuntingCountsAsync(HuntingClient client, IReadOnlyList<(HuntingTableInfo Table, List<SourceDimension> Dimensions)> batch, int recent)
    {
        _token.ThrowIfCancellationRequested();
        QueryResult result;
        try
        {
            result = await client.RunAsync(
                InventoryQueries.HuntingSourceCounts(batch.Select(t => (t.Table.Name, t.Table.TimeColumn!, (IReadOnlyList<SourceDimension>)t.Dimensions)).ToList(), recent),
                InventoryQueries.Timespan(_xdrDays), $"Count devices in {Plural(batch.Count, "Defender XDR table")}", _token);
        }
        catch (LogPriorityException ex) when (QueryFailures.IsAboutTheQuery(ex))
        {
            if (batch.Count == 1)
            {
                _xdrSources[batch[0].Table.Name] = NotCounted(batch[0].Dimensions, _xdrDays, recent, $"Not counted: the query failed ({CollectOperation.FirstLine(ex.Message)})");
                return;
            }
            var half = batch.Count / 2;
            await HuntingCountsAsync(client, batch.Take(half).ToList(), recent);
            await HuntingCountsAsync(client, batch.Skip(half).ToList(), recent);
            return;
        }
        var byTable = result.Rows.Where(r => r.Text("Table") is not null)
            .GroupBy(r => r.Text("Table")!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var (table, dimensions) in batch)
            _xdrSources[table.Name] = Counts(dimensions, byTable.GetValueOrDefault(table.Name), _xdrDays, recent);
    }

    /// <summary>S{i} / R{i} of a result row; no row = no sources (a source with no rows, say).</summary>
    private static List<SourceCount> Counts(IReadOnlyList<SourceDimension> dimensions, QueryRow? row, int days, int recent) =>
        dimensions.Select((d, i) => new SourceCount
        {
            Dimension = d.Id, Seen = row?.Long($"S{i}") ?? 0, Recent = row?.Long($"R{i}") ?? 0, Days = days, RecentDays = recent,
        }).ToList();

    private static List<SourceCount> NotCounted(IReadOnlyList<SourceDimension> dimensions, int days, int recent, string reason) =>
        dimensions.Select(d => new SourceCount { Dimension = d.Id, Days = days, RecentDays = recent, Error = reason }).ToList();

    // ------------------------------------------------------------------ inventory.json

    private InventoryDocument Build(List<HuntingTableInfo>? hunting, List<HuntingTableInfo> xdrNative, Dictionary<string, TableActivity> xdrActivity)
    {
        var tables = new List<InventoryTable>();
        foreach (var ws in _workspaces.Values.Where(w => w.Tables is not null))
        {
            foreach (var table in ws.Tables!)
                tables.Add(WorkspaceTable(ws, table));
            // Usage reports a table ARM did not list (deleted since, or not listed): keep the fact.
            if (ws.Usage is not null)
            {
                var listed = ws.Tables!.Select(t => t.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var (name, row) in ws.Usage.Where(u => !listed.Contains(u.Key) && InventoryQueries.IsSafeTableName(u.Key)))
                {
                    var plan = row.Text("Plan") is { Length: > 0 } p ? p : null;
                    tables.Add(new InventoryTable
                    {
                        Name = name, Origin = TableOrigins.Workspace, Workspace = ws.Ref.WorkspaceName, Plan = plan,
                        Tier = TableTier.TierOf(plan, false, false), Activity = UsageActivity(row),
                    });
                }
            }
        }

        foreach (var table in xdrNative)
        {
            // Streamed: a workspace has the same table name with data in stage 2 or 3.
            var streamed = tables
                .Where(t => t.Origin == TableOrigins.Workspace && string.Equals(t.Name, table.Name, StringComparison.OrdinalIgnoreCase) && t.Activity.HasData)
                .Select(t => new StreamedTo
                {
                    Workspace = t.Workspace!, Plan = t.Plan, Tier = TableTier.TierOf(t.Plan, true, true),
                    RetentionInDays = t.RetentionInDays, TotalRetentionInDays = t.TotalRetentionInDays,
                })
                .ToList();
            tables.Add(new InventoryTable
            {
                Name = table.Name,
                Origin = TableOrigins.Xdr,
                Tier = TableTier.TierOf(null, isXdrNative: true, streamed: false),
                TimeColumn = table.TimeColumn,
                StreamedTo = streamed.Count > 0 ? streamed : null,
                Activity = xdrActivity.TryGetValue(table.Name, out var activity) ? activity
                    : new TableActivity
                    {
                        Error = table.TimeColumn is null ? "Not measured: no Timestamp or TimeGenerated column in the hunting schema"
                            : "Not measured: the Defender XDR activity stage did not complete",
                    },
                Sources = _xdrSources.GetValueOrDefault(table.Name),
            });
        }

        var workspaceTables = tables.Where(t => t.Origin == TableOrigins.Workspace).ToList();
        var xdrTables = tables.Where(t => t.Origin == TableOrigins.Xdr).ToList();
        return new InventoryDocument
        {
            Alias = _tenant.Alias,
            CollectedAt = DateTime.UtcNow,
            Window = new InventoryWindow { ActivityDays = _activityDays, RecentDays = _recentDays, XdrActivityDays = _xdrDays },
            Workspaces = _workspaces.Values.Select(w => new InventoryWorkspace
            {
                WorkspaceName = w.Ref.WorkspaceName, WorkspaceId = w.Ref.WorkspaceId, SubscriptionId = w.Ref.SubscriptionId,
                ResourceGroup = w.Ref.ResourceGroup, RetentionInDays = w.Retention,
            }).ToList(),
            Tables = tables
                .OrderBy(t => t.Origin, StringComparer.Ordinal)
                .ThenBy(t => t.Workspace, StringComparer.Ordinal)
                .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            Counts = new InventoryCounts
            {
                WorkspaceTables = workspaceTables.Count,
                WorkspaceTablesWithData = workspaceTables.Count(t => t.Activity.HasData),
                RestoredOrSearchTables = _workspaces.Values.Sum(w => w.RestoredOrSearch),
                HuntingTables = hunting?.Count ?? 0,
                XdrTables = xdrTables.Count,
                XdrTablesWithData = xdrTables.Count(t => t.Activity.HasData),
            },
            SharedSources = _shared
                .Select(s => _sharedSourceCounts.TryGetValue((s.Workspace, s.Table, s.SourceId), out var counts) ? s with { Sources = counts } : s)
                .OrderBy(s => s.Workspace, StringComparer.Ordinal).ThenBy(s => s.Table, StringComparer.Ordinal)
                .ThenBy(s => s.SourceId == InventoryQueries.Unmatched).ThenBy(s => s.SourceId, StringComparer.Ordinal).ToList(),
            Warnings = _warnings,
        };
    }

    private InventoryTable WorkspaceTable(WorkspaceState ws, WorkspaceTableInfo table)
    {
        var (retention, total, inherited) = TableTier.ResolveRetention(table.RetentionInDays, table.TotalRetentionInDays, ws.Retention);
        // Usage's own Plan is the plan of the last hours; fall back to ARM's (Plan is empty before mid-May 2026).
        var usage = ws.Usage is not null && ws.Usage.TryGetValue(table.Name, out var row) ? row : null;
        var plan = table.Plan ?? (usage?.Text("Plan") is { Length: > 0 } p ? p : null);
        return new InventoryTable
        {
            Name = table.Name,
            Origin = TableOrigins.Workspace,
            Workspace = ws.Ref.WorkspaceName,
            Plan = plan,
            Tier = TableTier.TierOf(plan, isXdrNative: false, streamed: false),
            RetentionInDays = retention,
            TotalRetentionInDays = total,
            RetentionInherited = inherited ? true : null,
            ArchiveRetentionInDays = table.ArchiveRetentionInDays,
            LastPlanModifiedDate = table.LastPlanModifiedDate,
            TableType = table.TableType,
            TableSubType = table.TableSubType,
            Solutions = table.Solutions is { Count: > 0 } ? table.Solutions : null,
            Categories = table.Categories is { Count: > 0 } ? table.Categories : null,
            Activity = usage is not null ? UsageActivity(usage) : NotFromUsage(ws, table, plan),
            Sources = _tableSources.GetValueOrDefault((ws.Ref.WorkspaceName, table.Name)),
        };
    }

    private static TableActivity UsageActivity(QueryRow row) => new()
    {
        Source = ActivitySources.Usage,
        Gb = Round(row.Double("GB")),
        BillableGb = Round(row.Double("BillableGB")),
        RecentGb = Round(row.Double("RecentGB")),
        FirstSeen = row.Timestamp("FirstHour"),
        LastSeen = row.Timestamp("LastHour"),
        ActiveDays = row.Long("ActiveDays") is { } days ? (int)days : null,
    };

    /// <summary>A table Usage did not report: the probe result, or why it was not measured.</summary>
    private TableActivity NotFromUsage(WorkspaceState ws, WorkspaceTableInfo table, string? plan)
    {
        if (ws.Probes.TryGetValue(table.Name, out var probe))
            return probe;
        var tier = TableTier.TierOf(plan, false, false);
        var error =
            ws.UsageRefused is not null ? $"Not measured: the Usage table could not be read ({ws.UsageRefused})"
            : ws.ProbesRefused is not null ? $"Not measured: the probe was refused ({ws.ProbesRefused})"
            : ws.ProbesSkipped is not null ? $"Not measured: {ws.ProbesSkipped}"
            : tier != TableTiers.Analytics && !_probeLowCost ? $"Not measured: {plan} plan, not probed (probing is billed per GB scanned; Settings can turn it on)"
            : !_options.Baseline.Tables.ContainsKey(table.Name) && !table.Name.EndsWith("_CL", StringComparison.OrdinalIgnoreCase)
                ? "Not measured: not in the Usage table and not in the baseline catalog, so not probed"
            : "Not measured";
        return new TableActivity { Error = error };
    }

    private static double? Round(double? value) => value is { } v ? Math.Round(v, 3) : null;
}
