using System.Globalization;
using System.Net;
using System.Text;
using LogPriority.Core.Attack;
using LogPriority.Core.Baseline;
using LogPriority.Core.Model;

namespace LogPriority.Core.Reports;

/// <summary>What a report is made from: the assessment, the tenant's name and workspaces, and the ATT&amp;CK extract for technique names.</summary>
public sealed record ReportInput
{
    public required AssessmentDocument Assessment { get; init; }

    /// <summary>Display name, tenant id and workspaces for the "About this assessment" block; optional.</summary>
    public TenantDocument? Tenant { get; init; }

    /// <summary>Technique names and tactics. Without it the ATT&amp;CK section shows the figures only.</summary>
    public AttackFile? Attack { get; init; }

    /// <summary>Injected (no clock in the renderer), so the same inputs give the same bytes.</summary>
    public required DateTime GeneratedAt { get; init; }

    public string Version { get; init; } = AppInfo.Version;
}

/// <summary>
/// A self-contained HTML report of one tenant's assessment: coverage details, the MITRE ATT&amp;CK overview
/// (techniques covered in theory) and the sources with their tables. Renders assessment.json only: every figure
/// comes from the engine, nothing is recomputed. No scripts, no external files, so it can be opened from disk,
/// mailed, and printed to PDF from the browser. Deterministic: same inputs, same bytes.
/// Carries the Log Baseline attribution (CC BY 4.0) and, when it names techniques, MITRE's notice and license.
/// </summary>
public static class HtmlReport
{
    /// <summary>"lsp-report-contoso-20261116.html": the assessment date, not today's, so the name says what it describes.</summary>
    public static string FileName(AssessmentDocument assessment) =>
        $"lsp-report-{assessment.Alias}-{assessment.AssessedAt.ToUniversalTime():yyyyMMdd}.html";

    public static string Render(ReportInput input) => new Writer(input).Render();

    // Same wording as ui/views.js (VALUE_RULES, labels): the report and the UI say the same thing.
    internal static readonly IReadOnlyDictionary<string, string> ValueRules = new Dictionary<string, string>
    {
        ["C1"] = "Detections, alerts, incidents, security findings and detection pipeline health",
        ["C2"] = "Authentication and credential use (interactive and non-interactive, service principals, VPN, NAC, vaults)",
        ["C3"] = "Identity, privilege and configuration changes (directory audit, control plane, RBAC, Kubernetes API, MDM)",
        ["C4"] = "Endpoint and OS activity (process, script, logon, service, task, registry, file)",
        ["C5"] = "Network activity (firewall, DNS, DHCP, proxy, flow, load balancer, mail gateway, internet-facing web)",
        ["C6"] = "Collaboration, SaaS and business application activity",
        ["C7"] = "Data access (storage, database audit and queries, API data access, directory queries)",
        ["C8"] = "Behaviour analytics, threat intelligence, identity inventory used by detections",
        ["C9"] = "Secondary: health, metrics, diagnostics, inventory, posture snapshots, reference data",
    };

    private static readonly Dictionary<string, string> StatusText = new()
    {
        [TableStatuses.Active] = "Active",
        [TableStatuses.Stale] = "Stale",
        [TableStatuses.NotCollected] = "Not collected",
        [TableStatuses.NotMeasured] = "Not measured",
        [TableStatuses.NotApplicable] = "Not applicable",
        [TableStatuses.Configured] = "Configured, no data",
    };

    /// <summary>Attention first, as the Tables view sorts.</summary>
    private static readonly string[] StatusAttention =
        [TableStatuses.Stale, TableStatuses.NotCollected, TableStatuses.NotMeasured, TableStatuses.Configured, TableStatuses.Active, TableStatuses.NotApplicable];

    private static readonly Dictionary<string, string> ApplicabilityText = new()
    {
        [ApplicabilityStates.InUse] = "In use",
        [ApplicabilityStates.Expected] = "Expected",
        [ApplicabilityStates.NeedsConfirmation] = "To confirm",
        [ApplicabilityStates.NotInUse] = "Not in use",
        [ApplicabilityStates.Unknown] = "Unknown",
    };

    private static readonly Dictionary<string, string> ByText = new()
    {
        [ApplicabilitySources.Detected] = "detected",
        [ApplicabilitySources.User] = "your decision",
        [ApplicabilitySources.Layer] = "baseline layer",
    };

    private static readonly Dictionary<string, string> KindText = new()
    {
        [RecommendationKinds.Fix] = "Fix",
        [RecommendationKinds.Onboard] = "Collect",
        [RecommendationKinds.TierDetectionGap] = "Tier",
        [RecommendationKinds.Retention] = "Retention",
        [RecommendationKinds.Migrate] = "Migrate",
        [RecommendationKinds.Sources] = "Missing sources",
    };

    private static readonly Dictionary<string, string> FindingText = new()
    {
        [Findings.DetectionGap] = "Detection gap: analytics table on a lower tier",
        [Findings.CostCandidate] = "Candidate for the data lake tier",
        [Findings.RetentionGap] = "Retention below the baseline",
        [Findings.XdrRetentionGap] = "Kept 30 days in Defender XDR only",
        [Findings.LegacyInUse] = "Legacy or deprecated table in use",
        [Findings.PartialSources] = "Fewer log sources than you expect",
    };

    private static readonly Dictionary<string, string> TierText = new()
    {
        ["analytics"] = "Analytics", ["basic"] = "Basic", ["datalake"] = "Data lake", ["xdr-default"] = "Defender XDR (30 days)",
    };

    private static readonly Dictionary<string, string> LayerText = new()
    {
        [BaselineLayers.Minimum] = "Minimum", [BaselineLayers.Recommended] = "Recommended", [BaselineLayers.Plus] = "Plus", [BaselineLayers.Profile] = "Profile",
    };

    private static readonly Dictionary<string, (string Css, string Mark, string Text)> TechniqueLook = new()
    {
        [TechniqueStates.Covered] = ("t-covered", "✓", "Covered in theory"),
        [TechniqueStates.Partial] = ("t-partial", "◐", "Partly: some data components covered"),
        [TechniqueStates.NotCovered] = ("t-not-covered", "✗", "Not covered: in scope, none of its data collected"),
    };

    private sealed class Writer(ReportInput input)
    {
        private readonly StringBuilder _b = new();
        private readonly AssessmentDocument _a = input.Assessment;
        private readonly Dictionary<string, string> _domains = input.Assessment.Summary.Domains.ToDictionary(d => d.Id, d => d.Label, StringComparer.Ordinal);

        /// <summary>Some covered tables have fewer log sources than expected: the coverage tables then show the effective figure the percentages use.</summary>
        private readonly bool _partial = input.Assessment.Summary.Sources.Partial > 0;

        public string Render()
        {
            var name = input.Tenant?.DisplayName ?? _a.Alias;
            _b.Append("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
              .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
              .Append("<meta name=\"generator\" content=\"").Append(E($"{AppInfo.ProductName} {input.Version}")).Append("\">\n")
              .Append("<title>").Append(E($"Log source coverage report: {name}")).Append("</title>\n")
              .Append("<style>").Append(Css).Append("</style>\n</head>\n<body>\n<main class=\"report\">\n");

            Header(name);
            Contents();
            Summary();
            Coverage();
            AttackOverview();
            Sources();
            RecommendationsSection();
            Notices();

            _b.Append("</main>\n</body>\n</html>\n");
            return _b.ToString();
        }

        // ------------------------------------------------------------------ header and summary

        private void Header(string name)
        {
            var i = _a.Inputs;
            _b.Append("<header class=\"cover\">\n<div class=\"eyebrow\">").Append(E(AppInfo.ProductName)).Append("</div>\n")
              .Append("<h1>Log source coverage report</h1>\n<p class=\"lead\">").Append(E(name)).Append("</p>\n<dl class=\"meta\">\n");
            Meta("Assessed", Date(_a.AssessedAt));
            Meta("Inventory collected", Date(i.InventoryCollectedAt));
            Meta("Activity window", $"{i.ActivityDays} days; recent {i.RecentDays} days; Defender XDR {i.XdrActivityDays} days");
            Meta("Headline layer", i.Layer == BaselineLayers.Profile && i.Profile is { } headline ? $"Profile: {headline.Name}" : LayerText.GetValueOrDefault(i.Layer, i.Layer));
            Meta("Baseline", $"{_a.Baseline.Attribution} (revision {Short(_a.Baseline.Revision)})");
            if (i.Profile is { } profile)
                Meta("Profile", profile.Attribution);
            foreach (var compared in (_a.Profiles ?? []).Where(p => !p.Main))
                Meta("Compared with", compared.Attribution);
            if (_a.Techniques is { } t)
                Meta("MITRE ATT&CK", $"Enterprise {t.Version}");
            if (input.Tenant?.TenantId is { } tenantId)
                Meta("Tenant id", tenantId);
            if (input.Tenant?.Workspaces is { Count: > 0 } workspaces)
                Meta("Workspaces", string.Join(", ", workspaces.Select(w => w.WorkspaceName).Order(StringComparer.OrdinalIgnoreCase)));
            Meta("Generated", $"{Date(input.GeneratedAt)} by {AppInfo.ProductName} {input.Version}");
            _b.Append("</dl>\n<p class=\"note screen-only\">To keep it as a PDF, print this page from the browser and choose \"Save as PDF\".</p>\n</header>\n");
        }

        private void Meta(string term, string value) =>
            _b.Append("<dt>").Append(E(term)).Append("</dt><dd>").Append(E(value)).Append("</dd>\n");

        private void Contents()
        {
            _b.Append("<nav class=\"toc\" aria-label=\"Contents\"><ol>")
              .Append("<li><a href=\"#summary\">Summary</a></li>")
              .Append("<li><a href=\"#coverage\">Coverage details</a></li>")
              .Append("<li><a href=\"#attack\">MITRE ATT&amp;CK overview</a></li>")
              .Append("<li><a href=\"#sources\">Sources and tables</a></li>")
              .Append("<li><a href=\"#recommendations\">Recommendations</a></li>")
              .Append("<li><a href=\"#notices\">Method, attribution and notices</a></li>")
              .Append("</ol></nav>\n");
        }

        private void Summary()
        {
            var s = _a.Summary;
            var layer = s.Layers[_a.Inputs.Layer];
            var c = s.Connectors;
            var r = s.Recommendations;
            _b.Append("<section id=\"summary\">\n<h2>Summary</h2>\n<div class=\"tiles\">\n");
            var ofThem = new[] { (layer.Stale, "stale"), (layer.Configured, "configured without data") }.Where(x => x.Item1 > 0).Select(x => $"{x.Item1} {x.Item2}").ToList();
            var layerSub = (ofThem.Count > 0 ? $"{string.Join(", ", ofThem)} of them; " : "") + $"{layer.NotCollected} not collected";
            if (layer.PartialSources > 0)
                layerSub = $"{layer.Covered} with data, {layer.PartialSources} short of log sources; " + layerSub;
            Tile($"{LayerText.GetValueOrDefault(_a.Inputs.Layer, _a.Inputs.Layer)} layer", Of(layer.Effective, layer.Applicable, layer.Percent), layerSub);
            Tile("Coverage index", s.Index.Value is { } v ? N(v, "0.00") : "—",
                s.Index.Value is null ? "nothing applies" : $"weight {N(s.Index.CoveredWeight, "0.#")} of {s.Index.ApplicableWeight}; an index, not a score out of 100");
            Tile("Connectors in use", (c.Detected + c.Confirmed).ToString(CultureInfo.InvariantCulture),
                $"{c.Detected} detected, {c.Confirmed} confirmed; {c.Expected} expected");
            Tile("Recommendations", $"{r.P1} P1", $"{r.P2} P2, {r.P3} P3; {r.Questions} question{(r.Questions == 1 ? "" : "s")} open");
            Tile("ATT&CK data components", Of(s.Attack.Covered, s.Attack.Applicable, s.Attack.Percent), $"of {s.Attack.Total} the catalog names (Log Baseline mapping)");
            if (_a.Techniques?.Scopes.FirstOrDefault() is { } all)
                Tile("ATT&CK techniques, in theory", Of(all.Techniques.Covered, all.Techniques.Applicable, Percent(all.Techniques.Covered, all.Techniques.Applicable)),
                    $"in scope; {all.Techniques.OutOfScope} out of scope");
            _b.Append("</div>\n");
            var st = s.StatusCounts;
            _b.Append("<p>Tables assessed: ")
              .Append(E($"{st.Active} active, {st.Stale} stale, {st.Configured} configured without data (marked by you), {st.NotCollected} not collected, {st.NotMeasured} not measured, {st.NotApplicable} not applicable."))
              .Append(" Coverage counts the tables of connectors in use or expected; not-measured tables are never counted as a gap.</p>\n");
            if (s.Sources.Expectations > 0)
                _b.Append("<p>").Append(E($"Expected log sources set for {s.Sources.Expectations} table{(s.Sources.Expectations == 1 ? "" : "s")}: " +
                    $"{s.Sources.Complete} complete, {s.Sources.Partial} with fewer sources than expected, {s.Sources.MoreThanExpected} with more, " +
                    $"{s.Sources.NotMeasured} not counted, {s.Sources.NotCollected} without data. A table with fewer sources counts as covered only for the share that sends data."))
                  .Append("</p>\n");
            if (_a.Warnings.Count > 0)
            {
                _b.Append("<div class=\"callout\"><strong>Warnings from the assessment</strong><ul>");
                foreach (var w in _a.Warnings)
                    _b.Append("<li>").Append(E(w)).Append("</li>");
                _b.Append("</ul></div>\n");
            }
            _b.Append("</section>\n");
        }

        private void Tile(string label, string value, string sub) =>
            _b.Append("<div class=\"tile\"><div class=\"tile-label\">").Append(E(label)).Append("</div><div class=\"tile-value\">")
              .Append(E(value)).Append("</div><div class=\"tile-sub\">").Append(E(sub)).Append("</div></div>\n");

        // ------------------------------------------------------------------ coverage details

        private void Coverage()
        {
            var s = _a.Summary;
            _b.Append("<section id=\"coverage\">\n<h2>Coverage details</h2>\n");

            _b.Append("<h3>Coverage per baseline layer</h3>\n<p class=\"sub\">The Log Baseline's layers are cumulative")
              .Append(s.Layers.Profile is null && !(_a.Profiles?.Any(p => p.Layer is not null) ?? false) ? "" : "; a profile's layer stands on its own, and a compared profile's row is assessed as if it were the main profile")
              .Append(". Covered = active + stale + configured (no data, but you marked ingestion as configured), of the applicable tables (covered + not collected).")
              .Append(_partial ? " Effective counts a table with fewer log sources than expected for its share; the share column uses it." : "")
              .Append("</p>\n");
            StatusLegend();
            _b.Append("<table class=\"grid\"><thead><tr><th>Layer</th><th class=\"bar-col\">Tables by status</th><th class=\"num\">Covered</th><th class=\"num\">of which stale</th><th class=\"num\">of which configured</th>")
              .Append("<th class=\"num\">Not collected</th><th class=\"num\">Applicable</th>").Append(EffectiveHeader()).Append("<th class=\"num\">Share</th><th class=\"num\">Not measured</th>")
              .Append("<th class=\"num\">To confirm</th><th class=\"num\">Not applicable</th><th class=\"num\">Unknown</th><th class=\"num\">Tables</th></tr></thead><tbody>\n");
            foreach (var (key, label, l) in Layers())
            {
                var head = key == _a.Inputs.Layer ? " class=\"is-headline\"" : "";
                _b.Append("<tr").Append(head).Append("><td class=\"primary\">").Append(E(label)).Append(key == _a.Inputs.Layer ? " <span class=\"tag\">headline</span>" : "")
                  .Append("</td><td>");
                Bar(l.Total, (l.Covered - l.Stale - l.Configured, "active"), (l.Configured, "configured"), (l.Stale, "stale"), (l.NotCollected, "missing"), (l.NotMeasured, "unmeasured"),
                    (l.NeedsConfirmation, "confirm"), (l.NotApplicable, "na"), (l.Unknown, "unknown"));
                _b.Append("</td>");
                Nums(l.Covered, l.Stale, l.Configured, l.NotCollected, l.Applicable);
                EffectiveCell(l.Effective);
                _b.Append("<td class=\"num\">").Append(E(l.Applicable > 0 ? Pct(l.Percent) : "—")).Append("</td>");
                Nums(l.NotMeasured, l.NeedsConfirmation, l.NotApplicable, l.Unknown, l.Total);
                _b.Append("</tr>\n");
            }
            _b.Append("</tbody></table>\n");

            _b.Append("<h3>Coverage per domain</h3>\n<p class=\"sub\">Primary tables and shared-table sources of connectors in use or expected, per taxonomy domain of the Log Baseline.</p>\n")
              .Append("<table class=\"grid\"><thead><tr><th>Domain</th><th class=\"bar-col\">Applicable tables</th><th class=\"num\">Covered</th><th class=\"num\">of which stale</th><th class=\"num\">of which configured</th>")
              .Append("<th class=\"num\">Not collected</th><th class=\"num\">Applicable</th>").Append(EffectiveHeader()).Append("<th class=\"num\">Share</th><th class=\"num\">Not measured</th><th class=\"num\">Connectors with gaps</th></tr></thead><tbody>\n");
            foreach (var d in s.Domains)
            {
                var none = d.Applicable == 0;
                _b.Append(none ? "<tr class=\"is-muted\">" : "<tr>").Append("<td class=\"primary\">").Append(E(d.Label)).Append("</td><td>");
                if (none)
                    _b.Append("<span class=\"muted\">no applicable sources</span>");
                else
                    Bar(d.Applicable, (d.Covered - d.Stale - d.Configured, "active"), (d.Configured, "configured"), (d.Stale, "stale"), (d.NotCollected, "missing"));
                _b.Append("</td>");
                Nums(d.Covered, d.Stale, d.Configured, d.NotCollected, d.Applicable);
                EffectiveCell(d.Effective);
                _b.Append("<td class=\"num\">").Append(E(none ? "—" : Pct(d.Percent))).Append("</td>");
                Nums(d.NotMeasured, d.ConnectorsWithGaps);
                _b.Append("</tr>\n");
            }
            _b.Append("</tbody></table>\n");

            _b.Append("<h3>Coverage per value rule</h3>\n<p class=\"sub\">The same tables split by the Log Baseline's value rule: gaps in C1 to C3 weigh more than gaps in C6 to C8.</p>\n")
              .Append("<table class=\"grid\"><thead><tr><th>Rule</th><th>Meaning</th><th class=\"num\">Covered</th><th class=\"num\">of which stale</th><th class=\"num\">of which configured</th>")
              .Append("<th class=\"num\">Not collected</th><th class=\"num\">Applicable</th>").Append(EffectiveHeader()).Append("<th class=\"num\">Share</th><th class=\"num\">Not measured</th></tr></thead><tbody>\n");
            foreach (var v in s.ValueRules)
            {
                _b.Append(v.Applicable == 0 ? "<tr class=\"is-muted\">" : "<tr>").Append("<td class=\"primary mono\">").Append(E(v.Rule)).Append("</td><td>")
                  .Append(E(ValueRules.GetValueOrDefault(v.Rule, ""))).Append("</td>");
                Nums(v.Covered, v.Stale, v.Configured, v.NotCollected, v.Applicable);
                EffectiveCell(v.Effective);
                _b.Append("<td class=\"num\">").Append(E(v.Applicable == 0 ? "—" : Pct(v.Percent))).Append("</td>");
                Nums(v.NotMeasured);
                _b.Append("</tr>\n");
            }
            _b.Append("</tbody></table>\n");

            var attack = s.Attack;
            _b.Append("<h3>ATT&amp;CK data components</h3>\n<p>")
              .Append(E($"Data components (Log Baseline names, \"Data source: Data component\") that covered primary tables provide: {Of(attack.Covered, attack.Applicable, attack.Percent)} of the components the applicable tables would provide; the catalog names {attack.Total}."))
              .Append("</p>\n");
            if (attack.Uncovered.Count == 0)
                _b.Append("<p class=\"muted\">Every applicable data component is covered by at least one table that receives data.</p>\n");
            else
            {
                _b.Append("<table class=\"grid\"><thead><tr><th>Data component not covered</th><th>Applicable tables that would provide it</th></tr></thead><tbody>\n");
                foreach (var u in attack.Uncovered)
                    _b.Append("<tr><td class=\"primary\">").Append(E(u.Component)).Append("</td><td class=\"mono\">").Append(E(string.Join(", ", u.Tables))).Append("</td></tr>\n");
                _b.Append("</tbody></table>\n");
            }
            _b.Append("</section>\n");
        }

        private string EffectiveHeader() => _partial
            ? "<th class=\"num\" title=\"Covered tables weighed by the share of their expected log sources that send data\">Effective</th>"
            : "";

        private void EffectiveCell(double effective)
        {
            if (_partial)
                _b.Append("<td class=\"num\">").Append(N(effective, "0.#")).Append("</td>");
        }

        /// <summary>The Log Baseline's layers, the main profile's layer, then each compared profile's (labels as in ui/views.js).</summary>
        private IEnumerable<(string Key, string Label, LayerCoverage Layer)> Layers()
        {
            var l = _a.Summary.Layers;
            yield return (BaselineLayers.Minimum, LayerText[BaselineLayers.Minimum], l.Minimum);
            yield return (BaselineLayers.Recommended, LayerText[BaselineLayers.Recommended], l.Recommended);
            yield return (BaselineLayers.Plus, LayerText[BaselineLayers.Plus], l.Plus);
            if (l.Profile is { } profile)
                yield return (BaselineLayers.Profile, $"Profile: {_a.Inputs.Profile?.Name}", profile);
            foreach (var compared in (_a.Profiles ?? []).Where(p => !p.Main && p.Layer is not null))
                yield return ($"compare:{compared.Id}", $"Profile: {compared.Name} (compared)", compared.Layer!);
        }

        private void StatusLegend()
        {
            _b.Append("<p class=\"legend\">");
            foreach (var (css, text) in new[] { ("active", "Active"), ("configured", "Configured, no data"), ("stale", "Stale"), ("missing", "Not collected"), ("unmeasured", "Not measured"),
                         ("confirm", "To confirm"), ("na", "Not applicable"), ("unknown", "Unknown") })
                _b.Append("<span><i class=\"sw sw-").Append(css).Append("\"></i>").Append(text).Append("</span>");
            _b.Append("</p>\n");
        }

        /// <summary>A stacked bar with the counts in its title; the same counts are in the row's cells, so colour is never the only cue.</summary>
        private void Bar(int total, params (int Count, string Css)[] parts)
        {
            _b.Append("<div class=\"bar\" role=\"img\" aria-label=\"")
              .Append(E(string.Join(", ", parts.Where(p => p.Count > 0).Select(p => $"{p.Count} {p.Css}")))).Append("\">");
            if (total > 0)
                foreach (var (count, css) in parts.Where(p => p.Count > 0))
                    _b.Append("<span class=\"sw-").Append(css).Append("\" style=\"width:").Append(N(100.0 * count / total, "0.##")).Append("%\"></span>");
            _b.Append("</div>");
        }

        private void Nums(params int[] values)
        {
            foreach (var v in values)
                _b.Append("<td class=\"num\">").Append(v.ToString(CultureInfo.InvariantCulture)).Append("</td>");
        }

        // ------------------------------------------------------------------ ATT&CK

        private void AttackOverview()
        {
            _b.Append("<section id=\"attack\">\n<h2>MITRE ATT&amp;CK overview</h2>\n");
            if (_a.Techniques is not { Scopes.Count: > 0 } techniques)
            {
                _b.Append("<p class=\"muted\">No MITRE ATT&amp;CK extract was installed when this tenant was assessed, so there are no technique figures.</p>\n</section>\n");
                return;
            }
            var all = techniques.Scopes[0];
            _b.Append("<p class=\"callout\">A theoretical data mapping, not detection coverage. A technique is <strong>covered in theory</strong> when one of MITRE's analytics for it ")
              .Append("has every data component it needs provided by a table that receives data: the data such a detection needs exists, not that a detection or rule does. ")
              .Append("<strong>In scope</strong> means the tenant's applicable sources could provide one analytic's data once collected; techniques out of scope are left out of the figures.</p>\n");

            var t = all.Techniques;
            var sub = all.SubTechniques;
            _b.Append("<table class=\"grid narrow\"><thead><tr><th></th><th class=\"num\">Covered in theory</th><th class=\"num\">Partly</th><th class=\"num\">Not covered</th>")
              .Append("<th class=\"num\">In scope</th><th class=\"num\">Share</th><th class=\"num\">Out of scope</th><th class=\"num\">No data components</th><th class=\"num\">Total</th></tr></thead><tbody>\n");
            foreach (var (label, c) in new[] { ("Techniques", t), ("Sub-techniques", sub) })
            {
                _b.Append("<tr><td class=\"primary\">").Append(label).Append("</td>");
                Nums(c.Covered, c.Partial, c.Applicable - c.Covered - c.Partial, c.Applicable);
                _b.Append("<td class=\"num\">").Append(E(c.Applicable == 0 ? "—" : Pct(Percent(c.Covered, c.Applicable)))).Append("</td>");
                Nums(c.OutOfScope, c.NoAnalytics, c.Total);
                _b.Append("</tr>\n");
            }
            _b.Append("</tbody></table>\n");

            _b.Append("<h3>Per tactic</h3>\n<p class=\"sub\">Parent techniques; a technique that serves several tactics counts in each.</p>\n")
              .Append("<table class=\"grid\"><thead><tr><th>Tactic</th><th class=\"bar-col\">In scope</th><th class=\"num\">Covered in theory</th><th class=\"num\">Partly</th>")
              .Append("<th class=\"num\">Not covered</th><th class=\"num\">In scope</th><th class=\"num\">Share</th><th class=\"num\">Not in scope</th><th class=\"num\">Techniques</th></tr></thead><tbody>\n");
            foreach (var tactic in all.Tactics)
            {
                var notCovered = tactic.Applicable - tactic.Covered - tactic.Partial;
                _b.Append(tactic.Applicable == 0 ? "<tr class=\"is-muted\">" : "<tr>").Append("<td class=\"primary\">").Append(E(tactic.Name))
                  .Append(" <span class=\"mono muted\">").Append(E(tactic.Id)).Append("</span></td><td>");
                if (tactic.Applicable == 0)
                    _b.Append("<span class=\"muted\">none in scope</span>");
                else
                    Bar(tactic.Applicable, (tactic.Covered, "active"), (tactic.Partial, "stale"), (notCovered, "missing"));
                _b.Append("</td>");
                Nums(tactic.Covered, tactic.Partial, notCovered, tactic.Applicable);
                _b.Append("<td class=\"num\">").Append(E(tactic.Applicable == 0 ? "—" : Pct(Percent(tactic.Covered, tactic.Applicable)))).Append("</td>");
                Nums(tactic.Total - tactic.Applicable, tactic.Total);
                _b.Append("</tr>\n");
            }
            _b.Append("</tbody></table>\n");

            if (techniques.Scopes.Count > 1)
            {
                _b.Append("<h3>Per domain</h3>\n<p class=\"sub\">The same, counting only the data components one domain's applicable tables provide. A domain never covers more than all domains together.</p>\n")
                  .Append("<table class=\"grid narrow\"><thead><tr><th>Domain</th><th class=\"num\">Covered in theory</th><th class=\"num\">Partly</th><th class=\"num\">Not covered</th>")
                  .Append("<th class=\"num\">In scope</th><th class=\"num\">Share</th></tr></thead><tbody>\n");
                foreach (var scope in techniques.Scopes.Skip(1))
                {
                    var c = scope.Techniques;
                    _b.Append(c.Applicable == 0 ? "<tr class=\"is-muted\">" : "<tr>").Append("<td class=\"primary\">").Append(E(scope.Label)).Append("</td>");
                    if (c.Applicable == 0)
                        _b.Append("<td colspan=\"5\" class=\"muted\">no techniques in scope: no applicable table of this domain provides the data an analytic needs</td>");
                    else
                    {
                        Nums(c.Covered, c.Partial, c.Applicable - c.Covered - c.Partial, c.Applicable);
                        _b.Append("<td class=\"num\">").Append(E(Pct(Percent(c.Covered, c.Applicable)))).Append("</td>");
                    }
                    _b.Append("</tr>\n");
                }
                _b.Append("</tbody></table>\n");
            }

            if (input.Attack is { } file)
            {
                Matrix(file, all);
                WithinReach(file, all);
            }
            else
                _b.Append("<p class=\"muted\">The ATT&amp;CK extract is not available, so techniques are not listed by name.</p>\n");
            _b.Append("</section>\n");
        }

        /// <summary>The techniques in scope per tactic, gaps first. Each chip carries a mark and the legend says what it means.</summary>
        private void Matrix(AttackFile file, AttackScope all)
        {
            var state = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var id in all.Covered) state[id] = TechniqueStates.Covered;
            foreach (var id in all.Partial) state[id] = TechniqueStates.Partial;
            foreach (var id in all.NotCovered) state[id] = TechniqueStates.NotCovered;
            var order = new[] { TechniqueStates.NotCovered, TechniqueStates.Partial, TechniqueStates.Covered };

            _b.Append("<h3>Techniques in scope per tactic</h3>\n<p class=\"legend\">");
            foreach (var key in new[] { TechniqueStates.Covered, TechniqueStates.Partial, TechniqueStates.NotCovered })
            {
                var look = TechniqueLook[key];
                _b.Append("<span class=\"chip ").Append(look.Css).Append("\"><b>").Append(look.Mark).Append("</b>").Append(E(look.Text)).Append("</span>");
            }
            _b.Append("</p>\n<div class=\"matrix\">\n");
            var parents = file.Techniques.Where(t => t.Parent is null).ToList();
            foreach (var tactic in file.Tactics)
            {
                var inScope = parents.Where(p => p.Tactics.Contains(tactic.ShortName) && state.ContainsKey(p.Id))
                    .OrderBy(p => Array.IndexOf(order, state[p.Id])).ThenBy(p => p.Name, StringComparer.Ordinal).ToList();
                var notInScope = parents.Count(p => p.Tactics.Contains(tactic.ShortName)) - inScope.Count;
                _b.Append("<div class=\"tactic\"><h4>").Append(E(tactic.Name)).Append(" <span class=\"muted\">")
                  .Append(E($"{inScope.Count(p => state[p.Id] == TechniqueStates.Covered)} of {inScope.Count} in scope")).Append("</span></h4>");
                foreach (var p in inScope)
                {
                    var look = TechniqueLook[state[p.Id]];
                    _b.Append("<span class=\"chip ").Append(look.Css).Append("\" title=\"").Append(E(look.Text)).Append("\"><b>").Append(look.Mark).Append("</b>")
                      .Append("<span class=\"mono\">").Append(E(p.Id)).Append("</span> ").Append(E(p.Name)).Append("</span>");
                }
                if (notInScope > 0)
                    _b.Append("<div class=\"muted small\">").Append(E($"{notInScope} technique{(notInScope == 1 ? "" : "s")} not in scope")).Append("</div>");
                _b.Append("</div>\n");
            }
            _b.Append("</div>\n");
        }

        /// <summary>Techniques in scope but not covered: which of their data components are missing, and the tables that would provide them.</summary>
        private void WithinReach(AttackFile file, AttackScope all)
        {
            var open = all.Partial.Select(id => (Id: id, State: TechniqueStates.Partial))
                .Concat(all.NotCovered.Select(id => (Id: id, State: TechniqueStates.NotCovered)))
                .ToList();
            _b.Append("<h3>Techniques within reach</h3>\n");
            if (open.Count == 0)
            {
                _b.Append("<p class=\"muted\">Every technique in scope, sub-techniques included, is covered in theory.</p>\n");
                return;
            }
            var byId = file.Techniques.ToDictionary(t => t.Id, StringComparer.Ordinal);
            var tactics = file.Tactics.ToDictionary(t => t.ShortName, t => t.Name, StringComparer.Ordinal);
            var components = all.Components.ToDictionary(c => c.Name, StringComparer.Ordinal);
            _b.Append("<p class=\"sub\">In scope, not covered in theory: collecting the applicable tables below would provide the data components they lack.</p>\n")
              .Append("<table class=\"grid\"><thead><tr><th>Technique</th><th>Tactics</th><th>State</th><th>Data components not covered, and tables that would provide them</th></tr></thead><tbody>\n");
            foreach (var (id, st) in open.OrderBy(o => o.Id, StringComparer.Ordinal))
            {
                if (!byId.TryGetValue(id, out var technique))
                    continue;
                var missing = technique.DataComponents()
                    .Select(n => components.GetValueOrDefault(n))
                    .Where(c => c is not null && c.Status is not AttackStates.Covered and not AttackStates.NotApplicable and not TechniqueCoverage.NotInBaseline)
                    .Select(c => c!)
                    .OrderBy(c => c.Name, StringComparer.Ordinal)
                    .ToList();
                _b.Append("<tr><td class=\"primary\"><span class=\"mono\">").Append(E(id)).Append("</span> ").Append(E(technique.Name)).Append("</td><td>")
                  .Append(E(string.Join(", ", technique.Tactics.Select(t => tactics.GetValueOrDefault(t, t))))).Append("</td><td>")
                  .Append(E(st == TechniqueStates.Partial ? "Partly" : "Not covered")).Append("</td><td>");
                if (missing.Count == 0)
                    _b.Append("<span class=\"muted\">—</span>");
                foreach (var c in missing)
                {
                    var tables = c.Missing.Concat(c.NotMeasured).Distinct(StringComparer.Ordinal).ToList();
                    _b.Append("<div><b>").Append(E(c.Name)).Append("</b>")
                      .Append(c.Status == AttackStates.NotMeasured ? " <span class=\"muted\">(not measured)</span>" : "")
                      .Append(tables.Count > 0 ? ": <span class=\"mono\">" + E(string.Join(", ", tables)) + "</span>" : "").Append("</div>");
                }
                _b.Append("</td></tr>\n");
            }
            _b.Append("</tbody></table>\n");
        }

        // ------------------------------------------------------------------ sources and tables

        private void Sources()
        {
            _b.Append("<section id=\"sources\">\n<h2>Sources and tables</h2>\n")
              .Append("<p class=\"sub\">Connectors that apply to this tenant (in use: detected or confirmed by you; expected: Microsoft connectors in the headline layer), the ones to confirm, ")
              .Append("and the ones you marked not in use, each with its tables and whether they receive data.</p>\n");

            var groups = new (string Title, Func<AssessedConnector, bool> Match, string Note)[]
            {
                ("In use", c => c.Applicability == ApplicabilityStates.InUse, "At least one table received data, or you said you run it."),
                ("Expected", c => c.Applicability == ApplicabilityStates.Expected, "Microsoft connectors with tables in the headline layer: assumed to apply to every tenant."),
                ("To confirm", c => c.Applicability == ApplicabilityStates.NeedsConfirmation, "Apply only when the Azure resource exists; not counted until you decide or data arrives."),
                ("Not in use", c => c.Applicability == ApplicabilityStates.NotInUse, "You marked these not in use: excluded from coverage and recommendations."),
            };

            _b.Append("<table class=\"grid\"><thead><tr><th>Connector</th><th>State</th><th>Domains</th><th>Layer</th><th class=\"num\">Active</th><th class=\"num\">Configured</th><th class=\"num\">Stale</th>")
              .Append("<th class=\"num\">Not collected</th><th class=\"num\">Not measured</th><th class=\"num\">Not applicable</th></tr></thead><tbody>\n");
            foreach (var (title, match, _) in groups)
            {
                var list = Connectors(match);
                if (list.Count == 0)
                    continue;
                _b.Append("<tr class=\"group\"><th colspan=\"10\">").Append(E($"{title} ({list.Count})")).Append("</th></tr>\n");
                foreach (var c in list)
                {
                    _b.Append("<tr><td class=\"primary\"><a href=\"#").Append(Anchor(c.Name)).Append("\">").Append(E(c.Name)).Append("</a></td><td>").Append(E(StateText(c))).Append("</td><td>")
                      .Append(E(string.Join(", ", c.DomainIds.Select(d => _domains.GetValueOrDefault(d, d))))).Append("</td><td>")
                      .Append(E(c.Layer is null ? "—" : LayerText.GetValueOrDefault(c.Layer, c.Layer))).Append("</td>");
                    Nums(c.Tables.Active, c.Tables.Configured, c.Tables.Stale, c.Tables.NotCollected, c.Tables.NotMeasured, c.Tables.NotApplicable);
                    _b.Append("</tr>\n");
                }
            }
            _b.Append("</tbody></table>\n");
            var unknown = _a.Summary.Connectors.Unknown;
            if (unknown > 0)
                _b.Append("<p class=\"muted\">").Append(E($"{unknown} other connectors of the Log Baseline are not assessed: none of their tables received data and they were not marked in use.")).Append("</p>\n");

            foreach (var (title, match, note) in groups)
            {
                var list = Connectors(match);
                if (list.Count == 0)
                    continue;
                _b.Append("<h3>").Append(E(title)).Append("</h3>\n<p class=\"sub\">").Append(E(note)).Append("</p>\n");
                foreach (var c in list)
                    Connector(c);
            }

            if (_a.Unclassified.Count > 0)
            {
                _b.Append("<h3>Tables with data that the Log Baseline does not classify</h3>\n<p class=\"sub\">Not counted in any figure; classify them in the Tables view to include them.</p>\n")
                  .Append("<table class=\"grid\"><thead><tr><th>Table</th><th>Workspace</th><th>Tier</th><th class=\"num\">Billable GB</th><th>Last data (UTC)</th></tr></thead><tbody>\n");
                foreach (var u in _a.Unclassified)
                    _b.Append("<tr><td class=\"primary mono\">").Append(E(u.Name)).Append("</td><td>").Append(E(u.Workspace ?? "—")).Append("</td><td>")
                      .Append(E(Tier(u.Tier))).Append("</td><td class=\"num\">").Append(E(Gb(u.BillableGb))).Append("</td><td>").Append(E(DateOrDash(u.LastSeen))).Append("</td></tr>\n");
                _b.Append("</tbody></table>\n");
            }
            _b.Append("</section>\n");
        }

        private List<AssessedConnector> Connectors(Func<AssessedConnector, bool> match) =>
            _a.Connectors.Where(match).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();

        private static string StateText(AssessedConnector c)
        {
            var text = ApplicabilityText.GetValueOrDefault(c.Applicability, c.Applicability);
            return c.By is { } by && c.Applicability != ApplicabilityStates.NeedsConfirmation ? $"{text} ({ByText.GetValueOrDefault(by, by)})" : text;
        }

        private void Connector(AssessedConnector c)
        {
            var tables = _a.Tables.Where(t => t.Connector == c.Name)
                .Select(t => (Name: t.Name, Shared: false, t.Status, t.StatusReason, t.Layer, t.ValueRule, Tier: t.Tier, t.RecommendedTier,
                    Retention: t.EffectiveRetentionDays, t.RecommendedRetentionDays, t.BillableGb, t.LastSeen, t.Findings, t.Sources))
                .Concat(_a.SharedSources.Where(s => s.Connector == c.Name)
                    .Select(s => (Name: $"{s.Table}: {s.DisplayName}", Shared: true, s.Status, s.StatusReason, Layer: (string?)null, s.ValueRule, Tier: (string?)null,
                        s.RecommendedTier, Retention: (int?)null, s.RecommendedRetentionDays, BillableGb: s.Gb, s.LastSeen, Findings: new List<string>(), s.Sources)))
                .OrderBy(t => Array.IndexOf(StatusAttention, t.Status)).ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            _b.Append("<div class=\"connector\" id=\"").Append(Anchor(c.Name)).Append("\">\n<h4>").Append(E(c.Name)).Append(" <span class=\"tag\">").Append(E(StateText(c))).Append("</span></h4>\n")
              .Append("<p class=\"small\">").Append(E(c.Reason));
            if (c.Note is { Length: > 0 } note)
                _b.Append(" <span class=\"muted\">Note: ").Append(E(note)).Append("</span>");
            if (c.ResourceTypes is { Count: > 0 } types)
                _b.Append(" <span class=\"muted\">Depends on: ").Append(E(string.Join(", ", types))).Append("</span>");
            _b.Append("</p>\n");
            if (c.Warning is { } warning)
                _b.Append("<p class=\"callout small\">").Append(E(warning)).Append("</p>\n");
            if (tables.Count == 0)
            {
                _b.Append("<p class=\"muted small\">No tables of this connector are reported.</p>\n</div>\n");
                return;
            }
            // Fixed columns: every connector's table lines up with the next one.
            _b.Append("<table class=\"grid compact\"><colgroup><col style=\"width:20%\"><col style=\"width:13%\"><col style=\"width:7%\"><col style=\"width:5%\">")
              .Append("<col style=\"width:13%\"><col style=\"width:8%\"><col style=\"width:6%\"><col style=\"width:10%\"><col style=\"width:8%\"><col style=\"width:10%\"></colgroup>")
              .Append("<thead><tr><th>Table</th><th>Status</th><th>Layer</th><th>Rule</th><th>Tier → baseline</th>")
              .Append("<th class=\"num\">Retention → baseline (days)</th><th class=\"num\" title=\"GB = 10^9 bytes, as Azure bills\">Billable GB</th><th>Last data (UTC)</th><th title=\"Distinct computers, subscriptions or devices that sent data, against the number you expect\">Log sources</th><th>Findings</th></tr></thead><tbody>\n");
            foreach (var t in tables)
            {
                _b.Append("<tr><td class=\"primary mono\">").Append(E(t.Name)).Append("</td><td><span class=\"st st-").Append(E(t.Status)).Append("\"><i></i>")
                  .Append(E(StatusText.GetValueOrDefault(t.Status, t.Status))).Append("</span>");
                if (t.StatusReason is { Length: > 0 } reason)
                    _b.Append("<div class=\"muted small\">").Append(E(reason)).Append("</div>");
                _b.Append("</td><td>").Append(E(t.Layer is null ? "—" : LayerText.GetValueOrDefault(t.Layer, t.Layer))).Append("</td><td class=\"mono\">").Append(E(t.ValueRule ?? "—"))
                  .Append("</td><td>").Append(E($"{(t.Shared ? "—" : Tier(t.Tier))} → {Tier(t.RecommendedTier)}")).Append("</td><td class=\"num\">")
                  .Append(E($"{(t.Retention is { } r ? r.ToString(CultureInfo.InvariantCulture) : "—")} → {t.RecommendedRetentionDays.ToString(CultureInfo.InvariantCulture)}"))
                  .Append("</td><td class=\"num\">").Append(E(Gb(t.BillableGb))).Append("</td><td class=\"date\">").Append(E(DateOrDash(t.LastSeen))).Append("</td><td>")
                  .Append(E(SourcesText(t.Sources))).Append("</td><td>")
                  .Append(E(t.Findings.Count == 0 ? "" : string.Join("; ", t.Findings.Select(f => FindingText.GetValueOrDefault(f, f))))).Append("</td></tr>\n");
            }
            _b.Append("</tbody></table>\n</div>\n");
        }

        // ------------------------------------------------------------------ recommendations

        private void RecommendationsSection()
        {
            var open = _a.Recommendations.Where(r => r.Dismissed is null).ToList();
            var dismissed = _a.Recommendations.Count - open.Count;
            _b.Append("<section id=\"recommendations\">\n<h2>Recommendations</h2>\n<p class=\"sub\">Ranked by score (value, layer, tables, ATT&amp;CK components, domain coverage, kind); ")
              .Append("P1 from 70 points, P2 from 45. Log Source Prioritization's own weights, a starting point to calibrate, not a standard.</p>\n");
            if (open.Count == 0)
                _b.Append("<p class=\"muted\">No open recommendations.</p>\n");
            else
            {
                _b.Append("<table class=\"grid\"><thead><tr><th>Priority</th><th>Kind</th><th>Connector</th><th>Action</th><th class=\"num\">Score</th></tr></thead><tbody>\n");
                foreach (var r in open)
                    _b.Append("<tr><td><span class=\"prio prio-").Append(E(r.Priority.ToLowerInvariant())).Append("\">").Append(E(r.Priority)).Append("</span></td><td>")
                      .Append(E(KindText.GetValueOrDefault(r.Kind, r.Kind))).Append("</td><td>").Append(E(r.Connector)).Append("</td><td>").Append(E(r.Action))
                      .Append("</td><td class=\"num\">").Append(r.Score.ToString(CultureInfo.InvariantCulture)).Append("</td></tr>\n");
                _b.Append("</tbody></table>\n");
            }
            if (dismissed > 0)
                _b.Append("<p class=\"muted\">").Append(E($"{dismissed} dismissed recommendation{(dismissed == 1 ? " is" : "s are")} not listed.")).Append("</p>\n");

            if (_a.Questions.Count > 0)
            {
                _b.Append("<h3>Questions</h3>\n<p class=\"sub\">Only you can answer these; the answer sharpens the coverage figures.</p>\n<ul>\n");
                foreach (var q in _a.Questions)
                    _b.Append("<li><b>").Append(E($"Do you run {q.Connector}?")).Append("</b> ").Append(E(q.Reason)).Append("</li>\n");
                _b.Append("</ul>\n");
            }

            if (_a.CostCandidates.Count > 0)
            {
                _b.Append("<h3>Candidates for the data lake tier</h3>\n<p class=\"sub\">")
                  .Append(E($"Listed apart from the security recommendations, by billable GB in the activity window (from {N(_a.Inputs.CostThresholdGb, "0.#")} GB)."))
                  .Append("</p>\n<table class=\"grid\"><thead><tr><th>Table</th><th>Connector</th><th class=\"num\">Billable GB</th><th>Action</th></tr></thead><tbody>\n");
                foreach (var c in _a.CostCandidates)
                    _b.Append("<tr><td class=\"primary mono\">").Append(E(c.Table)).Append("</td><td>").Append(E(c.Connector)).Append("</td><td class=\"num\">")
                      .Append(E(Gb(c.BillableGb))).Append("</td><td>").Append(E(c.Action)).Append("</td></tr>\n");
                _b.Append("</tbody></table>\n");
            }
            _b.Append("</section>\n");
        }

        // ------------------------------------------------------------------ notices

        private void Notices()
        {
            _b.Append("<section id=\"notices\" class=\"notices\">\n<h2>Method, attribution and notices</h2>\n")
              .Append("<p>Statuses, coverage figures, technique states and priorities are Log Source Prioritization's own logic, documented at ")
              .Append("<a href=\"https://logsources.cerberuscyberconsulting.com/methodology/\">logsources.cerberuscyberconsulting.com/methodology</a>. ")
              .Append("The report shows counts, sizes and timestamps the tenant's APIs returned; no log content. GB = 10^9 bytes, as Azure bills. Dates are UTC.</p>\n");

            _b.Append("<p>Classification, layers, value and tier rules and the table-to-data-component mapping: ")
              .Append(E(_a.Baseline.Attribution)).Append(" (<a href=\"").Append(BaselineAttribution.RepositoryUrl).Append("\">").Append(BaselineAttribution.RepositoryUrl)
              .Append("</a>, <a href=\"").Append(BaselineAttribution.SiteUrl).Append("\">").Append(BaselineAttribution.SiteUrl).Append("</a>; license <a href=\"")
              .Append(BaselineAttribution.LicenseUrl).Append("\">").Append(BaselineAttribution.LicenseUrl).Append("</a>). ")
              .Append(E(BaselineAttribution.Changes)).Append(" ").Append(E(BaselineAttribution.Caveat)).Append("</p>\n");
            if (_a.Inputs.Profile is { } profile)
                _b.Append("<p>").Append(E(profile.Attribution)).Append("</p>\n");
            foreach (var compared in (_a.Profiles ?? []).Where(p => !p.Main))
                _b.Append("<p>").Append(E(compared.Attribution)).Append(" (compared)</p>\n");

            if (_a.Techniques is { } t)
            {
                _b.Append("<p>").Append(E($"MITRE ATT&CK® Enterprise {t.Version}. {t.Notice}"));
                if (input.Attack is { } file)
                    _b.Append(" ").Append(E(file.License));
                _b.Append(" ATT&amp;CK® is a registered trademark of The MITRE Corporation; Log Source Prioritization is not affiliated with or endorsed by MITRE. ")
                  .Append("Which tables provide which data component is the Log Baseline's mapping; the technique states are Log Source Prioritization's own logic.</p>\n");
            }
            _b.Append("</section>\n");
        }

        /// <summary>"44 of 60 computers", "405 devices", "not counted", or empty for a table without log sources to count.</summary>
        private static string SourcesText(AssessedSources? sources)
        {
            if (sources is null)
                return "";
            if (sources.Expected is { } e)
            {
                var label = sources.Counts.FirstOrDefault(c => c.Dimension == e.Dimension)?.Label ?? e.Dimension;
                return e.State switch
                {
                    SourceStates.Partial => $"{e.Reporting} of {e.Count} {label} ({Pct(e.Share * 100)})",
                    SourceStates.Complete => $"{e.Reporting} of {e.Count} {label}",
                    SourceStates.MoreThanExpected => $"{e.Reporting} {label}, {e.Count} expected",
                    SourceStates.NotMeasured => $"not counted; {e.Count} {label} expected",
                    _ => $"{e.Count} {label} expected",
                };
            }
            var counted = sources.Counts.FirstOrDefault(c => c.Seen is not null);
            return counted is null ? "" : $"{(counted.Days == counted.RecentDays ? counted.Seen : counted.Recent)} {counted.Label}";
        }

        // ------------------------------------------------------------------ formatting

        private static string E(string? text) => WebUtility.HtmlEncode(text ?? "");

        private static string N(double value, string format) => value.ToString(format, CultureInfo.InvariantCulture);

        /// <summary>"90.9 %" (at most one decimal); callers put the counts next to it.</summary>
        private static string Pct(double? percent) => percent is { } p ? $"{N(p, "0.#")} %" : "—";

        private static double? Percent(int covered, int applicable) =>
            applicable == 0 ? null : Math.Round(100.0 * covered / applicable, 1, MidpointRounding.AwayFromZero);

        /// <summary>"10 of 11 (90.9 %)": never a percentage without its counts.</summary>
        private static string Of(int covered, int applicable, double? percent) =>
            applicable == 0 ? "none applicable" : $"{covered} of {applicable} ({Pct(percent)})";

        /// <summary>"9.5 of 11 (86.4 %)": an effective figure (tables weighed by their log source share).</summary>
        private static string Of(double covered, int applicable, double? percent) =>
            applicable == 0 ? "none applicable" : $"{N(covered, "0.#")} of {applicable} ({Pct(percent)})";

        private static string Date(DateTime value) => value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

        private static string DateOrDash(DateTime? value) => value is { } v ? v.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "—";

        private static string Gb(double? gb) => gb is { } g ? N(g, "0.0") : "—";

        private static string Tier(string? tier) => tier is null ? "—" : TierText.GetValueOrDefault(tier, tier);

        private static string Short(string revision) => revision.Length > 7 ? revision[..7] : revision;

        /// <summary>A fragment id from a connector name: letters and digits only, so it never needs escaping.</summary>
        private static string Anchor(string name) =>
            "c-" + new string(name.Select(ch => char.IsAsciiLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-').ToArray());
    }

    // Light, print-first; the Cerberus brand palette (ui/brand/cerberus-tokens.css) and the UI's status colours.
    // No fonts or images from elsewhere: the file stands on its own.
    private const string Css = """

        :root { --text:#1B1E23; --text-2:#4A515E; --line:#E6E6E3; --bg:#FCFCFB; --panel:#F7F7F5; --brand:#123A5A;
          --st-active:#498467; --st-stale:#C7892F; --st-missing:#B5443B; --st-unmeasured:#9AA1AC; --st-confirm:#123A5A; --st-na:#D7D7D2; --st-unknown:#D7D7D2; --track:#EFEFEC; }
        * { box-sizing: border-box; }
        html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        body { margin: 0; background: var(--bg); color: var(--text); font: 13px/1.5 "Segoe UI", system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif; }
        .report { max-width: 1100px; margin: 0 auto; padding: 32px 24px 48px; }
        h1 { font-size: 28px; margin: 4px 0 0; color: var(--brand); }
        h2 { font-size: 20px; margin: 40px 0 8px; padding-bottom: 6px; border-bottom: 2px solid var(--brand); color: var(--brand); }
        h3 { font-size: 15px; margin: 24px 0 4px; }
        h4 { font-size: 13.5px; margin: 0 0 2px; }
        a { color: var(--brand); }
        p { margin: 6px 0; }
        .eyebrow { text-transform: uppercase; letter-spacing: .08em; font-size: 11px; font-weight: 600; color: var(--text-2); }
        .lead { font-size: 18px; margin: 2px 0 12px; }
        .sub, .muted { color: var(--text-2); }
        .small { font-size: 12px; }
        .mono { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 12px; }
        .meta { display: grid; grid-template-columns: max-content 1fr; gap: 2px 16px; margin: 0; }
        .meta dt { color: var(--text-2); }
        .meta dd { margin: 0; }
        .note { font-size: 12px; color: var(--text-2); margin-top: 12px; }
        .toc ol { margin: 16px 0 0; padding-left: 20px; columns: 2; }
        .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin: 12px 0; }
        .tile { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
        .tile-label { font-size: 12px; color: var(--text-2); }
        .tile-value { font-size: 20px; font-weight: 600; margin: 2px 0; }
        .tile-sub { font-size: 12px; color: var(--text-2); }
        .callout { background: var(--panel); border-left: 3px solid var(--brand); padding: 8px 12px; border-radius: 4px; }
        .callout ul { margin: 4px 0 0; padding-left: 18px; }
        table.grid { width: 100%; border-collapse: collapse; margin: 8px 0 12px; }
        table.grid.narrow { width: auto; min-width: 60%; }
        .grid th, .grid td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid var(--line); }
        .grid thead th { font-size: 11.5px; font-weight: 600; color: var(--text-2); border-bottom: 1px solid var(--text-2); }
        .grid.compact { table-layout: fixed; }
        .grid.compact td, .grid.compact th { padding: 3px 6px; font-size: 12px; overflow-wrap: anywhere; }
        .grid.compact th.num { white-space: normal; }
        .grid .date { white-space: nowrap; overflow-wrap: normal; font-variant-numeric: tabular-nums; }
        .grid .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
        .grid .primary { font-weight: 600; }
        .grid tr.group th { background: var(--panel); font-size: 12.5px; color: var(--text); padding-top: 8px; }
        .grid tr.is-muted td { color: var(--text-2); }
        .grid tr.is-headline td { background: #F2F3F4; }
        .bar-col { width: 22%; }
        .bar { display: flex; height: 10px; min-width: 120px; background: var(--track); border-radius: 5px; overflow: hidden; margin-top: 4px; }
        .bar > span { display: block; height: 100%; }
        .tag { display: inline-block; font-size: 11px; font-weight: 500; padding: 0 6px; border-radius: 9px; background: var(--track); color: var(--text-2); vertical-align: 1px; }
        .legend { display: flex; flex-wrap: wrap; gap: 4px 14px; font-size: 12px; color: var(--text-2); margin: 6px 0; }
        .legend > span { display: inline-flex; align-items: center; gap: 5px; }
        .sw { display: inline-block; width: 12px; height: 10px; border-radius: 2px; }
        .sw-configured { background: repeating-linear-gradient(90deg, var(--st-active) 0 2px, #fff 2px 4px); }
        .sw-active { background: var(--st-active); } .sw-stale { background: var(--st-stale); } .sw-missing { background: var(--st-missing); }
        .sw-unmeasured { background: repeating-linear-gradient(45deg, var(--st-unmeasured) 0 2px, #fff 2px 4px); }
        .sw-confirm { background: var(--st-confirm); } .sw-na { background: var(--st-na); }
        .sw-unknown { background: repeating-linear-gradient(-45deg, var(--st-unknown) 0 2px, #fff 2px 4px); }
        .st { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
        .st > i { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }
        .st-active > i { background: var(--st-active); } .st-stale > i { background: var(--st-stale); } .st-not-collected > i { background: var(--st-missing); }
        .st-not-measured > i { background: repeating-linear-gradient(45deg, var(--st-unmeasured) 0 2px, #fff 2px 4px); border: 1px solid var(--st-unmeasured); }
        .st-not-applicable > i { background: var(--st-na); }
        .st-configured > i { background: repeating-linear-gradient(90deg, var(--st-active) 0 2px, #fff 2px 4px); border: 1px solid var(--st-active); }
        .connector { margin: 14px 0 18px; break-inside: avoid-page; }
        .matrix { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 10px 14px; }
        .tactic { border-top: 2px solid var(--line); padding-top: 4px; break-inside: avoid; }
        .tactic h4 { font-size: 12.5px; }
        .chip { display: flex; gap: 6px; align-items: baseline; font-size: 11.5px; line-height: 1.35; padding: 2px 6px; margin: 2px 0; border-radius: 3px; border-left: 3px solid; }
        .legend .chip { display: inline-flex; }
        .chip > b { width: 10px; flex: none; }
        .t-covered { background: rgba(73,132,103,.13); border-color: var(--st-active); color: #2F6049; }
        .t-partial { background: rgba(199,137,47,.16); border-color: var(--st-stale); color: #7A5212; }
        .t-not-covered { background: rgba(181,68,59,.11); border-color: var(--st-missing); color: #922E26; }
        .prio { display: inline-block; font-weight: 700; font-size: 11.5px; padding: 0 6px; border-radius: 3px; color: #fff; }
        .prio-p1 { background: var(--st-missing); } .prio-p2 { background: #7A5212; } .prio-p3 { background: var(--text-2); }
        .notices { font-size: 12px; color: var(--text-2); }
        @page { size: A4; margin: 14mm 12mm; }
        @media print {
          body { background: #fff; font-size: 11px; }
          .report { max-width: none; padding: 0; }
          .screen-only, .toc { display: none; }
          h2 { break-before: page; }
          #summary h2 { break-before: auto; }
          h2, h3, h4 { break-after: avoid; }
          thead { display: table-header-group; }
          tr { break-inside: avoid; }
          a { color: inherit; text-decoration: none; }
        }

        """;
}
