// LogPriority UI: the assessment views (Coverage, Recommendations, Tables, Sources, Baseline), merged into
// the app component by app.js. Everything shown comes from the engine's files (inventory, applicability,
// assessment) and /api/baseline; the views filter, sort, group and export, and never compute coverage or
// priorities themselves (lsp-ui). Writes go through PUT applicability, then an assess job.
'use strict';

// ---------------------------------------------------------------- the baseline's legend (paraphrased; the rules are the Log Baseline's)
const VALUE_RULES = {
  C1: 'Detections, alerts, incidents, security findings and detection pipeline health',
  C2: 'Authentication and credential use (interactive and non-interactive, service principals, VPN, NAC, vaults)',
  C3: 'Identity, privilege and configuration changes (directory audit, control plane, RBAC, Kubernetes API, MDM)',
  C4: 'Endpoint and OS activity (process, script, logon, service, task, registry, file)',
  C5: 'Network activity (firewall, DNS, DHCP, proxy, flow, load balancer, mail gateway, internet-facing web)',
  C6: 'Collaboration, SaaS and business application activity',
  C7: 'Data access (storage, database audit and queries, API data access, directory queries)',
  C8: 'Behaviour analytics, threat intelligence, identity inventory used by detections',
  C9: 'Secondary: health, metrics, diagnostics, inventory, posture snapshots, reference data',
};
const TIER_RULES = {
  T1: 'Analytics: needs near-real-time single-event matching',
  T2: 'Analytics: low-volume enrichment or join target for analytics-tier detections',
  T3: 'Data lake: primary, high volume; detections aggregate, match threat intelligence or baseline (KQL jobs, summary rules)',
  T4: 'Data lake: low-touch context, queried during investigations',
  T5: 'Analytics: would be T3/T4, but the table has no data lake support',
};

// ---------------------------------------------------------------- labels (status never rests on colour alone: icon + text)
const STATUS_LOOK = {
  active: { icon: 'circle-check', text: 'Active' },
  configured: { icon: 'clipboard-check', text: 'Configured, no data' },
  stale: { icon: 'clock-alert', text: 'Stale' },
  'not-collected': { icon: 'circle-off', text: 'Not collected' },
  'not-measured': { icon: 'circle-question-mark', text: 'Not measured' },
  'not-applicable': { icon: 'circle-minus', text: 'Not applicable' },
};
const STATUS_ORDER = ['active', 'configured', 'stale', 'not-collected', 'not-measured', 'not-applicable'];
// ATT&CK data components (summary.attack.components): the same tones as the table statuses.
const ATTACK_LOOK = {
  covered: { cls: 'is-active', icon: 'circle-check', text: 'Covered' },
  'not-covered': { cls: 'is-not-collected', icon: 'circle-off', text: 'Not covered' },
  'not-measured': { cls: 'is-not-measured', icon: 'circle-question-mark', text: 'Not measured' },
  'not-applicable': { cls: 'is-not-applicable', icon: 'circle-minus', text: 'Not applicable' },
};
const ATTACK_ORDER = ['not-covered', 'not-measured', 'covered', 'not-applicable'];
// Default sort of the Tables grid: what needs attention first.
const STATUS_ATTENTION = ['stale', 'not-collected', 'not-measured', 'configured', 'active', 'not-applicable'];
const APPLICABILITY_LOOK = {
  'in-use': { icon: 'plug', text: 'In use' },
  expected: { icon: 'layers', text: 'Expected' },
  'needs-confirmation': { icon: 'message-circle-question-mark', text: 'To confirm' },
  'not-in-use': { icon: 'circle-slash', text: 'Not in use' },
  unknown: { icon: 'circle-dashed', text: 'Unknown' },
};
const BY_LABELS = { detected: 'detected', user: 'your decision', layer: 'baseline layer' };
const KIND_LOOK = {
  fix: { icon: 'wrench', text: 'Fix' },
  onboard: { icon: 'plus', text: 'Collect' },
  'tier-detection-gap': { icon: 'gauge', text: 'Tier' },
  retention: { icon: 'archive', text: 'Retention' },
  migrate: { icon: 'arrow-right-left', text: 'Migrate' },
  sources: { icon: 'unplug', text: 'Missing sources' },
};
const FINDING_LABELS = {
  'detection-gap': 'Detection gap: analytics table on a lower tier',
  'cost-candidate': 'Candidate for the data lake tier',
  'retention-gap': 'Retention below the baseline',
  'xdr-retention-gap': 'Kept 30 days in Defender XDR only',
  'legacy-in-use': 'Legacy or deprecated table in use',
  'partial-sources': 'Fewer log sources than you expect',
};
const TIER_LABELS = { analytics: 'Analytics', basic: 'Basic', datalake: 'Data lake', 'xdr-default': 'Defender XDR (30 days)' };
const VOLUME_LABELS = { low: 'Low', medium: 'Medium', high: 'High', 'very-high': 'Very high' };
// 'profile' is not a Log Baseline layer: the selected profile's own layer.
const LAYER_LABELS = { minimum: 'Minimum', recommended: 'Recommended', plus: 'Plus', profile: 'Profile' };
const LAYER_ORDER = { minimum: 0, recommended: 1, plus: 2 };
const RETENTION_DAYS = [90, 180, 365];
const CAVEAT = 'The classification is generic and AI-assisted with partial human review. The context of your environment takes precedence: check it against your own detections, obligations and threat model.';

/** "90.9 %" with at most one decimal; never without the counts next to it (the callers add them). */
const pctText = p => (p == null ? '' : `${Math.round(p * 10) / 10} %`);
/** A table name or "CommonSecurityLog:fortigate". */
const isSourceKey = name => name.includes(':');

window.LspViews = () => ({
  // ------------------------------------------------------------ state
  pending: {},          // connector → { state: 'in-use' | 'not-in-use' | 'clear', note }
  saveState: { busy: false, error: null, message: null, assessing: false },
  recView: { tab: 'security', kind: '', domain: '', priority: '', text: '', showDismissed: false, open: {}, dismissing: null, reason: '', reasonError: null },
  tableView: { text: '', status: '', domain: '', layer: '', rule: '', applicability: '', finding: '', tier: '', volume: '', counted: false, applies: false,
    sort: 'status', dir: 'asc', selected: null, limit: 100, classify: null, classifyError: null, expect: null, expectError: null, mark: null, markError: null },
  sourceView: { text: '', open: {}, groups: { questions: true, 'in-use': true, expected: true, 'not-in-use': true } },
  indexHelp: false,
  coverageMessage: null, // result of "Make main" on the Coverage page
  attackFilter: 'all',
  themeChoice: 'system',

  // ------------------------------------------------------------ shared
  get assessment() { return this.docs.assessment ?? null; },
  get summary() { return this.docs.assessment?.summary ?? null; },
  /** Decisions can be written: a real tenant, an inventory to assess, no job running. */
  get canWrite() { return !this.isReadOnly && !!this.docs.inventory && !this.jobRunning; },
  get writeNote() {
    if (this.isReadOnly) return 'Demo data is read-only: connect your own tenant to record decisions.';
    if (this.jobRunning) return 'A job is running; decisions can be saved when it is done.';
    return null;
  },
  get p1Count() { return this.summary?.recommendations.p1 ?? 0; },
  get questionCount() { return this.summary?.recommendations.questions ?? 0; },
  get attributionLine() { return this.assessment?.baseline.attribution ?? this.baseline?.attribution.line ?? 'Log Baseline by Truls (infernux.no), CC BY 4.0'; },
  /** With a profile: "Profile 'X', adapted from the Log Baseline v0.5.1 by …: 3 tables changed, …" (CC BY 4.0: say it was changed). */
  get profileLine() { return this.assessment?.inputs.profile?.attribution ?? null; },
  /** The Log Baseline's own value of a field, for "changed by the profile" lines. */
  baselineValue(table, field) {
    const t = this.baseline?.tables.find(x => x.tableName === table);
    if (!t) return '—';
    const v = t[field];
    return v == null ? 'none' : field === 'recommendedRetentionDays' ? `${v} days` : field === 'domainId' ? this.domainLabel(v) : String(v);
  },
  profileValue(t, field) {
    const v = t[{ status: 'baselineStatus' }[field] ?? field];
    return v == null ? 'none' : field === 'recommendedRetentionDays' ? `${v} days` : field === 'domainId' ? this.domainLabel(v) : String(v);
  },
  get baselineCaveat() { return this.baseline?.attribution.caveat ?? CAVEAT; },
  get baselineRevision() { return this.assessment?.baseline.revision ?? this.baseline?.info.revision ?? ''; },
  pctText: p => pctText(p),
  /** "10 of 11 · 90.9 %"; with nothing applicable the text says so instead of 0 %. */
  ofText(covered, applicable, percent) {
    if (!applicable) return 'no applicable sources';
    return `${this.fmtInt(covered)} of ${this.fmtInt(applicable)} · ${pctText(percent)}`;
  },
  /**
   * A layer, domain or value-rule figure. When tables have fewer log sources than expected the engine counts them
   * by their share (effective) and the percentage is effective / applicable: say both, so the numbers add up.
   */
  coverageText(x) {
    if (!x.applicable) return 'no applicable sources';
    // The configured tables are part of the covered figure: "incl." so nobody adds them up a second time.
    const configured = x.configured ? ` · incl. ${this.fmtInt(x.configured)} configured, no data` : '';
    if (!x.partialSources) return this.ofText(x.covered, x.applicable, x.percent) + configured;
    return `${this.fmtInt(x.effective)} of ${this.fmtInt(x.applicable)} · ${pctText(x.percent)} (${this.fmtInt(x.covered)} covered, ${x.partialSources} short of log sources)${configured}`;
  },
  statusLook: s => STATUS_LOOK[s] ?? { icon: 'circle', text: s },
  applicabilityLook: s => APPLICABILITY_LOOK[s] ?? { icon: 'circle', text: s },
  byLabel: by => BY_LABELS[by] ?? '',
  kindLook: k => KIND_LOOK[k] ?? { icon: 'circle', text: k },
  findingLabel: f => FINDING_LABELS[f] ?? f,
  tierLabel: t => TIER_LABELS[t] ?? (t ?? '—'),
  volumeLabel: v => VOLUME_LABELS[v] ?? '—',
  layerLabel: l => LAYER_LABELS[l] ?? '—',
  ruleMeaning: r => VALUE_RULES[r] ?? '',
  tierRuleMeaning: r => TIER_RULES[r] ?? '',
  get valueRuleLegend() { return Object.entries(VALUE_RULES).map(([rule, text]) => ({ rule, text })); },
  get tierRuleLegend() { return Object.entries(TIER_RULES).map(([rule, text]) => ({ rule, text })); },
  domainLabel(id) {
    return this.summary?.domains.find(d => d.id === id)?.label ?? this.baseline?.domains.find(d => d.id === id)?.label ?? id;
  },
  /** GB with one decimal (10^9 bytes, as Azure bills). */
  fmtGb: n => (n == null ? '—' : n < 0.05 && n > 0 ? '< 0.1' : (Math.round(n * 10) / 10).toLocaleString('en-US', { minimumFractionDigits: 1 })),
  /** yyyy-mm-dd hh:mm in the browser's time zone; the UTC time goes in the title. */
  fmtLocal(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  },
  fmtUtc: iso => (iso ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : ''),
  retentionText(days) { return days == null ? '—' : `${days} d`; },

  /** Opens the Tables view with filters (chart clicks, tiles, links). */
  openTables(params) { this.go(`#/tables/${new URLSearchParams(params).toString()}`); },

  /** Route parameters of the assessment views: #/tables/status=stale&layer=plus, #/recommendations/tab=cost, #/sources/connector=… */
  applyRouteParams() {
    const params = new URLSearchParams(this.route.param ?? '');
    if (this.route.view === 'tables') {
      const t = this.tableView;
      Object.assign(t, { text: '', status: '', domain: '', layer: '', rule: '', applicability: '', finding: '', tier: '', volume: '', counted: false, applies: false, selected: null, limit: 100 });
      for (const key of ['text', 'status', 'domain', 'layer', 'rule', 'applicability', 'finding', 'tier', 'volume']) if (params.has(key)) t[key] = params.get(key);
      t.counted = params.get('counted') === '1';
      t.applies = params.get('applies') === '1';
      if (params.has('table')) t.selected = params.get('table');
    }
    if (this.route.view === 'recommendations') {
      if (['security', 'cost', 'questions'].includes(params.get('tab'))) this.recView.tab = params.get('tab');
      if (params.has('id')) { this.recView.tab = 'security'; this.recView.open = { [params.get('id')]: true }; this.recView.showDismissed = true; }
    }
    if (this.route.view === 'sources' && params.has('connector')) {
      this.sourceView.text = params.get('connector');
      this.sourceView.open = { [params.get('connector')]: true };
    }
  },

  // ------------------------------------------------------------ theme (Settings → Appearance)
  setTheme(value) {
    this.themeChoice = value;
    LspTheme.set(value);
  },

  // ------------------------------------------------------------ coverage
  get coverageTiles() {
    const s = this.summary;
    if (!s) return [];
    const layerKey = this.assessment.inputs.layer;
    const layer = s.layers[layerKey];
    const c = s.connectors;
    const r = s.recommendations;
    const short = (layer.partialSources ? ` · ${this.fmtInt(layer.covered)} covered, ${layer.partialSources} short of log sources` : '')
      + (layer.configured ? ` · incl. ${this.fmtInt(layer.configured)} configured by you, no data` : '');
    return [
      { key: 'layer', label: layerKey === 'profile' ? `Profile: ${this.assessment.inputs.profile?.name ?? ''}` : `${this.layerLabel(layerKey)} layer`,
        value: layer.applicable ? `${this.fmtInt(layer.partialSources ? layer.effective : layer.covered)} of ${this.fmtInt(layer.applicable)}` : '—',
        sub: layer.applicable ? `${pctText(layer.percent)} of the applicable tables covered${short}${layer.needsConfirmation ? ` · ${layer.needsConfirmation} to confirm` : ''}` : 'no applicable tables',
        icon: 'layers', tone: 'tone-info', href: `#/tables/layer=${layerKey}` },
      { key: 'index', label: 'Coverage index', value: s.index.value == null ? '—' : s.index.value.toFixed(2),
        sub: `${this.fmtInt(s.index.coveredWeight)} of ${this.fmtInt(s.index.applicableWeight)} weight covered`, icon: 'gauge', tone: 'tone-info', help: true },
      { key: 'connectors', label: 'Connectors in use', value: this.fmtInt(c.detected + c.confirmed),
        sub: `${c.detected} detected · ${c.confirmed} confirmed by you · ${c.expected} expected`, icon: 'plug', tone: 'tone-info', href: '#/sources' },
      { key: 'p1', label: 'P1 recommendations', value: this.fmtInt(r.p1), sub: `${r.p2} P2 · ${r.p3} P3${r.dismissed ? ` · ${r.dismissed} dismissed` : ''}`,
        icon: 'list-ordered', tone: r.p1 ? 'tone-crit' : 'tone-neutral', href: '#/recommendations' },
      { key: 'stale', label: 'Stale tables', value: this.fmtInt(s.statusCounts.stale), sub: 'data in the window, none recently',
        icon: 'clock-alert', tone: s.statusCounts.stale ? 'tone-warn' : 'tone-neutral', href: '#/tables/status=stale' },
      { key: 'questions', label: 'Questions open', value: this.fmtInt(r.questions), sub: 'connectors only you can confirm',
        icon: 'message-circle-question-mark', tone: r.questions ? 'tone-info' : 'tone-neutral', href: '#/sources' },
    ];
  },
  layerValues(l) {
    return { active: l.covered - l.stale - (l.configured ?? 0), configured: l.configured ?? 0, stale: l.stale, notCollected: l.notCollected, notMeasured: l.notMeasured,
      needsConfirmation: l.needsConfirmation, notApplicable: l.notApplicable, unknown: l.unknown };
  },
  /** The Log Baseline's layers, the main profile's layer, then each compared profile's layer (assessed as if it were the main one). */
  get layerRows() {
    const s = this.summary;
    if (!s) return [];
    const rows = ['minimum', 'recommended', 'plus', ...(s.layers.profile ? ['profile'] : [])].map(key => {
      const l = s.layers[key];
      const name = key === 'profile' ? this.profileLabel(this.assessment.inputs.profile) : this.layerLabel(key);
      return { key, label: `${name}${key === this.assessment.inputs.layer ? ' (selected)' : ''}`,
        sub: `${this.coverageText(l)} · ${l.total} tables`, short: this.chartText(l), strong: key === this.assessment.inputs.layer,
        values: this.layerValues(l), raw: l };
    });
    for (const p of this.comparedProfiles.filter(x => x.layer))
      rows.push({ key: `compare:${p.id}`, label: `Compared: ${p.name}`, sub: `${this.coverageText(p.layer)} · ${p.layer.total} tables`, short: this.chartText(p.layer),
        strong: false, values: this.layerValues(p.layer), raw: p.layer, compared: p });
    return rows;
  },
  /** The chart's row label, which has little room: "10 of 16 · 62.5 % · incl. 3 configured"; the tooltip has the full text. */
  chartText(x) {
    if (!x.applicable) return 'no applicable sources';
    return `${this.fmtInt(x.partialSources ? x.effective : x.covered)} of ${this.fmtInt(x.applicable)} · ${pctText(x.percent)}`
      + (x.configured ? ` · incl. ${this.fmtInt(x.configured)} configured` : '');
  },
  /** "Profile: Contoso policy": a profile is always shown by its name. */
  profileLabel(p) { return p ? `Profile: ${p.name}` : 'Profile'; },
  /** Every profile the tenant is assessed against (main first), from assessment.profiles. */
  get assessedProfiles() { return this.assessment?.profiles ?? []; },
  get comparedProfiles() { return this.assessedProfiles.filter(p => !p.main); },
  /** Make a compared profile the main one: the previous main profile is compared instead, then assess again. */
  async makeMainProfile(id) {
    const d = this.docs.tenant?.defaults ?? {};
    const compare = [...(d.profile ? [d.profile] : []), ...(d.compareProfiles ?? [])].filter(x => x !== id);
    this.coverageMessage = null;
    try {
      await apiSend('PUT', `/api/tenants/${encodeURIComponent(this.tenant)}/settings`, { defaults: { profile: id, compareProfiles: compare } });
      this.tenants = (await getJson('/api/tenants')) ?? this.tenants;
      await this.loadTenant(this.tenant);
      // Its layer becomes the main profile's layer: keep showing it in Tables.
      if (this.tableView.layer === `compare:${id}`) this.tableView.layer = 'profile';
      if (this.docs.inventory && !this.jobRunning) await this.startJob('assess');
      this.coverageMessage = 'Main profile changed. Assessing again; the figures update when the job is done.';
    } catch (err) {
      this.coverageMessage = `Could not change the main profile: ${err.message}`;
    }
  },
  get domainRows() {
    return (this.summary?.domains ?? []).map(d => ({
      key: d.id, label: d.label, sub: d.applicable ? `${this.coverageText(d)}${d.connectorsWithGaps ? ` · ${d.connectorsWithGaps} with gaps` : ''}` : 'no applicable sources',
      short: this.chartText(d),
      muted: !d.applicable, raw: d,
      values: { active: d.covered - d.stale - (d.configured ?? 0), configured: d.configured ?? 0, stale: d.stale, notCollected: d.notCollected, notMeasured: d.notMeasured },
    }));
  },
  /** Thin meter parts in percent of the row's measured total. */
  meterParts(row) {
    const total = row.covered + row.notCollected + (row.notMeasured ?? 0);
    if (!total) return [];
    const part = (cls, n) => ({ cls, width: `${(n / total) * 100}%`, n });
    return [part('st-active', row.covered - row.stale - (row.configured ?? 0)), part('st-configured', row.configured ?? 0), part('st-stale', row.stale), part('st-missing', row.notCollected), part('st-unmeasured', row.notMeasured ?? 0)].filter(p => p.n > 0);
  },
  attackLook: s => ATTACK_LOOK[s] ?? { cls: '', icon: 'circle', text: s },
  /** Filter buttons with their counts; only states that occur. */
  get attackFilters() {
    const list = this.summary?.attack.components ?? [];
    return [{ key: 'all', text: 'All', n: list.length }]
      .concat(ATTACK_ORDER.map(key => ({ key, text: ATTACK_LOOK[key].text, n: list.filter(c => c.status === key).length })).filter(f => f.n));
  },
  /** Components by ATT&CK data source; within a source, gaps first. The engine decided every state. */
  get attackGroups() {
    const filter = this.attackFilter;
    const list = (this.summary?.attack.components ?? []).filter(c => filter === 'all' || c.status === filter);
    const groups = new Map();
    for (const c of list) {
      if (!groups.has(c.dataSource)) groups.set(c.dataSource, []);
      groups.get(c.dataSource).push(c);
    }
    return [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([source, items]) => ({
      source,
      items: items.sort((a, b) => ATTACK_ORDER.indexOf(a.status) - ATTACK_ORDER.indexOf(b.status) || a.component.localeCompare(b.component)),
    }));
  },
  /** "Process Creation" from "Process: Process Creation". */
  attackName: c => (c.component.includes(':') ? c.component.slice(c.component.indexOf(':') + 1).trim() : c.component),
  /** A reported table links to its detail in Tables; a shared-table source to its table. */
  tableLink(key) {
    const name = key.includes(':') ? key.slice(0, key.indexOf(':')) : key;
    return (this.assessment?.tables ?? []).some(t => t.name === name) ? `#/tables/table=${encodeURIComponent(name)}` : null;
  },
  /** The connector of a table, or of a source inside a shared table ("CommonSecurityLog:fortigate"). */
  connectorOf(key) {
    if (key.includes(':')) return this.baseline?.sharedSources.find(s => `${s.table}:${s.sourceId}` === key)?.connector ?? '';
    return this.baseline?.tables.find(t => t.tableName === key)?.connector ?? '';
  },
  get topRecommendations() { return (this.assessment?.recommendations ?? []).filter(r => !r.dismissed).slice(0, 5); },

  renderCoverageCharts() {
    if (this.route.view !== 'coverage' || !this.assessment) return;
    const layerParts = ['active', 'configured', 'stale', 'notCollected', 'notMeasured', 'needsConfirmation', 'notApplicable', 'unknown'];
    const layers = this.layerRows;
    RHCharts.statusBars(document.getElementById('chart-layers'), layers, layerParts,
      // A compared profile's row opens its own layer tables (profiles[].tables), as assessed with that profile.
      // Status segments count only tables whose connector applies (in use or expected): the list does the same.
      (row, part) => this.openTables({ layer: layers[row].key, ...this.partFilter(part),
        ...(['active', 'configured', 'stale', 'notCollected', 'notMeasured'].includes(part) ? { applies: '1' } : {}) }),
      { ariaLabel: `Layer coverage. ${layers.map(r => `${r.label}: ${r.sub}`).join('. ')}` });
    const domains = this.domainRows;
    RHCharts.statusBars(document.getElementById('chart-domains'), domains, ['active', 'configured', 'stale', 'notCollected', 'notMeasured'],
      (row, part) => this.openTables({ domain: domains[row].key, counted: '1', ...this.partFilter(part) }),
      { ariaLabel: `Domain coverage. ${domains.map(r => `${r.label}: ${r.sub}`).join('. ')}` });
  },
  /** A chart segment as Tables filters. */
  partFilter(part) {
    return {
      active: { status: 'active' }, configured: { status: 'configured' }, stale: { status: 'stale' }, notCollected: { status: 'not-collected' }, notMeasured: { status: 'not-measured' },
      needsConfirmation: { applicability: 'needs-confirmation' }, notApplicable: { status: 'not-applicable' }, unknown: { applicability: 'unknown' },
    }[part] ?? {};
  },

  // ------------------------------------------------------------ recommendations
  get recKinds() { return Object.entries(KIND_LOOK).map(([key, v]) => ({ key, text: v.text })); },
  get recDomains() {
    const ids = new Set((this.assessment?.recommendations ?? []).map(r => r.domainId));
    return (this.summary?.domains ?? []).filter(d => ids.has(d.id));
  },
  get filteredRecs() {
    const v = this.recView;
    const text = v.text.trim().toLowerCase();
    return (this.assessment?.recommendations ?? []).filter(r =>
      (v.showDismissed || !r.dismissed)
      && (!v.kind || r.kind === v.kind) && (!v.domain || r.domainId === v.domain) && (!v.priority || r.priority === v.priority)
      && (!text || r.connector.toLowerCase().includes(text) || r.action.toLowerCase().includes(text) || r.tables.some(t => t.toLowerCase().includes(text))));
  },
  get dismissedCount() { return (this.assessment?.recommendations ?? []).filter(r => r.dismissed).length; },
  toggleRec(id) { this.recView.open = { ...this.recView.open, [id]: !this.recView.open[id] }; },
  startDismiss(rec) {
    this.recView.dismissing = rec.id;
    this.recView.reason = '';
    this.recView.reasonError = null;
    // After the next frame: the field is shown by x-show only then.
    this.$nextTick(() => requestAnimationFrame(() => document.getElementById(`dismiss-${rec.id}`)?.focus()));
  },
  async confirmDismiss(rec) {
    const reason = this.recView.reason.trim();
    if (!reason) { this.recView.reasonError = 'Give a reason: it is kept with the dismissal.'; return; }
    if (reason.length > 500) { this.recView.reasonError = 'At most 500 characters.'; return; }
    const ok = await this.saveApplicability(doc => {
      doc.dismissed = (doc.dismissed ?? []).filter(d => d.id !== rec.id);
      doc.dismissed.push({ id: rec.id, reason, at: isoNow() });
    }, `Dismissed "${rec.connector}: ${this.kindLook(rec.kind).text}".`);
    if (ok) this.recView.dismissing = null;
  },
  restoreRec(rec) {
    return this.saveApplicability(doc => { doc.dismissed = (doc.dismissed ?? []).filter(d => d.id !== rec.id); },
      `Restored "${rec.connector}: ${this.kindLook(rec.kind).text}".`);
  },
  exportRecommendations() {
    downloadCsv(`recommendations-${this.tenant}.csv`,
      ['Priority', 'Score', 'Kind', 'Connector', 'Tables', 'Domain', 'Value rule', 'Layer', 'Action', 'Tier', 'Retention days', 'Factors', 'Dismissed', 'Dismissal reason', 'Id'],
      this.filteredRecs.map(r => [r.priority, r.score, this.kindLook(r.kind).text, r.connector, r.tables.join('; '), this.domainLabel(r.domainId), r.valueRule,
        this.layerLabel(r.layer), r.action, r.tier, r.retentionDays, r.factors.map(f => `${f.label} ${f.points > 0 ? '+' : ''}${f.points}`).join('; '),
        r.dismissed ? 'yes' : '', r.dismissed?.reason ?? '', r.id]));
  },
  exportCost() {
    downloadCsv(`data-lake-candidates-${this.tenant}.csv`,
      ['Table', 'Connector', 'Workspaces', 'Billable GB', 'Tier', 'Recommended tier', 'Tier rule', 'Split suggestions', 'Action'],
      (this.assessment?.costCandidates ?? []).map(c => [c.table, c.connector, c.workspaces.join('; '), c.billableGb, c.tier, c.recommendedTier, c.tierRule, c.splitHints, c.action]));
  },

  // ------------------------------------------------------------ tables
  /** Facet options with counts over all reported tables (not the filtered ones, so a choice never hides the others). */
  facet(key) {
    const tables = this.tableRows;
    const count = fn => tables.filter(fn).length;
    switch (key) {
      case 'status': return STATUS_ORDER.map(s => ({ value: s, text: STATUS_LOOK[s].text, n: count(t => t.status === s) })).filter(o => o.n);
      case 'domain': return (this.summary?.domains ?? []).map(d => ({ value: d.id, text: d.label, n: count(t => t.domainId === d.id) })).filter(o => o.n);
      case 'layer': {
        // Always over the main assessment's tables, plus each compared profile's own layer tables.
        const main = this.assessment?.tables ?? [];
        const inMain = fn => main.filter(fn).length;
        return ['minimum', 'recommended', 'plus'].map(l => ({ value: l, text: `${LAYER_LABELS[l]} layer`, n: inMain(t => t.layer && LAYER_ORDER[t.layer] <= LAYER_ORDER[l]) }))
          .concat(this.assessment?.inputs.profile ? [{ value: 'profile', text: `${this.profileLabel(this.assessment.inputs.profile)} layer`, n: inMain(t => t.inProfileLayer) }] : [])
          // Every compared profile with a layer; an assessment made before the rows were kept lists none (the banner says so).
          .concat(this.comparedProfiles.filter(p => p.layerTables > 0).map(p => ({ value: `compare:${p.id}`, text: `Compared: ${p.name} layer`, n: p.tables?.length ?? 0 })));
      }
      case 'rule': return Object.keys(VALUE_RULES).map(r => ({ value: r, text: r, n: count(t => t.valueRule === r) })).filter(o => o.n);
      case 'applicability': return Object.keys(APPLICABILITY_LOOK).map(a => ({ value: a, text: APPLICABILITY_LOOK[a].text, n: count(t => t.applicability === a) })).filter(o => o.n);
      case 'finding': return Object.keys(FINDING_LABELS).map(f => ({ value: f, text: FINDING_LABELS[f], n: count(t => t.findings.includes(f)) })).filter(o => o.n);
      case 'tier': return Object.keys(TIER_LABELS).map(x => ({ value: x, text: TIER_LABELS[x], n: count(t => t.tier === x) })).filter(o => o.n);
      case 'volume': return Object.keys(VOLUME_LABELS).map(x => ({ value: x, text: VOLUME_LABELS[x], n: count(t => t.volumeClass === x) })).filter(o => o.n);
      default: return [];
    }
  },
  /** Counted in coverage: what the domain and value-rule figures count (lsp-assessment §5). */
  isCounted: t => t.classification === 'primary' && !t.baselineStatus && ['in-use', 'expected'].includes(t.applicability)
    && !(t.platform && !['active', 'stale', 'configured'].includes(t.status)),
  /** What a layer's status figures count: a table of a connector in use or expected, not a platform table without data (Coverage.LayerOf). */
  applies: t => ['in-use', 'expected'].includes(t.applicability) && !(t.platform && !['active', 'stale', 'configured'].includes(t.status)),
  get filteredTables() {
    const v = this.tableView;
    const text = v.text.trim().toLowerCase();
    const keywords = this.connectorKeywords;
    const compared = !!this.tableProfile;
    const rows = this.tableRows.filter(t =>
      (!v.status || t.status === v.status) && (!v.domain || t.domainId === v.domain)
      && (!v.layer || compared || (v.layer === 'profile' ? t.inProfileLayer : t.layer && LAYER_ORDER[t.layer] <= LAYER_ORDER[v.layer])) && (!v.rule || t.valueRule === v.rule)
      && (!v.applicability || t.applicability === v.applicability) && (!v.finding || t.findings.includes(v.finding))
      && (!v.tier || t.tier === v.tier) && (!v.volume || t.volumeClass === v.volume) && (!v.counted || this.isCounted(t)) && (!v.applies || this.applies(t))
      && (!text || t.name.toLowerCase().includes(text) || t.connector.toLowerCase().includes(text)
          || (keywords.get(t.connector) ?? []).some(k => k.includes(text))));
    const dir = v.dir === 'desc' ? -1 : 1;
    const key = {
      name: t => t.name.toLowerCase(), connector: t => t.connector.toLowerCase(), domain: t => this.domainLabel(t.domainId),
      layer: t => LAYER_ORDER[t.layer] ?? 9, rule: t => t.valueRule ?? 'C99', status: t => STATUS_ATTENTION.indexOf(t.status),
      tier: t => t.tier ?? '~', retention: t => t.effectiveRetentionDays ?? -1, gb: t => t.billableGb ?? -1, last: t => t.lastSeen ?? '',
    }[v.sort] ?? (t => t.name);
    return rows.sort((a, b) => {
      const x = key(a), y = key(b);
      return (x < y ? -1 : x > y ? 1 : 0) * dir || a.name.localeCompare(b.name);
    });
  },
  get filtersActive() {
    const v = this.tableView;
    return !!(v.text || v.status || v.domain || v.layer || v.rule || v.applicability || v.finding || v.tier || v.volume || v.counted || v.applies);
  },
  clearTableFilters() {
    Object.assign(this.tableView, { text: '', status: '', domain: '', layer: '', rule: '', applicability: '', finding: '', tier: '', volume: '', counted: false, applies: false, limit: 100 });
  },
  sortTables(key) {
    const v = this.tableView;
    v.dir = v.sort === key && v.dir === 'asc' ? 'desc' : 'asc';
    v.sort = key;
  },
  ariaSort(key) { return this.tableView.sort === key ? (this.tableView.dir === 'asc' ? 'ascending' : 'descending') : 'none'; },
  get selectedTable() {
    const name = this.tableView.selected;
    return name ? this.tableRows.find(t => t.name === name) ?? null : null;
  },
  /** The compared profile whose layer the Tables view shows (layer=compare:<id>), else null. */
  get tableProfile() {
    const layer = this.tableView.layer ?? '';
    return layer.startsWith('compare:') ? this.comparedProfiles.find(p => `compare:${p.id}` === layer) ?? null : null;
  },
  /** The rows of the Tables view: a compared profile's layer tables as assessed with it, else the assessment's tables. */
  get tableRows() { return this.tableProfile ? this.tableProfile.tables ?? [] : this.assessment?.tables ?? []; },
  /** Assess again from the Tables view (a compared profile's rows are missing from an older assessment). */
  async assessAgain() {
    if (!this.docs.inventory || this.jobRunning) return;
    await this.startJob('assess');
  },
  /** The profile the rows on screen were assessed with: a compared one, else the main one (null without a profile). */
  get rowProfile() { return this.tableProfile ?? this.assessment?.inputs.profile ?? null; },
  selectTable(name) {
    this.tableView.selected = this.tableView.selected === name ? null : name;
    this.tableView.classify = null;
    this.tableView.expect = null;
    this.tableView.mark = null;
  },
  /** The baseline's record (from /api/baseline), or the custom classification for an overridden table. */
  baselineRecord(name) {
    const custom = (this.docs.applicability?.customClassifications ?? []).find(c => c.tableName.toLowerCase() === name.toLowerCase());
    if (custom) return { ...custom, custom: true };
    return this.baseline?.tables.find(t => t.tableName === name) ?? null;
  },
  sourcesOf(record) { return (record?.sourceIds ?? []).map(id => this.baseline?.sources.find(s => s.id === id) ?? { id, title: id, url: null }); },
  inventoryEntries(name) { return (this.docs.inventory?.tables ?? []).filter(t => t.name === name); },
  relatedRecs(name) { return (this.assessment?.recommendations ?? []).filter(r => r.tables.includes(name)); },
  sharedSourcesOf(table) {
    return (this.assessment?.sharedSources ?? []).filter(s => s.table === table)
      .sort((a, b) => (b.rows ?? -1) - (a.rows ?? -1) || a.displayName.localeCompare(b.displayName));
  },
  unmatchedOf(table) { return (this.assessment?.unmatched ?? []).filter(u => u.table === table); },
  isShared: name => name === 'CommonSecurityLog' || name === 'Syslog',

  // ---- expected log sources (applicability.json expectedSources; the engine compares and scores)
  savedExpectation(key) { return this.docs.applicability?.expectedSources?.[key] ?? null; },
  sourceCountText(c) {
    if (c.seen == null) return c.reason ?? 'not counted';
    const summed = c.workspaces > 1 ? ` · summed over ${c.workspaces} workspaces` : '';
    return c.days === c.recentDays
      ? `${this.fmtInt(c.seen)} in the last ${c.days} days${summed}`
      : `${this.fmtInt(c.recent)} in the last ${c.recentDays} days · ${this.fmtInt(c.seen)} in ${c.days} days${summed}`;
  },
  /** One line on how the counted sources compare with the expected number. */
  expectationText(sources) {
    const e = sources?.expected;
    if (!e) return '';
    const label = sources.counts.find(c => c.dimension === e.dimension)?.label ?? e.dimension;
    switch (e.state) {
      case 'partial': return `${this.fmtInt(e.reporting)} of ${this.fmtInt(e.count)} expected ${label} sent data in the last ${e.days} days: the table counts as ${pctText(e.share * 100)} covered.`;
      case 'complete': return `All ${this.fmtInt(e.count)} expected ${label} sent data in the last ${e.days} days.`;
      case 'more-than-expected': return `${this.fmtInt(e.reporting)} ${label} sent data in the last ${e.days} days, more than the ${this.fmtInt(e.count)} you expect: full coverage; check the expected number.`;
      case 'not-measured': return `${this.fmtInt(e.count)} ${label} expected, but they were not counted: the table keeps full coverage (never a gap without a count).`;
      default: return `${this.fmtInt(e.count)} ${label} expected; the table receives no data, so the usual collect recommendation applies.`;
    }
  },
  expectationTone(sources) { return sources?.expected?.state === 'partial' ? 'is-warn' : 'is-info'; },
  /** Opens the form for a table name or a shared-table source key ("CommonSecurityLog:fortigate"). */
  startExpect(key, sources, title = key) {
    const saved = this.savedExpectation(key);
    const first = sources.counts[0];
    this.tableView.expectError = null;
    this.tableView.expect = {
      key, title, dimension: saved?.dimension ?? first?.dimension, count: saved?.count ?? (first?.recent || ''), note: saved?.note ?? '',
      options: sources.counts.map(c => ({ id: c.dimension, label: c.label, description: c.description, counted: this.sourceCountText(c) })),
    };
    this.$nextTick(() => requestAnimationFrame(() => document.getElementById('expect-count')?.focus()));
  },
  get expectOption() {
    const f = this.tableView.expect;
    return f?.options.find(o => o.id === f.dimension) ?? f?.options[0] ?? null;
  },
  async submitExpect() {
    const f = this.tableView.expect;
    if (!f) return;
    const count = Number(f.count);
    if (!Number.isInteger(count) || count < 1 || count > 1000000) { this.tableView.expectError = 'Give a whole number from 1 to 1000000.'; return; }
    const note = String(f.note ?? '').trim().slice(0, 500);
    const ok = await this.saveApplicability(doc => {
      doc.expectedSources ??= {};
      doc.expectedSources[f.key] = { dimension: f.dimension, count, ...(note ? { note } : {}), decidedAt: isoNow() };
    }, `Expecting ${count} ${this.expectOption?.label ?? f.dimension} for ${f.title}.`);
    if (ok) this.tableView.expect = null;
    else this.tableView.expectError = this.saveState.error;
  },
  removeExpectation(key, title = key) {
    if (this.tableView.expect?.key === key) this.tableView.expect = null;
    return this.saveApplicability(doc => { if (doc.expectedSources) delete doc.expectedSources[key]; }, `Removed the expected number for ${title}.`);
  },
  // ---- "ingestion is configured" marks (applicability.json configuredTables; the engine decides the status)
  savedMark(key) { return this.docs.applicability?.configuredTables?.[key] ?? null; },
  /** Opens the form for a table name or a shared-table source key ("CommonSecurityLog:fortigate"). */
  startMark(key, title = key) {
    this.tableView.markError = null;
    this.tableView.mark = { key, title, note: this.savedMark(key)?.note ?? '' };
    this.$nextTick(() => requestAnimationFrame(() => document.getElementById('mark-note')?.focus()));
  },
  async submitMark() {
    const f = this.tableView.mark;
    if (!f) return;
    const note = String(f.note ?? '').trim().slice(0, 500);
    const ok = await this.saveApplicability(doc => {
      doc.configuredTables ??= {};
      doc.configuredTables[f.key] = { ...(note ? { note } : {}), decidedAt: isoNow() };
    }, `Marked ${f.title} as configured for ingestion.`);
    if (ok) this.tableView.mark = null;
    else this.tableView.markError = this.saveState.error;
  },
  removeMark(key, title = key) {
    if (this.tableView.mark?.key === key) this.tableView.mark = null;
    return this.saveApplicability(doc => { if (doc.configuredTables) delete doc.configuredTables[key]; }, `Removed the configured mark of ${title}.`);
  },
  /** What the mark does for this status, in one sentence. */
  markText(status) {
    switch (status) {
      case 'configured': return 'No data in the window, but you marked ingestion as configured: it counts as covered and is shown apart from tables with data.';
      case 'active': return 'You marked ingestion as configured. The table receives data, so the mark only keeps it from showing as stale when it goes quiet.';
      case 'not-applicable': return 'You marked ingestion as configured, but its connector is marked not in use: the connector decision wins.';
      default: return 'You marked ingestion as configured.';
    }
  },
  exportTables() {
    downloadCsv(`tables-${this.tenant}.csv`,
      ['Table', 'Connector', 'Domain', 'Layer', 'Classification', 'Value rule', 'Tier rule', 'Applicability', 'Status', 'Status reason', 'Marked configured', 'Tier', 'Recommended tier',
        'Retention days', 'Recommended retention days', 'Baseline volume', 'Baseline volume driver', 'Billable GB', 'Rows', 'Last data (UTC)', 'Workspaces', 'Findings',
        'Log sources counted', 'Log sources expected', 'Log sources sending', 'Log source share'],
      this.filteredTables.map(t => [t.name, t.connector, this.domainLabel(t.domainId), t.layer, t.classification, t.valueRule, t.tierRule, t.applicability,
        t.status, t.statusReason, t.markedConfigured ? 'yes' : '', t.tier, t.recommendedTier, t.effectiveRetentionDays, t.recommendedRetentionDays, t.volumeClass, t.volumeDriver, t.billableGb, t.rows, t.lastSeen,
        t.workspaces.join('; '), t.findings.join('; '),
        (t.sources?.counts ?? []).map(c => `${c.label}: ${c.seen == null ? 'not counted' : `${c.recent} in ${c.recentDays} days, ${c.seen} in ${c.days} days`}`).join('; '),
        t.sources?.expected?.count, t.sources?.expected?.reporting, t.sources?.expected?.share]));
  },

  // ---- classify an unclassified table (writes a Log Horizon-compatible custom classification)
  get classifyCategories() {
    return [...new Set((this.baseline?.tables ?? []).map(t => t.category))].sort();
  },
  get knownConnectors() { return (this.assessment?.connectors ?? []).map(c => c.name); },
  startClassify(row, existing = null) {
    const c = existing ?? {};
    this.tableView.classifyError = null;
    this.tableView.classify = {
      tableName: row.name, connector: c.connector ?? '', classification: c.classification ?? 'primary', valueRule: c.valueRule ?? 'C6',
      category: c.category ?? 'Application Logs', description: c.description ?? '', recommendedTier: c.recommendedTier ?? 'analytics',
      tierRule: c.tierRule ?? '', recommendedRetentionDays: c.recommendedRetentionDays ?? 180, keywords: (c.keywords ?? []).join(', '),
      volumeClass: c.volumeClass ?? '', volumeDriver: c.volumeDriver ?? null,
    };
    this.$nextTick(() => requestAnimationFrame(() => {
      document.getElementById('classify-form')?.scrollIntoView({ block: 'nearest' });
      document.getElementById('classify-connector')?.focus({ preventScroll: true });
    }));
  },
  get classifyRules() {
    const f = this.tableView.classify;
    return f?.classification === 'secondary' ? ['C9'] : ['C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8'];
  },
  async submitClassify() {
    const f = this.tableView.classify;
    if (!f) return;
    if (f.classification === 'secondary') f.valueRule = 'C9';
    else if (f.valueRule === 'C9') f.valueRule = 'C6';
    if (!f.connector.trim() || !f.description.trim()) { this.tableView.classifyError = 'Connector and description are required.'; return; }
    const record = {
      tableName: f.tableName, connector: f.connector.trim(), classification: f.classification, valueRule: f.valueRule, category: f.category,
      description: f.description.trim(), keywords: f.keywords.split(',').map(k => k.trim()).filter(Boolean), mitreSources: [],
      recommendedTier: f.recommendedTier, ...(f.tierRule ? { tierRule: f.tierRule } : {}), isFree: false,
      recommendedRetentionDays: Number(f.recommendedRetentionDays),
      ...(f.volumeClass ? { volumeClass: f.volumeClass } : {}), ...(f.volumeDriver ? { volumeDriver: f.volumeDriver } : {}),
    };
    const ok = await this.saveApplicability(doc => {
      doc.customClassifications = (doc.customClassifications ?? []).filter(c => c.tableName.toLowerCase() !== f.tableName.toLowerCase());
      doc.customClassifications.push(record);
    }, `Classified ${f.tableName}.`);
    if (ok) this.tableView.classify = null;
    else this.tableView.classifyError = this.saveState.error;
  },
  removeClassification(name) {
    return this.saveApplicability(doc => {
      doc.customClassifications = (doc.customClassifications ?? []).filter(c => c.tableName.toLowerCase() !== name.toLowerCase());
    }, `Removed your classification of ${name}.`);
  },

  // ------------------------------------------------------------ sources (applicability decisions, Save pattern)
  /** Connector → keywords from /api/baseline (search). */
  get connectorKeywords() { return new Map((this.baseline?.connectors ?? []).map(c => [c.name, c.keywords])); },
  savedDecision(name) { return this.docs.applicability?.connectors?.[name] ?? null; },
  decisionOf(name) { return this.pending[name]?.state ?? this.savedDecision(name)?.state ?? 'clear'; },
  noteOf(name) { return this.pending[name]?.note ?? this.savedDecision(name)?.note ?? ''; },
  isPending(name) { return !!this.pending[name]; },
  get pendingCount() { return Object.keys(this.pending).length; },
  /** Records a decision in the pending set; identical to the saved one = no change. */
  decide(name, state, note = this.noteOf(name)) {
    const saved = this.savedDecision(name);
    const next = { ...this.pending };
    const normalizedNote = state === 'clear' ? '' : note;
    if (state === (saved?.state ?? 'clear') && normalizedNote === (saved?.note ?? '')) delete next[name];
    else next[name] = { state, note: normalizedNote };
    this.pending = next;
  },
  setNote(name, note) { this.decide(name, this.decisionOf(name), note.slice(0, 500)); },
  discardPending() { this.pending = {}; },
  async savePending() {
    const changes = Object.entries(this.pending);
    if (!changes.length) return;
    const ok = await this.saveApplicability(doc => {
      doc.connectors ??= {};
      for (const [name, p] of changes) {
        if (p.state === 'clear') delete doc.connectors[name];
        else doc.connectors[name] = { state: p.state, ...(p.note ? { note: p.note } : {}), decidedAt: isoNow() };
      }
    }, `Saved ${changes.length} decision${changes.length === 1 ? '' : 's'}.`);
    if (ok) this.pending = {};
  },
  /** Questions, in use, expected, unknown (by domain), not in use; filtered by name and baseline keywords. */
  get connectorGroups() {
    const a = this.assessment;
    if (!a) return [];
    const text = this.sourceView.text.trim().toLowerCase();
    const keywords = this.connectorKeywords;
    const asked = new Map(a.questions.map(q => [q.connector, q]));
    const match = c => !text || c.name.toLowerCase().includes(text) || (keywords.get(c.name) ?? []).some(k => k.includes(text));
    const all = a.connectors.filter(match);
    const isQuestion = c => c.applicability === 'needs-confirmation' || (asked.has(c.name) && c.applicability === 'unknown' && !this.savedDecision(c.name));
    const unknown = all.filter(c => c.applicability === 'unknown' && !isQuestion(c));
    const byDomain = new Map();
    for (const c of unknown) {
      const d = c.domainIds[0] ?? 'other';
      if (!byDomain.has(d)) byDomain.set(d, []);
      byDomain.get(d).push(c);
    }
    return [
      { key: 'questions', title: 'Questions', sub: 'Connectors that apply only if you run them: confirm or exclude them to sharpen coverage.', items: all.filter(isQuestion) },
      { key: 'in-use', title: 'In use', sub: 'Detected from data, or confirmed by you. Their missing tables count as gaps.', items: all.filter(c => c.applicability === 'in-use') },
      { key: 'expected', title: 'Expected', sub: 'Microsoft connectors in the selected baseline layer, assumed to apply to every tenant.', items: all.filter(c => c.applicability === 'expected') },
      { key: 'unknown', title: 'Unknown', sub: 'No data and no decision: listed for review, not counted in coverage.', items: unknown,
        domains: [...byDomain.entries()].map(([id, items]) => ({ id, label: id === 'other' ? 'Other' : this.domainLabel(id), items }))
          .sort((x, y) => x.label.localeCompare(y.label)) },
      { key: 'not-in-use', title: 'Not in use', sub: 'Excluded by you: not counted in coverage and recommendations.', items: all.filter(c => c.applicability === 'not-in-use') },
    ];
  },
  questionFor(name) { return this.assessment?.questions.find(q => q.connector === name) ?? null; },
  toggleConnector(name) { this.sourceView.open = { ...this.sourceView.open, [name]: !this.sourceView.open[name] }; },
  toggleGroup(key) { this.sourceView.groups = { ...this.sourceView.groups, [key]: !this.sourceView.groups[key] }; },
  /** The connector's tables with their status; for connectors outside the assessment's tables, the baseline catalog's. */
  connectorTables(name) {
    const a = this.assessment;
    const tables = (a?.tables ?? []).filter(t => t.connector === name).map(t => ({ name: t.name, status: t.status, layer: t.layer, valueRule: t.valueRule, lastSeen: t.lastSeen }));
    const sources = (a?.sharedSources ?? []).filter(s => s.connector === name)
      .map(s => ({ name: `${s.displayName} (${s.table})`, status: s.status, layer: null, valueRule: s.valueRule, lastSeen: s.lastSeen }));
    if (tables.length || sources.length) return [...tables, ...sources];
    return (this.baseline?.tables ?? []).filter(t => t.connector === name && !t.status)
      .map(t => ({ name: t.tableName, status: null, layer: t.inLayer, valueRule: t.valueRule, lastSeen: null }));
  },
  statusLine(c) {
    const t = c.tables;
    return [t.active && `${t.active} active`, t.configured && `${t.configured} configured, no data`, t.stale && `${t.stale} stale`, t['not-collected'] && `${t['not-collected']} not collected`,
      t['not-measured'] && `${t['not-measured']} not measured`, t['not-applicable'] && `${t['not-applicable']} not applicable`]
      .filter(Boolean).join(' · ') || `${c.catalogTables} table${c.catalogTables === 1 ? '' : 's'} in the baseline`;
  },
  exportSources() {
    downloadCsv(`sources-${this.tenant}.csv`, ['Connector', 'Applicability', 'Set by', 'Reason', 'Note', 'Domains', 'Layer', 'Active', 'Configured, no data', 'Stale', 'Not collected', 'Not measured', 'Catalog tables'],
      (this.assessment?.connectors ?? []).map(c => [c.name, c.applicability, c.by, c.reason, c.note, c.domainIds.join('; '), c.layer,
        c.tables.active, c.tables.configured ?? 0, c.tables.stale, c.tables['not-collected'], c.tables['not-measured'], c.catalogTables]));
  },

  // ------------------------------------------------------------ baseline view
  /** Tables per layer, each layer listing only what it adds to the one before (cumulative layers). */
  get layerContents() {
    const b = this.baseline;
    if (!b) return [];
    const seen = new Set();
    return ['minimum', 'recommended', 'plus'].map(key => {
      const added = b.layers[key].filter(n => !seen.has(n));
      added.forEach(n => seen.add(n));
      return { key, label: LAYER_LABELS[key], total: b.layers[key].length,
        tables: added.map(n => b.tables.find(t => t.tableName === n) ?? { tableName: n, connector: '—' })
          .sort((x, y) => x.connector.localeCompare(y.connector) || x.tableName.localeCompare(y.tableName)) };
    });
  },

  // ------------------------------------------------------------ writing applicability.json
  /**
   * Applies one change to the saved applicability document, PUTs it (the server validates it against the
   * baseline) and starts an assess job; the views reload when the job finishes.
   */
  async saveApplicability(mutate, done) {
    if (!this.canWrite) { this.saveState = { busy: false, error: this.writeNote, message: null, assessing: false }; return false; }
    this.saveState = { busy: true, error: null, message: null, assessing: false };
    const doc = JSON.parse(JSON.stringify(this.docs.applicability
      ?? { schemaVersion: 1, alias: this.tenant, updatedAt: isoNow(), connectors: {}, customClassifications: [], dismissed: [], expectedSources: {} }));
    mutate(doc);
    doc.updatedAt = isoNow();
    try {
      await apiSend('PUT', `/api/tenants/${encodeURIComponent(this.tenant)}/applicability`, doc);
      this.docs.applicability = doc;
      this.saveState = { busy: false, error: null, message: `${done} Assessing again…`, assessing: true };
      await this.startJob('assess');
      return true;
    } catch (err) {
      this.saveState = { busy: false, error: err.message, message: null, assessing: false };
      return false;
    }
  },
});

/** CSV download (UTF-8 with BOM, so Excel shows non-ASCII names). Cells go through csvCell (formula guard). */
function downloadCsv(filename, header, rows) {
  const text = [header, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n');
  const url = URL.createObjectURL(new Blob(['﻿', text], { type: 'text/csv;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
