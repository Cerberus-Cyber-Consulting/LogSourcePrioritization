/* Log Source Prioritization: MITRE ATT&CK view (#/attack). Theoretical technique coverage from the data
 * components the tenant's applicable sources provide, for all domains or one Log Baseline domain at a time.
 * The engine decided every state per scope (assessment.techniques.scopes); names, tactics and analytics
 * come from the vendored extract (GET /api/attack, © The MITRE Corporation). This file only filters,
 * groups and renders. Route parameters: #/attack/scope=endpoint&outOfScope=1&platform=Windows&technique=T1059
 */
'use strict';

// Cell and chip looks. Never colour alone: every state has its icon and words.
const TECHNIQUE_LOOK = {
  covered: { cls: 'is-covered', icon: 'circle-check', text: 'Covered in theory' },
  partial: { cls: 'is-partial', icon: 'circle-dashed', text: 'Partial' },
  'not-covered': { cls: 'is-not-covered', icon: 'circle-off', text: 'Not covered' },
  'out-of-scope': { cls: 'is-out-of-scope', icon: 'circle-slash', text: 'Out of scope' },
  'no-data-components': { cls: 'is-no-data', icon: 'circle-minus', text: 'No analytics in ATT&CK' },
};
const COMPONENT_LOOK = {
  covered: { cls: 'is-active', icon: 'circle-check', text: 'covered' },
  'not-covered': { cls: 'is-not-collected', icon: 'circle-off', text: 'not collected' },
  'not-measured': { cls: 'is-not-measured', icon: 'circle-question-mark', text: 'not measured' },
  'not-applicable': { cls: 'is-not-applicable', icon: 'circle-minus', text: 'no applicable source' },
  'in-other-domain': { cls: 'is-not-applicable', icon: 'arrow-right-left', text: 'only in another domain' },
  'not-in-baseline': { cls: 'is-not-in-use', icon: 'circle-dashed', text: 'no Log Baseline table' },
};

window.LspAttack = () => ({
  attackData: null,
  attackError: null,
  attackView: { scope: 'all', outOfScope: false, platform: '', text: '', selected: null },

  async loadAttack() {
    if (this.attackData) return;
    try {
      const { data, problem } = await getJsonOrProblem('/api/attack');
      this.attackData = data;
      this.attackError = problem;
    } catch (err) {
      this.attackError = err.message;
    }
  },
  async enterAttack() {
    await this.loadAttack();
    const params = new URLSearchParams(this.route.param ?? '');
    const v = this.attackView;
    if (params.has('scope')) v.scope = params.get('scope');
    if (params.has('outOfScope')) v.outOfScope = params.get('outOfScope') === '1';
    if (params.has('platform')) v.platform = params.get('platform');
    if (params.has('technique')) v.selected = params.get('technique');
  },

  get attack() { return this.assessment?.techniques ?? null; },
  /** The selected scope: all applicable tables, or one domain's. */
  get attackScope() {
    const scopes = this.attack?.scopes ?? [];
    return scopes.find(s => s.id === this.attackView.scope) ?? scopes[0] ?? null;
  },
  get attackIsDomain() { return (this.attackScope?.id ?? 'all') !== 'all'; },
  /**
   * Part of the matrix keys: a new tenant, assessment or scope builds the cells anew. Alpine reused cells
   * by technique id and kept the previous state's class (a partial cell stayed green after a scope switch).
   */
  get attackRenderKey() { return `${this.tenant}|${this.assessment?.assessedAt ?? ''}|${this.attackScope?.id ?? ''}`; },
  /** Domain buttons with their counts; domains without techniques in scope come last, muted. */
  get attackScopes() {
    return (this.attack?.scopes ?? []).map(s => ({ id: s.id, label: s.label, covered: s.techniques.covered, applicable: s.techniques.applicable }));
  },
  selectScope(id) {
    this.attackView.scope = id;
    this.attackView.selected = null;
  },
  /** id → record of the extract (name, tactics, platforms, parent, analytics). */
  get attackRecords() { return new Map((this.attackData?.techniques ?? []).map(t => [t.id, t])); },
  /** id → state in the selected scope. */
  get attackStates() {
    const s = this.attackScope;
    const map = new Map();
    if (!s) return map;
    for (const id of s.covered) map.set(id, 'covered');
    for (const id of s.partial) map.set(id, 'partial');
    for (const id of s.notCovered) map.set(id, 'not-covered');
    return map;
  },
  techniqueState(id) {
    return this.attackStates.get(id)
      ?? ((this.attackRecords.get(id)?.analytics.length ?? 0) === 0 ? 'no-data-components' : 'out-of-scope');
  },
  techniqueLook(id) { return TECHNIQUE_LOOK[this.techniqueState(id)]; },
  inScope(id) { return this.attackStates.has(id); },
  /**
   * A component's state in the selected scope. A domain lists only what its own tables provide; for the
   * rest the all-domains state says why: provided by another domain, no applicable source at all, or no
   * Log Baseline table maps to it.
   */
  componentStatus(name) {
    const c = this.attackScope?.components.find(x => x.name === name);
    if (c) return c.status;
    if (!this.attackIsDomain) return 'not-in-baseline';
    const all = this.attack?.scopes[0]?.components.find(x => x.name === name);
    if (!all || all.status === 'not-in-baseline') return 'not-in-baseline';
    return ['covered', 'not-covered', 'not-measured'].includes(all.status) ? 'in-other-domain' : 'not-applicable';
  },
  /** "Endpoint: SecurityEvent (not collected: DeviceProcessEvents)" for each other domain that provides the component. */
  otherDomains(name) {
    const current = this.attackScope?.id;
    return (this.attack?.scopes ?? [])
      .filter(s => s.id !== 'all' && s.id !== current)
      .map(s => ({ label: s.label, c: s.components.find(x => x.name === name) }))
      .filter(x => x.c && ['covered', 'not-covered', 'not-measured'].includes(x.c.status))
      .map(x => {
        const parts = [];
        if (x.c.coveredBy.length) parts.push(x.c.coveredBy.join(', '));
        if (x.c.missing.length) parts.push(`not collected: ${x.c.missing.join(', ')}`);
        if (x.c.notMeasured.length) parts.push(`not measured: ${x.c.notMeasured.join(', ')}`);
        return `${x.label}: ${parts.join('; ')}`;
      });
  },
  componentLook: s => COMPONENT_LOOK[s] ?? COMPONENT_LOOK['not-in-baseline'],
  techniqueUrl: id => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`,
  get attackPlatforms() {
    return [...new Set((this.attackData?.techniques ?? []).flatMap(t => t.platforms))].sort((a, b) => a.localeCompare(b));
  },

  /** Headline tiles: counts first, the percentage next to them. */
  get attackTiles() {
    const s = this.attackScope;
    if (!s) return [];
    const t = s.techniques, sub = s.subTechniques;
    const gap = t.applicable - t.covered;
    const where = this.attackIsDomain ? `${s.label} sources` : 'your sources';
    const provided = s.components.filter(c => ['covered', 'not-covered', 'not-measured'].includes(c.status));
    return [
      { key: 'covered', label: 'Covered in theory', value: t.applicable ? `${this.fmtInt(t.covered)} of ${this.fmtInt(t.applicable)}` : '—',
        sub: t.applicable ? `${this.pctText((100 * t.covered) / t.applicable)} of the techniques in scope` : `no technique in scope for ${where}`, icon: 'layout-grid', tone: 'tone-info' },
      { key: 'gap', label: 'Not covered yet', value: this.fmtInt(gap),
        sub: `${t.partial} partial · all within reach once the applicable tables that are not collected are`, icon: 'circle-plus', tone: gap ? 'tone-warn' : 'tone-neutral' },
      { key: 'out', label: 'Out of scope', value: this.fmtInt(t.outOfScope),
        sub: `need data none of ${where} provide · ${t.noAnalytics} without analytics in ATT&CK`, icon: 'circle-slash', tone: 'tone-neutral' },
      { key: 'subs', label: 'Sub-techniques', value: sub.applicable ? `${this.fmtInt(sub.covered)} of ${this.fmtInt(sub.applicable)}` : '—',
        sub: sub.applicable ? `${this.pctText((100 * sub.covered) / sub.applicable)} covered in theory · ${sub.partial} partial` : 'none in scope', icon: 'list-tree', tone: 'tone-info' },
      { key: 'components', label: 'ATT&CK data components', value: `${provided.filter(c => c.status === 'covered').length} of ${provided.length}`,
        sub: `covered, of those ${where} provide`, icon: 'database', tone: 'tone-neutral' },
    ];
  },

  /** Matrix columns: tactics in ATT&CK's order, parent techniques by name; out of scope only when asked. */
  get attackColumns() {
    const s = this.attackScope;
    if (!this.attackData || !s) return [];
    const v = this.attackView;
    const text = v.text.trim().toLowerCase();
    const subsOf = new Map();
    for (const t of this.attackData.techniques) if (t.parent) subsOf.set(t.parent, [...(subsOf.get(t.parent) ?? []), t]);
    const counts = new Map(s.tactics.map(t => [t.shortName, t]));
    return this.attackData.tactics.map(tactic => {
      const cells = this.attackData.techniques
        .filter(t => !t.parent && t.tactics.includes(tactic.shortName))
        .filter(t => v.outOfScope || this.inScope(t.id))
        .filter(t => !v.platform || t.platforms.includes(v.platform))
        .filter(t => !text || t.id.toLowerCase().includes(text) || t.name.toLowerCase().includes(text)
          || (subsOf.get(t.id) ?? []).some(x => x.name.toLowerCase().includes(text) || x.id.toLowerCase().includes(text)))
        .sort((a, b) => a.name.localeCompare(b.name))
        .map(t => {
          const subs = (subsOf.get(t.id) ?? []).filter(x => this.inScope(x.id));
          return { id: t.id, name: t.name, state: this.techniqueState(t.id), look: this.techniqueLook(t.id), subs: subs.length, subsCovered: subs.filter(x => this.techniqueState(x.id) === 'covered').length };
        });
      const c = counts.get(tactic.shortName) ?? { covered: 0, applicable: 0, partial: 0 };
      return { ...tactic, cells, covered: c.covered, applicable: c.applicable, partial: c.partial };
    }).filter(col => col.cells.length || col.applicable);
  },

  // ------------------------------------------------------------ PNG export
  attackPngBusy: false,
  /**
   * The matrix as on screen (scope, platform, search, out of scope) as a PNG, drawn by attack-png.js in the
   * light palette. MITRE's notice and license and the Log Baseline attribution are part of the picture.
   */
  async exportAttackPng() {
    const s = this.attackScope, cols = this.attackColumns;
    if (!s || !cols.length || this.attackPngBusy) return;
    this.attackPngBusy = true;
    this.attackError = null;
    try {
      const v = this.attackView, t = s.techniques, sub = s.subTechniques;
      const looks = ['covered', 'partial', 'not-covered', ...(v.outOfScope ? ['out-of-scope', 'no-data-components'] : [])];
      const notes = [];
      if (v.platform) notes.push(`Platform: ${v.platform} (the filter hides techniques that do not run on it; a state counts the analytics of every platform).`);
      if (v.text.trim()) notes.push(`Search: "${v.text.trim()}".`);
      notes.push(v.outOfScope ? 'Techniques out of scope are shown.' : 'Techniques out of scope are not shown.');
      const assessedAt = this.assessment?.assessedAt;
      const blob = await LspAttackPng.render({
        title: `MITRE ATT&CK® theoretical data mapping: ${s.label}`,
        subtitle: `${this.tenantName}${this.isDemo ? ' (demo data, fictitious tenant)' : ''} · assessed ${this.fmtDateTime(assessedAt)}`,
        summary: t.applicable
          ? `${this.fmtInt(t.covered)} of ${this.fmtInt(t.applicable)} techniques in scope covered in theory (${this.pctText((100 * t.covered) / t.applicable)}) · `
            + `${this.fmtInt(t.partial)} partial · ${this.fmtInt(t.applicable - t.covered - t.partial)} not covered · ${this.fmtInt(t.outOfScope)} out of scope`
            + (sub.applicable ? ` · sub-techniques ${this.fmtInt(sub.covered)} of ${this.fmtInt(sub.applicable)} in scope covered in theory` : '')
          : `No technique in scope for ${s.label}.`,
        notes,
        legend: looks.map(k => ({ state: k, icon: TECHNIQUE_LOOK[k].icon, text: k === 'no-data-components' ? 'No analytics' : TECHNIQUE_LOOK[k].text })),
        columns: cols.map(col => ({
          name: col.name,
          count: col.applicable ? `${col.covered} of ${col.applicable} in scope` : 'none in scope',
          cells: col.cells.map(c => ({ id: c.id, name: c.name, state: c.state, icon: c.look.icon, sub: c.subs ? `${c.subsCovered}/${c.subs} sub` : '' })),
        })),
        footer: [
          'Covered in theory: one MITRE analytic for the technique has every data component it needs from a table that receives data. '
            + 'The data exists; a detection rule that uses it may not. Only techniques in scope count: those an analytic could get all its data for from the applicable tables'
            + `${this.attackIsDomain ? ` of ${s.label}` : ''}.`,
          `MITRE ATT&CK® Enterprise ${this.attack.version}. ${this.attack.notice}`,
          this.attackData.license,
          'ATT&CK® is a registered trademark of The MITRE Corporation; Log Source Prioritization is not affiliated with or endorsed by MITRE. '
            + `Which tables provide which data component is the Log Baseline's mapping (${this.attributionLine}); the technique states are Log Source Prioritization's own logic.`,
          `Log Source Prioritization${this.appInfo?.version ? ` ${this.appInfo.version}` : ''}.`,
        ],
      });
      const day = (assessedAt ?? new Date().toISOString()).slice(0, 10).replaceAll('-', '');
      LspAttackPng.download(blob, `lsp-attack-${this.tenant}-${s.id}-${day}.png`);
    } catch (err) {
      this.attackError = `The PNG could not be made: ${err.message}`;
    } finally {
      this.attackPngBusy = false;
    }
  },

  // ------------------------------------------------------------ detail
  selectTechnique(id) { this.attackView.selected = this.attackView.selected === id ? null : id; },
  get selectedTechnique() {
    const id = this.attackView.selected;
    const record = id ? this.attackRecords.get(id) : null;
    if (!record) return null;
    const scope = this.attackScope;
    const analytics = record.analytics.map(a => {
      const components = a.dataComponents.map(n => ({ name: n, status: this.componentStatus(n) }));
      return { platforms: a.platforms, components, complete: components.every(c => c.status === 'covered') };
    });
    const names = [...new Set(record.analytics.flatMap(a => a.dataComponents))].sort();
    return {
      record,
      look: this.techniqueLook(id),
      complete: analytics.filter(a => a.complete).length,
      parent: record.parent ? this.attackRecords.get(record.parent) : null,
      subs: (this.attackData?.techniques ?? []).filter(t => t.parent === id).sort((a, b) => a.id.localeCompare(b.id)),
      tactics: record.tactics.map(sn => this.attackData.tactics.find(t => t.shortName === sn)?.name ?? sn),
      analytics,
      components: names.map(n => scope?.components.find(c => c.name === n)
        ?? { name: n, status: this.componentStatus(n), coveredBy: [], missing: [], notMeasured: [], elsewhere: this.otherDomains(n) }),
    };
  },
});
