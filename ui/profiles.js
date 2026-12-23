/* Log Source Prioritization: baseline profiles (#/profiles). Your own changes on top of the Log Baseline
 * (CC BY 4.0), shared by every tenant that selects one in Settings: a layer of your own, field changes
 * per table, added tables. The server checks, normalises (upstream values, attribution) and stores them
 * in <data>/_profiles/; the engine applies them. This file only edits the document and renders what the
 * server says, including the drift after a baseline change.
 * Routes: #/profiles (list), #/profiles/new[=minimum|recommended|plus], #/profiles/id=<id>.
 */
'use strict';

// The fields a profile may change (ProfileFields on the server); '' in a select means "none".
const PROFILE_FIELDS = [
  { key: 'classification', label: 'Classification', options: ['primary', 'secondary'] },
  { key: 'valueRule', label: 'Value rule', options: ['C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8', 'C9'], optional: true },
  { key: 'recommendedTier', label: 'Recommended tier', options: ['analytics', 'datalake'] },
  { key: 'tierRule', label: 'Tier rule', options: ['T1', 'T2', 'T3', 'T4', 'T5'], optional: true },
  { key: 'recommendedRetentionDays', label: 'Retention (days)', options: ['90', '180', '365'], number: true },
  { key: 'volumeClass', label: 'Volume', options: ['low', 'medium', 'high', 'very-high'], optional: true },
  { key: 'volumeDriver', label: 'Volume driver', options: [], optional: true },
  { key: 'domainId', label: 'Domain', options: [] },
  { key: 'status', label: 'Status', options: ['legacy', 'deprecated'], optional: true },
];
const DRIFT_LOOK = {
  redundant: { icon: 'check-check', text: 'Now the same in the Log Baseline' },
  conflict: { icon: 'git-compare', text: 'Changed in the Log Baseline' },
  gone: { icon: 'circle-slash', text: 'No longer in the Log Baseline' },
  'in-baseline': { icon: 'book-open', text: 'Now in the Log Baseline' },
};
const profileSlug = text => (text ?? '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
const profileText = v => (v == null ? '' : String(v));

window.LspProfiles = () => ({
  profileView: {
    list: null, folder: null, error: null,
    editing: null, original: null, isNew: false, idTouched: false,
    text: '', domain: '', scope: 'all', legacy: false, limit: 50,
    change: null, changeError: null,
    busy: false, error: null, message: null,
  },

  // ------------------------------------------------------------ list
  async loadProfiles() {
    try {
      const data = await getJson('/api/profiles');
      this.profileView.list = data?.profiles ?? [];
      this.profileView.folder = data?.folder ?? null;
      this.profileView.error = null;
    } catch (err) {
      this.profileView.error = `Could not load the profiles: ${err.message}`;
    }
  },
  get profiles() { return (this.profileView.list ?? []).filter(p => !p.error); },
  get brokenProfiles() { return (this.profileView.list ?? []).filter(p => p.error); },
  driftLook: k => DRIFT_LOOK[k] ?? { icon: 'circle', text: k },
  profileSummary: p => `${p.changedTables} table${p.changedTables === 1 ? '' : 's'} changed · ${p.addedTables} added · ${p.layerTables} in its layer`,

  /** #/profiles…: list, new or edit. Unsaved edits survive moving around the app; opening another profile asks first. */
  async enterProfiles() {
    await Promise.all([this.loadBaseline(), this.loadProfiles()]);
    const param = this.route.param ?? '';
    const v = this.profileView;
    v.message = v.busy ? v.message : null;
    if (param.startsWith('new')) {
      if (v.editing && v.isNew) return;
      if (!this.discardProfileEdits()) return;
      this.newProfile(param.split('=')[1] ?? null);
    } else if (param.startsWith('id=')) {
      const id = decodeURIComponent(param.slice(3));
      if (v.editing && !v.isNew && v.editing.id === id) return;
      if (!this.discardProfileEdits()) return;
      await this.openProfile(id);
    } else if (v.editing) {
      // Back to the list: unsaved edits are lost only after asking; otherwise stay in the editor.
      if (!this.discardProfileEdits()) {
        history.replaceState(null, '', v.isNew ? '#/profiles/new' : `#/profiles/id=${encodeURIComponent(v.editing.id)}`);
        this.parseHash();
        return;
      }
      v.editing = null;
      v.original = null;
    }
  },
  discardProfileEdits() {
    if (!this.profileDirty) return true;
    return confirm(`Discard the unsaved changes to profile "${this.profileView.editing.name || 'new profile'}"?`);
  },
  get profileDirty() {
    const v = this.profileView;
    return !!v.editing && JSON.stringify(v.editing) !== v.original;
  },
  get profileEditing() { return this.route.view === 'profiles' && !!this.profileView.editing; },

  newProfile(fromLayer) {
    const layer = fromLayer && this.baseline?.layers[fromLayer] ? [...this.baseline.layers[fromLayer]] : [];
    const v = this.profileView;
    v.editing = { schemaVersion: 1, id: '', name: '', description: '', updatedAt: new Date().toISOString(), layer, tables: {}, additions: [] };
    v.original = JSON.stringify(v.editing);
    v.isNew = true;
    v.idTouched = false;
    v.change = null;
    v.error = null;
    v.scope = 'all';
  },
  async openProfile(id) {
    const v = this.profileView;
    v.error = null;
    try {
      const profile = await getJson(`/api/profiles/${encodeURIComponent(id)}`);
      if (!profile) { v.error = `There is no profile '${id}'.`; v.editing = null; return; }
      v.editing = { description: '', ...profile };
      v.original = JSON.stringify(v.editing);
      v.isNew = false;
      v.change = null;
      // The whole Log Baseline, as when creating one: "In this profile" is a filter away.
      v.scope = 'all';
    } catch (err) {
      v.error = err.message;
    }
  },
  profileNameChanged() {
    const v = this.profileView;
    if (v.isNew && !v.idTouched) v.editing.id = profileSlug(v.editing.name);
  },
  /** The server's list entry of the profile being edited: drift and the tenants that use it. */
  get profileEntry() { return this.profiles.find(p => p.id === this.profileView.editing?.id) ?? null; },
  get profileDrift() { return this.profileView.isNew ? [] : this.profileEntry?.drift ?? []; },

  // ------------------------------------------------------------ the catalog grid
  get profileDomains() { return this.baseline?.domains ?? []; },
  get profileCatalog() {
    const v = this.profileView;
    const p = v.editing;
    if (!p || !this.baseline) return [];
    const text = v.text.trim().toLowerCase();
    const inLayer = new Set(p.layer.map(n => n.toLowerCase()));
    return this.baseline.tables.filter(t =>
      (v.legacy || !t.status || p.tables[t.tableName])
      && (v.scope === 'all' || inLayer.has(t.tableName.toLowerCase()) || p.tables[t.tableName])
      && (!v.domain || this.profileEffective(t, 'domainId') === v.domain)
      && (!text || t.tableName.toLowerCase().includes(text) || t.connector.toLowerCase().includes(text)))
      .sort((a, b) => a.tableName.localeCompare(b.tableName));
  },
  /** The value the profile gives a field, else the baseline's. */
  profileEffective(t, field) {
    const set = this.profileView.editing?.tables[t.tableName]?.set;
    return set && field in set ? set[field] : t[field];
  },
  profileChanged(t, field) {
    const set = this.profileView.editing?.tables[t.tableName]?.set;
    return !!set && field in set;
  },
  inProfileLayer(name) { return (this.profileView.editing?.layer ?? []).some(n => n.toLowerCase() === name.toLowerCase()); },
  toggleProfileLayer(name) {
    const p = this.profileView.editing;
    p.layer = this.inProfileLayer(name) ? p.layer.filter(n => n.toLowerCase() !== name.toLowerCase()) : [...p.layer, name].sort((a, b) => a.localeCompare(b));
  },
  addLayerToProfile(key) {
    const p = this.profileView.editing;
    const names = this.baseline?.layers[key] ?? [];
    p.layer = [...new Set([...p.layer, ...names.filter(n => !this.inProfileLayer(n))])].sort((a, b) => a.localeCompare(b));
  },
  clearProfileLayer() {
    if (confirm('Remove every table from the profile layer?')) this.profileView.editing.layer = [];
  },
  get profileLayerTables() {
    const p = this.profileView.editing;
    return (p?.layer ?? []).map(name => ({ name, record: this.baseline?.tables.find(t => t.tableName.toLowerCase() === name.toLowerCase()) ?? null }));
  },
  get changedProfileTables() {
    const p = this.profileView.editing;
    return Object.keys(p?.tables ?? {}).sort((a, b) => a.localeCompare(b));
  },
  profileAdditionNames() {
    return (this.profileView.editing?.additions ?? []).map(a => a?.tableName ?? '?');
  },
  removeProfileAddition(name) {
    const p = this.profileView.editing;
    p.additions = p.additions.filter(a => a?.tableName !== name);
    p.layer = p.layer.filter(n => n !== name);
  },

  // ------------------------------------------------------------ change one table
  profileFieldsFor() {
    const drivers = [...new Set((this.baseline?.tables ?? []).map(t => t.volumeDriver).filter(Boolean))].sort();
    return PROFILE_FIELDS.map(f => ({
      ...f,
      options: f.key === 'volumeDriver' ? drivers.map(d => ({ value: d, text: d }))
        : f.key === 'domainId' ? this.profileDomains.map(d => ({ value: d.id, text: d.label }))
        : f.options.map(o => ({ value: o, text: o })),
    }));
  },
  startProfileChange(t) {
    const v = this.profileView;
    const current = v.editing.tables[t.tableName];
    const form = {};
    for (const f of PROFILE_FIELDS) form[f.key] = profileText(current?.set && f.key in current.set ? current.set[f.key] : t[f.key]);
    v.change = { table: t.tableName, record: t, form, note: current?.note ?? '' };
    v.changeError = null;
    this.$nextTick(() => document.getElementById('profile-change')?.scrollIntoView({ block: 'nearest' }));
  },
  applyProfileChange() {
    const v = this.profileView;
    const c = v.change;
    if (!c) return;
    const form = c.form;
    if (form.classification === 'primary' && form.valueRule === 'C9') { v.changeError = 'A primary table has a value rule C1–C8 (or none).'; return; }
    if (form.classification === 'secondary' && form.valueRule && form.valueRule !== 'C9') { v.changeError = 'A secondary table has value rule C9 (or none).'; return; }
    const previous = v.editing.tables[c.table];
    const set = {};
    for (const f of PROFILE_FIELDS) {
      if (form[f.key] === profileText(c.record[f.key])) continue;
      set[f.key] = form[f.key] === '' ? null : f.number ? Number(form[f.key]) : form[f.key];
    }
    const tables = { ...v.editing.tables };
    if (Object.keys(set).length === 0) {
      delete tables[c.table];
    } else {
      // Upstream values already stored stay (they show later baseline changes); the server fills in the rest.
      const upstream = previous?.upstream ? Object.fromEntries(Object.entries(previous.upstream).filter(([k]) => k in set)) : undefined;
      tables[c.table] = { set, ...(upstream && Object.keys(upstream).length ? { upstream } : {}), ...(c.note.trim() ? { note: c.note.trim() } : {}) };
    }
    v.editing.tables = tables;
    v.change = null;
  },
  removeProfileChange(name) {
    const tables = { ...this.profileView.editing.tables };
    delete tables[name];
    this.profileView.editing.tables = tables;
    if (this.profileView.change?.table === name) this.profileView.change = null;
  },
  changeSummary(name) {
    const change = this.profileView.editing?.tables[name];
    const record = this.baseline?.tables.find(t => t.tableName === name);
    return Object.entries(change?.set ?? {}).map(([field, value]) => `${field}: ${profileText(record?.[field]) || 'none'} → ${profileText(value) || 'none'}`).join(' · ');
  },

  // ------------------------------------------------------------ drift
  /** Take the Log Baseline's current value: the profile's change of that field goes. */
  acceptUpstream(item) {
    const p = this.profileView.editing;
    if (item.kind === 'in-baseline') { this.removeProfileAddition(item.table); return; }
    if (item.kind === 'gone') {
      const tables = { ...p.tables };
      delete tables[item.table];
      p.tables = tables;
      p.layer = p.layer.filter(n => n !== item.table);
      return;
    }
    const change = p.tables[item.table];
    if (!change) return;
    const set = { ...change.set };
    delete set[item.field];
    const upstream = { ...(change.upstream ?? {}) };
    delete upstream[item.field];
    const tables = { ...p.tables };
    if (Object.keys(set).length) tables[item.table] = { ...change, set, upstream };
    else delete tables[item.table];
    p.tables = tables;
  },
  /** Keep the profile's value and note the Log Baseline's current one as the new reference. */
  keepMine(item) {
    const p = this.profileView.editing;
    const change = p.tables[item.table];
    if (!change) return;
    p.tables = { ...p.tables, [item.table]: { ...change, upstream: { ...(change.upstream ?? {}), [item.field]: item.now } } };
  },
  driftResolved(item) {
    const p = this.profileView.editing;
    if (!p) return true;
    if (item.kind === 'in-baseline') return !p.additions.some(a => a?.tableName === item.table);
    if (item.kind === 'gone') return !p.tables[item.table] && !p.layer.includes(item.table);
    const change = p.tables[item.table];
    if (!change || !(item.field in change.set)) return true;
    return item.kind === 'conflict' && JSON.stringify(change.upstream?.[item.field]) === JSON.stringify(item.now);
  },

  // ------------------------------------------------------------ save, delete, import, export
  async saveProfile() {
    const v = this.profileView;
    const p = v.editing;
    v.error = null;
    v.message = null;
    if (!p.name.trim()) { v.error = 'Give the profile a name.'; return; }
    if (!/^[a-z0-9-]{1,64}$/.test(p.id)) { v.error = 'The id is 1 to 64 lowercase letters, digits and dashes.'; return; }
    v.busy = true;
    try {
      const body = { ...p, description: p.description?.trim() ? p.description : undefined };
      const saved = await apiSend('PUT', `/api/profiles/${encodeURIComponent(p.id)}${v.isNew ? '?create=1' : ''}`, body);
      v.editing = { description: '', ...saved };
      v.original = JSON.stringify(v.editing);
      v.isNew = false;
      await this.loadProfiles();
      history.replaceState(null, '', `#/profiles/id=${encodeURIComponent(saved.id)}`);
      this.parseHash();
      const users = this.profileEntry?.usedBy ?? [];
      // The tenant on screen uses it (main or compared): assess again now. Others: say so.
      const here = this.docs.tenant?.defaults;
      if ((here?.profile === saved.id || (here?.compareProfiles ?? []).includes(saved.id)) && this.docs.inventory && !this.isReadOnly && !this.jobRunning) {
        await this.startJob('assess');
        v.message = `Saved. Assessing ${this.tenantName} again with the profile.`;
      } else {
        v.message = users.length ? `Saved. Assess ${users.join(', ')} again (Data page) to use the changes.` : 'Saved. Select it for a tenant in Settings.';
      }
    } catch (err) {
      v.error = err.message;
    } finally {
      v.busy = false;
    }
  },
  async deleteProfile(p) {
    const v = this.profileView;
    if (!confirm(`Delete profile "${p.name}"? This removes ${p.id}.json from the profiles folder.`)) return;
    v.error = null;
    try {
      await apiSend('DELETE', `/api/profiles/${encodeURIComponent(p.id)}`);
      if (v.editing?.id === p.id) { v.editing = null; v.original = null; }
      await this.loadProfiles();
      v.message = `Deleted profile "${p.name}".`;
      this.go('#/profiles');
    } catch (err) {
      v.error = err.message;
    }
  },
  exportProfile(id) {
    const a = document.createElement('a');
    a.href = `/api/profiles/${encodeURIComponent(id)}?download=1`;
    a.download = `lsp-profile-${id}.json`;
    document.body.append(a);
    a.click();
    a.remove();
  },
  async importProfile(event) {
    const v = this.profileView;
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    v.error = null;
    v.message = null;
    let profile;
    try {
      profile = JSON.parse(await file.text());
    } catch {
      v.error = `${file.name} is not JSON.`;
      return;
    }
    if (!profile || typeof profile.id !== 'string') { v.error = `${file.name} has no profile id.`; return; }
    try {
      try {
        await apiSend('PUT', `/api/profiles/${encodeURIComponent(profile.id)}?create=1`, profile);
      } catch (err) {
        if (!/already exists/.test(err.message)) throw err;
        if (!confirm(`A profile '${profile.id}' already exists. Replace it with ${file.name}?`)) return;
        await apiSend('PUT', `/api/profiles/${encodeURIComponent(profile.id)}`, profile);
      }
      await this.loadProfiles();
      v.message = `Imported ${file.name} as profile '${profile.id}'.`;
    } catch (err) {
      v.error = `${file.name}: ${err.message}`;
    }
  },
});
