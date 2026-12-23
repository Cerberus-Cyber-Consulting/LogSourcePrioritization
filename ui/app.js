// LogPriority UI: one Alpine component. Talks to the serve API only:
//   GET /api/tenants, GET /api/tenants/{alias}/{doc}, PUT /api/tenants/{alias}/applicability,
//   GET|POST /api/tenants/{alias}/jobs, GET /api/jobs/{id}, POST /api/jobs/{id}/cancel, GET /api/baseline
// The engine computes; the UI renders. Coverage and priorities are never computed here (lsp-ui).
// The assessment views live in views.js (LspViews), merged into this component.|POST /api/tenants/{alias}/jobs, GET /api/jobs/{id}, POST /api/jobs/{id}/cancel, GET /api/baseline (M1)
// The engine computes; the UI renders. Coverage and priorities are never computed here (lsp-ui).
'use strict';

const DOCS = ['tenant', 'inventory', 'applicability', 'assessment'];

// ---------------------------------------------------------------- small helpers
const remember = (key, value) => { try { localStorage.setItem(`logpriority.${key}`, value); } catch { /* storage blocked */ } };
const recall = key => { try { return localStorage.getItem(`logpriority.${key}`); } catch { return null; } };

/** CSV cell: quoted, and text starting with = + - @ is prefixed with ' so Excel does not run it as a formula. */
function csvCell(value) {
  let text = value == null ? '' : String(value);
  if (/^[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

/** Now as ISO-8601 UTC without milliseconds, like every timestamp the engine writes. */
const isoNow = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

async function getJson(url) {
  const response = await fetch(url, { cache: 'no-store' });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.json();
}

/**
 * The CSRF token of this browser session (GET /api/session also sets the session cookie). Every
 * write sends it in X-LSP-CSRF; the browser adds the Origin header. A page on another site can
 * read neither, so the server refuses its writes.
 */
let sessionRequest = null;
/**
 * GET /api/session: { csrf, signedIn: [{alias, upn, tenantId, signedInAt}], signIn } (never a token).
 * signIn, the result of the last sign-in or consent, is handed out once by the server: the first
 * call after a sign-in gets it, so init() reads it from here.
 */
async function loadSession(renew = false) {
  if (renew || !sessionRequest)
    sessionRequest = getJson('/api/session').catch(error => { sessionRequest = null; throw error; });
  return sessionRequest;
}
async function csrf(renew = false) {
  return (await loadSession(renew))?.csrf ?? '';
}

/**
 * PUT/POST/DELETE to the serve API with the session's CSRF token. A restarted server has forgotten
 * the session: then get a new one and retry once.
 * Throws with the server's `error` text; returns the parsed body (or null for 204).
 */
async function apiSend(method, url, body, retried = false) {
  const response = await fetch(url, {
    method,
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', 'X-LSP-CSRF': await csrf() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (response.status === 403 && !retried && /X-LSP-CSRF/.test(data?.error ?? '')) {
    await csrf(true);
    return apiSend(method, url, body, true);
  }
  if (!response.ok) throw new Error(data?.error ?? `HTTP ${response.status}`);
  return data;
}

/** GET that returns the server's error text instead of throwing on 4xx (for states the UI explains). */
async function getJsonOrProblem(url) {
  const response = await fetch(url, { cache: 'no-store' });
  const data = await response.json().catch(() => null);
  return response.ok ? { data, problem: null } : { data: null, problem: data?.error ?? `HTTP ${response.status}` };
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * A Log Analytics workspace ARM id inside a pasted text: the bare id, the workspace page URL, or a
 * Sentinel blade URL with the id URL-encoded. Same rule as WorkspaceClient.ParseResourceId (server).
 */
function parseWorkspaceId(text) {
  let decoded = (text ?? '').trim();
  try { decoded = decodeURIComponent(decoded); } catch { /* keep as typed */ }
  const m = decoded.match(/\/?subscriptions\/([0-9a-f-]{36})\/resourceGroups\/([^/?#]+)\/providers\/Microsoft\.OperationalInsights\/workspaces\/([^/?#&\s]+)/i);
  return m ? { sub: m[1], rg: m[2], name: m[3] } : null;
}

const JOB_LABELS = {
  refresh: 'Collect and assess', collect: 'Collect from tenant', assess: 'Assess',
};

// Public pages the UI links to (navigation only: nothing is loaded from these hosts).
const DOCS_URL = 'https://logsources.cerberuscyberconsulting.com';
const REPO_URL = 'https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization';
// The Log Baseline (CC BY 4.0) by Truls (infernux.no): LSP compares tenants against it, it is not LSP's own.
const BASELINE_REPO_URL = 'https://github.com/lnfernux/log-baseline';
const BASELINE_SITE_URL = 'https://baseline.infernux.no';
const CC_BY_URL = 'https://creativecommons.org/licenses/by/4.0/';

// Views (#/<view>).
const VIEWS = ['coverage', 'recommendations', 'tables', 'attack', 'sources', 'baseline', 'profiles', 'data', 'setup', 'settings'];
const VIEW_TITLES = {
  coverage: 'Coverage', recommendations: 'Recommendations', tables: 'Tables', attack: 'MITRE ATT&CK theoretical data mapping', sources: 'Sources',
  baseline: 'Baseline', profiles: 'Profiles', data: 'Data', setup: 'Connect a tenant', settings: 'Settings',
};
// Setup wizard (#/setup/<step>). Which step a tenant is at comes from the
// server (setupStep in /api/tenants: derived from its files and the sign-in), never from a state file.
const SETUP_STEPS = [
  { key: 'welcome', label: 'Welcome' },
  { key: 'app', label: 'How to sign in' },
  { key: 'signin', label: 'Sign in' },
  { key: 'workspaces', label: 'Workspaces' },
  { key: 'collect', label: 'Collect' },
  { key: 'done', label: 'Done' },
];

// What the sign-in asks for and why (same table as docs/setup.md → Permissions).
const PERMISSIONS = [
  { api: 'Microsoft Graph', name: 'ThreatHunting.Read.All', why: 'read which Defender XDR tables exist (advanced hunting schema) and count their rows and last timestamp' },
  { api: 'Azure Service Management', name: 'user_impersonation', why: 'list subscriptions and workspaces; read workspace tables with their plan and retention' },
  { api: 'Log Analytics API', name: 'Data.Read', why: 'read the Usage table (ingestion per table) and count rows and last timestamp per table' },
];

// The seven collect stages (lsp-inventory), as the wizard describes them before the job starts.
const COLLECT_STAGES = ['Workspace tables', 'Workspace ingestion', 'Table probes', 'Shared table sources', 'Defender XDR tables', 'Defender XDR activity', 'Log sources'];

// Job stage rows: icon per state (the state is also spelled out for screen readers).
const STAGE_LOOK = {
  pending: { icon: 'circle-dashed', text: 'Waiting' },
  running: { icon: 'refresh-cw', text: 'Running' },
  succeeded: { icon: 'circle-check', text: 'Succeeded' },
  failed: { icon: 'octagon-x', text: 'Failed' },
  skipped: { icon: 'circle-minus', text: 'Skipped' },
  cancelled: { icon: 'circle-slash', text: 'Cancelled' },
};

const SENTINEL_LOOK = {
  enabled: { cls: 'tone-info', icon: 'shield-check', text: 'Microsoft Sentinel' },
  unknown: { cls: 'tone-neutral', icon: 'shield-question', text: 'Sentinel state unknown' },
  notEnabled: { cls: 'tone-neutral', icon: 'minus', text: 'No Sentinel' },
};

const BASELINE_LAYERS = [
  { key: 'minimum', label: 'Minimum' },
  { key: 'recommended', label: 'Recommended' },
  { key: 'plus', label: 'Plus' },
];

// Same defaults as TenantDefaults.Defaults (server).
const DEFAULTS = { activityDays: 30, recentDays: 7, xdrActivityDays: 7, baselineLayer: 'recommended', probeEmptyTables: true, probeLowCostPlans: false };

// The two sign-in options (docs/setup.md). tenant.json auth.mode: pkce / microsoft-apps.
const SIGN_IN_LABELS = {
  'own-app': 'Your own app registration',
  'microsoft-apps': "Microsoft's apps (quick start)",
};
/** The wizard's option for a tenant.json: Microsoft's apps, else the own app registration. */
const signInOf = tenant => (tenant?.auth?.mode === 'microsoft-apps' ? 'microsoft-apps' : 'own-app');
/** Which Microsoft app signs in for a permission in the quick start. */
const quickStartApp = api => (api === 'Microsoft Graph' ? 'Microsoft Graph Command Line Tools' : 'Microsoft Azure PowerShell');

const armWorkspaceId = w =>
  `/subscriptions/${w.subscriptionId}/resourceGroups/${w.resourceGroup}/providers/Microsoft.OperationalInsights/workspaces/${w.workspaceName}`;

/** Alias suggestion from a display name: lowercase letters, digits and dashes (the folder name). */
const slug = text => (text ?? '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '')
  .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);

document.addEventListener('alpine:init', () => {
  // Lucide icons as a directive: <i x-icon="'shield-check'"></i>. lucide.createIcons() swaps each <i>
  // for an <svg> once, which loses the element inside Alpine templates that re-render; the directive
  // draws the SVG itself and redraws it when the expression changes.
  const pascal = name => String(name).replace(/(^|-)([a-z0-9])/g, (_, __, c) => c.toUpperCase());
  Alpine.directive('icon', (el, { expression }, { effect, evaluateLater }) => {
    const getName = evaluateLater(expression);
    effect(() => getName(name => {
      el.replaceChildren();
      const node = name && lucide.icons[pascal(name)];
      if (!node) {
        if (name) console.warn(`x-icon: no Lucide icon named "${name}"`);
        return;
      }
      const svg = lucide.createElement(node);
      svg.setAttribute('class', 'rh-icon');
      svg.setAttribute('aria-hidden', 'true');
      el.append(svg);
    }));
  });

  // The views mixin (views.js) is merged by property descriptors, so its getters stay getters.
  const withViews = component => [LspViews(), LspProfiles(), LspAttack()]
    .reduce((target, mixin) => Object.defineProperties(target, Object.getOwnPropertyDescriptors(mixin)), component);

  Alpine.data('app', () => withViews({
    // ------------------------------------------------------------ state
    loading: true,
    error: null,
    tenants: [],
    tenant: null,
    docs: {},
    route: { view: 'coverage', param: null },

    // Data view: background jobs (collect / assess / refresh).
    job: null, // latest job of this tenant as returned by the server (state, log, summary, error)
    jobTimer: null,
    jobError: null,
    jobNote: null,
    opts: { saveRaw: false },

    // Sign-in: who is signed in (from /api/session, no tokens) and the result of the last sign-in,
    // handed out once by the server and shown until dismissed.
    session: { signedIn: [] },
    signInNotice: null,
    appInfo: null, // /api/app: version, update check, data folder
    baseline: null, // /api/baseline, loaded when the Baseline view opens
    baselineError: null,

    // Setup wizard (#/setup/<step>). alias = the tenant being set up (after the app step).
    setup: {
      alias: null,
      form: { signIn: 'own-app', tenant: '', clientId: '', displayName: '', alias: '', aliasTouched: false },
      submitted: false,
      saving: false,
      error: null,
      lookup: { busy: false, input: '', tenantId: null, error: null },
      discover: { busy: false, loaded: false, alias: null, error: null, status: null, result: null, selected: {}, none: false, manual: '', manualIds: [] },
      collect: { activityDays: DEFAULTS.activityDays, xdrActivityDays: DEFAULTS.xdrActivityDays },
      copied: null,
    },

    // Settings page (#/settings) for the current tenant.
    settingsForm: { displayName: '', ...DEFAULTS },
    settingsMessage: null,
    settingsError: null,
    removeConfirm: '',
    removeOpen: false,

    // ------------------------------------------------------------ lifecycle
    async init() {
      window.addEventListener('hashchange', () => this.applyHash());
      // ECharts measures axis labels when it draws; drawn before Montserrat/JetBrains Mono loaded,
      // long labels get clipped. Draw again once the brand fonts are in.
      document.fonts?.ready.then(() => this.renderCharts());
      // Light/dark: charts read their colours from the tokens, so they are drawn again with the new theme.
      this.themeChoice = LspTheme.choice();
      LspTheme.onChange(() => { RHCharts.retheme(); this.renderCharts(); });
      // Unsaved applicability decisions: the browser asks before the page goes away.
      window.addEventListener('beforeunload', event => { if (this.pendingCount || this.profileDirty) event.preventDefault(); });

      try {
        const [tenants, session] = await Promise.all([getJson('/api/tenants'), loadSession()]);
        this.tenants = tenants ?? [];
        this.session = session ?? { signedIn: [] };
        this.signInNotice = session?.signIn ?? null;
      } catch (err) {
        this.error = `Could not reach the Log Source Prioritization server: ${err.message}`;
        this.loading = false;
        return;
      }
      getJson('/api/app').then(info => { this.appInfo = info; }).catch(() => { /* footer only */ });

      // The tenant the wizard was working on (the sign-in round trip reloads the page).
      const setupAlias = this.signInNotice?.alias ?? recall('setupTenant');
      if (this.tenants.some(t => t.alias === setupAlias && !t.demo)) this.setup.alias = setupAlias;

      if (!location.hash) history.replaceState(null, '', this.startRoute());
      this.parseHash();

      const remembered = this.route.view === 'setup' && this.setup.alias ? this.setup.alias : recall('tenant');
      const alias = (this.tenants.find(t => t.alias === remembered) ?? this.tenants.find(t => !t.demo) ?? this.tenants[0])?.alias;
      if (alias) await this.loadTenant(alias);
      this.loading = false;
      await this.enterView();
      this.renderCharts();
    },

    /**
     * Where a page load without a hash starts: the wizard while no real tenant is set up (unless the
     * user chose the demo data), the wizard step of a tenant that is halfway, else the last route.
     */
    startRoute() {
      const real = this.tenants.filter(t => !t.demo);
      if (!real.length) return recall('explored') === '1' && this.tenants.length ? '#/coverage' : '#/setup/welcome';
      const halfway = real.find(t => t.alias === (this.setup.alias ?? recall('tenant')) && t.setupStep !== 'done')
        ?? (real.length === 1 && real[0].setupStep !== 'done' ? real[0] : null);
      if (halfway) {
        this.setup.alias = halfway.alias;
        return `#/setup/${halfway.setupStep}`;
      }
      const lastRoute = recall('route');
      return lastRoute && lastRoute.startsWith('#/') && !lastRoute.startsWith('#/setup') ? lastRoute : '#/coverage';
    },

    async loadTenant(alias) {
      this.error = null;
      try {
        // Only the documents the tenant has (a fresh tenant has just tenant.json): no 404s in the console.
        const files = this.tenants.find(t => t.alias === alias)?.files;
        const loaded = await Promise.all(DOCS.map(doc => !files || files.includes(doc)
          ? getJson(`/api/tenants/${encodeURIComponent(alias)}/${doc}`)
          : Promise.resolve(null)));
        const docs = {};
        DOCS.forEach((doc, i) => { docs[doc] = loaded[i]; });
        const switched = this.tenant !== alias;
        if (switched && this.pendingCount && !confirm(`Discard ${this.pendingCount} unsaved decision${this.pendingCount === 1 ? '' : 's'}?`)) {
          if (this.$refs.tenantSelect) this.$refs.tenantSelect.value = this.tenant;
          return;
        }
        this.tenant = alias;
        this.docs = docs;
        remember('tenant', alias);
        if (switched) {
          this.pending = {};
          this.saveState = { busy: false, error: null, message: null, assessing: false };
          await this.resetDataView();
        }
      } catch (err) {
        this.error = `Could not load tenant '${alias}': ${err.message}`;
      }
      this.renderCharts();
    },

    // ------------------------------------------------------------ routing
    parseHash() {
      const parts = location.hash.replace(/^#\/?/, '').split('/');
      const view = VIEWS.includes(parts[0]) ? parts[0] : 'coverage';
      const param = parts.length > 1 ? decodeURIComponent(parts.slice(1).join('/')) : null;
      this.route = { view, param };
      remember('route', location.hash);
    },

    async applyHash() {
      this.parseHash();
      // A finished save's message belongs to the view it was made on.
      if (!this.saveState.busy && !this.saveState.assessing) this.saveState = { busy: false, error: null, message: null, assessing: false };
      window.scrollTo(0, 0);
      await this.enterView();
      this.renderCharts();
    },

    /** What a view needs when it opens: the wizard step's tenant and data, the settings form. */
    async enterView() {
      if (['coverage', 'recommendations', 'tables', 'sources', 'baseline'].includes(this.route.view)) {
        // The assessment views link to the baseline's records, keywords and attribution.
        this.applyRouteParams();
        await this.loadBaseline();
        return;
      }
      if (this.route.view === 'profiles') {
        await this.enterProfiles();
        return;
      }
      if (this.route.view === 'attack') {
        await Promise.all([this.loadBaseline(), this.enterAttack()]);
        return;
      }
      if (this.route.view === 'settings') {
        this.fillSettingsForm();
        this.loadProfiles();
        return;
      }
      if (this.route.view !== 'setup') return;
      const step = this.setupStep;
      // Steps after the app registration work on one tenant: the one being set up.
      if (!['welcome', 'app'].includes(step)) {
        if (!this.setup.alias || !this.tenants.some(t => t.alias === this.setup.alias)) {
          history.replaceState(null, '', '#/setup/app');
          this.parseHash();
          return;
        }
        if (this.tenant !== this.setup.alias) await this.loadTenant(this.setup.alias);
      }
      if (step === 'app') this.fillAppForm();
      if (step === 'workspaces' && (!this.setup.discover.loaded || this.setup.discover.alias !== this.setup.alias)) await this.discoverWorkspaces();
      if (step === 'collect') {
        const d = { ...DEFAULTS, ...(this.docs.tenant?.defaults ?? {}) };
        this.setup.collect.activityDays = d.activityDays;
        this.setup.collect.xdrActivityDays = d.xdrActivityDays;
      }
    },

    go(hash) { location.hash = hash; },

    /** The vendored Log Baseline (info, attribution, layers, tables), once per page load: it only changes with a new version. */
    async loadBaseline() {
      if (this.baseline) return;
      this.baselineError = null;
      try {
        const { data, problem } = await getJsonOrProblem('/api/baseline');
        this.baseline = data;
        this.baselineError = problem;
      } catch (err) {
        this.baselineError = err.message;
      }
    },

    // ------------------------------------------------------------ charts
    /** Draws the charts of the current view (Coverage) after Alpine rendered it; drops charts that left the page. */
    renderCharts() {
      this.$nextTick(() => {
        RHCharts.disposeDetached();
        this.renderCoverageCharts();
      });
    },

    // ------------------------------------------------------------ formatting
    fmtInt: n => (n == null ? '—' : Number(n).toLocaleString('en-US')),
    fmtPct: (num, den) => (den ? `${Math.round((num / den) * 100)} %` : '—'),
    fmtDate: iso => (iso ? iso.slice(0, 10) : '—'),
    fmtDateTime: iso => (iso ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : '—'),

    // ------------------------------------------------------------ banner / header
    get isDemo() {
      return Object.values(this.docs).some(doc => doc && doc.demo === true);
    },
    get tenantName() {
      return this.docs.tenant?.displayName ?? this.tenant;
    },
    /** Topbar title for the current route. */
    get viewTitle() {
      return VIEW_TITLES[this.route.view] ?? 'Log Source Prioritization';
    },
    /** Views that need collected data; Baseline does not. */
    get needsInventory() {
      return ['coverage', 'recommendations', 'tables', 'attack', 'sources'].includes(this.route.view);
    },
    /** Topbar status chip: when the inventory was collected. */
    get dataAge() {
      const at = this.docs.inventory?.collectedAt;
      return at && this.tenant && this.route.view !== 'setup' ? this.fmtDate(at) : '';
    },
    /** The current tenant's entry in /api/tenants (demo, readOnly, signedIn, setupStep). */
    get tenantInfo() {
      return this.tenants.find(t => t.alias === this.tenant) ?? null;
    },
    get isReadOnly() { return !!this.tenantInfo?.readOnly; },
    /** The engine renders the report from assessment.json (GET /api/tenants/{alias}/report); the UI only links to it. */
    get reportUrl() {
      return this.tenant && this.docs.assessment && this.route.view !== 'setup' ? `/api/tenants/${encodeURIComponent(this.tenant)}/report` : '';
    },
    /** A real tenant (not demo) without a sign-in in this server process. */
    get signedOut() {
      const t = this.tenantInfo;
      return !!t && !t.demo && !t.offline && !t.signedIn && !this.needsReconnect;
    },
    /**
     * tenant.json has a sign-in mode the server cannot use (TenantAuth). It has to be connected again;
     * the alias, data and decisions stay.
     */
    get needsReconnect() {
      const t = this.tenantInfo, auth = this.docs.tenant?.auth;
      if (!t || t.demo || t.offline || !auth) return false;
      return !((auth.mode === 'pkce' && auth.clientId) || auth.mode === 'microsoft-apps');
    },
    signedInAs(alias) {
      return this.session.signedIn?.find(s => s.alias === alias) ?? null;
    },
    /** Top-level navigation to Microsoft's sign-in page; the server sends the browser back to `next`. */
    signIn(alias, next = 'data', consent = false) {
      location.href = `/auth/login?tenant=${encodeURIComponent(alias)}&next=${encodeURIComponent(next)}${consent ? '&consent=1' : ''}`;
    },
    signInLabel: option => SIGN_IN_LABELS[option] ?? option,
    signInOf: tenant => signInOf(tenant),
    quickStartApp: api => quickStartApp(api),
    /** The current tenant signs in through Microsoft's apps (quick start). */
    get isQuickStart() { return signInOf(this.docs.tenant) === 'microsoft-apps'; },
    /**
     * Entra admin consent for every permission on the tenant's own app registration; returns to the
     * sign-in step. Null for Microsoft's apps: /adminconsent does not work for Microsoft's own apps, an
     * administrator consents by signing in with the consent prompt instead (signIn(…, true)).
     */
    adminConsentUrl(tenantDoc = this.docs.tenant, next = 'setup') {
      if (!tenantDoc?.tenantId || !tenantDoc?.auth?.clientId || signInOf(tenantDoc) !== 'own-app') return null;
      return `https://login.microsoftonline.com/${encodeURIComponent(tenantDoc.tenantId)}/adminconsent`
        + `?client_id=${encodeURIComponent(tenantDoc.auth.clientId)}`
        + `&redirect_uri=${encodeURIComponent(`${location.origin}/auth/callback`)}`
        + `&state=${encodeURIComponent(next)}`;
    },
    async copyText(text, key) {
      try {
        await navigator.clipboard.writeText(text);
        this.setup.copied = key;
        setTimeout(() => { if (this.setup.copied === key) this.setup.copied = null; }, 2000);
      } catch {
        prompt('Copy this:', text);
      }
    },
    get redirectUri() { return `${location.origin}/auth/callback`; },
    /**
     * The upgrade for a container user: pull, remove, run again with the same command as the README
     * (the named volume keeps the data). Beta users stay on :beta; stable users on :latest.
     */
    get upgradeDocker() {
      const tag = (this.appInfo?.update?.latest ?? '').includes('-') ? 'beta' : 'latest';
      const image = `ghcr.io/cerberus-cyber-consulting/logsourceprioritization:${tag}`;
      return `docker pull ${image}\n`
        + 'docker rm -f logsourceprioritization\n'
        + 'docker run -d --name logsourceprioritization \\\n'
        + '  -p 127.0.0.1:5181:5181 -v lsp-data:/data \\\n'
        + '  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \\\n'
        + `  --restart unless-stopped ${image}`;
    },
    docsUrl: page => `${DOCS_URL}/${page}`,
    repoUrl: page => `${REPO_URL}/${page}`,
    baselineRepoUrl: BASELINE_REPO_URL,
    baselineSiteUrl: BASELINE_SITE_URL,
    ccByUrl: CC_BY_URL,
    /** Sidebar footer, under the tenant switcher: short tenant id and workspace(s), in mono. */
    get tenantIdLine() {
      const t = this.docs.tenant;
      if (!t) return '';
      if (t.auth?.mode === 'offline') return 'offline · demo data';
      const id = t.tenantId ? `${t.tenantId.slice(0, 4)}…${t.tenantId.slice(-4)}` : '';
      const ws = t.workspaces ?? [];
      const wsText = ws.length ? `ws ${ws[0].workspaceName}${ws.length > 1 ? ` +${ws.length - 1}` : ''}` : 'Defender XDR only';
      return [id, wsText].filter(Boolean).join(' · ');
    },

    // ------------------------------------------------------------ data view (jobs)
    get isOffline() { return this.docs.tenant?.auth?.mode === 'offline'; },
    get jobRunning() { return this.job?.state === 'running'; },
    jobLabel: kind => JOB_LABELS[kind] ?? kind,
    /** Job state chip: text and rh-chip modifier (failed is critical, cancelled is neutral). */
    jobStateText: state => ({ running: 'Running', succeeded: 'Succeeded', failed: 'Failed', cancelled: 'Cancelled', queued: 'Queued' }[state] ?? state),
    // Green stays reserved for "present / secure": a finished job is info, a failed one critical.
    jobStateClass: state => ({ running: 'tone-info', succeeded: 'tone-info', failed: 'tone-crit' }[state] ?? 'tone-neutral'),
    jobStateIcon: state => ({ running: 'refresh-cw', succeeded: 'check', failed: 'octagon-x', cancelled: 'circle-slash' }[state] ?? 'clock'),

    /** On tenant switch: forget the old job, pick up a job that may still run. */
    async resetDataView() {
      clearTimeout(this.jobTimer);
      this.job = null;
      this.jobError = null;
      this.jobNote = null;
      this.opts = { saveRaw: false };
      try {
        const jobs = await getJson(`/api/tenants/${encodeURIComponent(this.tenant)}/jobs`);
        this.job = jobs?.[0] ?? null;
        if (this.jobRunning) this.pollJob();
      } catch { /* the view still shows the status */ }
    },

    async startJob(kind, { fresh = false } = {}) {
      this.jobError = null;
      this.jobNote = null;
      try {
        this.job = await apiSend('POST', `/api/tenants/${encodeURIComponent(this.tenant)}/jobs`, {
          kind, saveRaw: kind !== 'assess' && this.opts.saveRaw, freshSignIn: fresh,
        });
        this.pollJob();
      } catch (err) {
        this.jobError = err.message;
      }
    },

    /**
     * What a failed job needs, from its error text (the server's `hint` is shown as well):
     * - signin: the sign-in ended (server restarted, refresh token expired) → Sign in.
     * - roles: Defender says the *account* has no permissions ("Missing user permissions … user
     *   permissions: ."): activate a PIM role and get new tokens, or ask for a role.
     * - consent: missing scopes / consent required → admin consent for the app registration.
     * - retry: anything else.
     */
    get jobFix() {
      const job = this.job;
      if (!job || job.state !== 'failed' || !job.error) return null;
      const text = job.error;
      if (/sign-in this version does not support/i.test(text)) return { kind: 'reconnect' };
      if (/collect from the tenant first/i.test(text)) return { kind: 'collect' };
      if (/Not signed in|Signed out of|changed since you signed in/i.test(text)) return { kind: 'signin' };
      // "Token used: <app>; permissions: <scp>; directory roles active in the token: <roles>." (server, 401/403)
      const token = text.match(/Token used: ([^;]+); permissions: ([^;]*); directory roles active in the token: ([^.\n]*)\./);
      const tokenInfo = token ? { app: token[1], roles: token[3] } : null;
      if (/Missing user permissions/i.test(text)) return { kind: 'roles', tokenInfo };
      if (/AADSTS65001|AADSTS65004|AADSTS90094|consent/i.test(text)) return { kind: 'consent', tokenInfo };
      return { kind: 'retry' };
    },

    /** Rerun the failed step; fresh = newly issued tokens (after activating a PIM role). */
    retryJob(fresh = false) {
      if (this.job) this.startJob(this.job.kind, { fresh });
    },

    /** Same tab: Entra's consent prompt; Entra sends the browser back to /auth/callback. */
    grantConsent(next = 'data') {
      const url = this.adminConsentUrl(this.docs.tenant, next);
      if (url) location.href = url;
    },

    stageLook: state => STAGE_LOOK[state] ?? STAGE_LOOK.pending,
    sentinelLook: state => SENTINEL_LOOK[state] ?? SENTINEL_LOOK.unknown,
    /** Stages that did not work in a job that went on without them (the wizard's done step lists them). */
    get failedStages() {
      return (this.job?.stages ?? []).filter(s => s.state === 'failed');
    },

    async cancelJob() {
      if (!this.job) return;
      try {
        this.job = await apiSend('POST', `/api/jobs/${this.job.id}/cancel`);
      } catch (err) {
        this.jobError = err.message;
      }
    },

    /** Polls the running job once a second; reloads the tenant's files when it succeeds. */
    pollJob() {
      clearTimeout(this.jobTimer);
      const id = this.job?.id;
      const tenant = this.tenant;
      this.jobTimer = setTimeout(async () => {
        try {
          const job = await getJson(`/api/jobs/${id}`);
          if (this.tenant !== tenant || this.job?.id !== id) return; // switched tenant meanwhile
          if (!job) { this.jobError = 'The job is gone (was the server restarted?).'; this.job = null; return; }
          this.job = job;
          this.$nextTick(() => { const log = this.$refs.jobLog; if (log) log.scrollTop = log.scrollHeight; });
          if (job.state === 'running') { this.pollJob(); return; }
          if (job.state === 'succeeded') {
            await this.reloadAfterJob();
            // The wizard's collect step leaves when the job succeeds.
            if (this.route.view === 'setup' && this.setupStep === 'collect') this.go('#/setup/done');
          }
          // A save started this assess job: say how it ended where the save was made.
          if (this.saveState.assessing && job.kind === 'assess') {
            this.saveState = job.state === 'succeeded'
              ? { busy: false, error: null, message: `${this.saveState.message.replace(' Assessing again…', '')} The assessment is up to date.`, assessing: false }
              : { busy: false, error: `Saved, but the assessment did not finish: ${job.error ?? job.state}. Data shows the job.`, message: null, assessing: false };
          }
        } catch (err) {
          this.jobError = `Lost contact with the server: ${err.message}`;
        }
      }, 1000);
    },

    async reloadAfterJob() {
      try { this.tenants = (await getJson('/api/tenants')) ?? this.tenants; } catch { /* keep the list */ }
      await this.loadTenant(this.tenant);
      this.jobNote = 'The job finished. The views show the files it wrote, if any (see its summary).';
    },

    // ------------------------------------------------------------ setup wizard
    parsedWorkspace: text => parseWorkspaceId(text),
    get setupSteps() { return SETUP_STEPS; },
    get permissions() { return PERMISSIONS; },
    get collectStages() { return COLLECT_STAGES; },
    /** The step in the URL; #/setup alone starts at the welcome step on a fresh install, else at the app step. */
    get setupStep() {
      const step = this.route.param;
      if (SETUP_STEPS.some(s => s.key === step)) return step;
      return this.tenants.some(t => !t.demo) ? 'app' : 'welcome';
    },
    get setupIndex() { return SETUP_STEPS.findIndex(s => s.key === this.setupStep); },
    get setupTenant() { return this.tenants.find(t => t.alias === this.setup.alias) ?? null; },
    get demoTenant() { return this.tenants.find(t => t.demo) ?? null; },
    /** Step indicator: done steps link back, the current one is marked, later ones are plain text. */
    stepState(index) {
      return index < this.setupIndex ? 'is-done' : index === this.setupIndex ? 'is-current' : '';
    },
    stepHref(index) {
      return index < this.setupIndex && (index < 2 || this.setup.alias) ? `#/setup/${SETUP_STEPS[index].key}` : null;
    },
    /** Sidebar "Add tenant": a new wizard run, with an empty form. */
    startNewTenant() {
      this.setup.alias = null;
      remember('setupTenant', '');
      this.setup.form = { signIn: 'own-app', tenant: '', clientId: '', displayName: '', alias: '', aliasTouched: false };
      this.setup.submitted = false;
      this.setup.error = null;
      this.setup.lookup = { busy: false, input: '', tenantId: null, error: null };
      this.go(this.tenants.some(t => !t.demo) ? '#/setup/app' : '#/setup/welcome');
    },
    /** "Explore with demo data": the read-only sample tenant, remembered so the wizard does not come back on every load. */
    async exploreDemo() {
      if (!this.demoTenant) return;
      remember('explored', '1');
      await this.loadTenant(this.demoTenant.alias);
      this.go('#/coverage');
    },

    // ---- step 2: app registration
    /** Back from a later step: show what was saved for the tenant being set up. */
    fillAppForm() {
      const t = this.setup.alias && this.tenant === this.setup.alias ? this.docs.tenant : null;
      if (!t || this.setup.form.tenant) return;
      this.setup.form = { signIn: signInOf(t), tenant: t.tenantId ?? '', clientId: t.auth?.clientId ?? '', displayName: t.displayName ?? t.alias, alias: t.alias, aliasTouched: true };
    },
    syncSetupAlias() {
      if (!this.setup.form.aliasTouched) this.setup.form.alias = slug(this.setup.form.displayName);
    },
    /** Tenant field: a GUID as is; a domain (contoso.onmicrosoft.com) is looked up anonymously at Entra ID. */
    async lookupTenant() {
      const input = this.setup.form.tenant.trim();
      const lookup = this.setup.lookup;
      if (GUID.test(input) || !input.includes('.')) { this.setup.lookup = { busy: false, input, tenantId: null, error: null }; return; }
      if (lookup.input === input && (lookup.tenantId || lookup.error)) return;
      this.setup.lookup = { busy: true, input, tenantId: null, error: null };
      try {
        const { data, problem } = await getJsonOrProblem(`/api/lookup-tenant?domain=${encodeURIComponent(input)}`);
        if (this.setup.form.tenant.trim() !== input) return; // typed on meanwhile
        this.setup.lookup = { busy: false, input, tenantId: data?.tenantId ?? null, error: problem };
      } catch (err) {
        this.setup.lookup = { busy: false, input, tenantId: null, error: err.message };
      }
    },
    /** The tenant id to save: typed as a GUID, or resolved from the domain. */
    get setupTenantId() {
      const input = this.setup.form.tenant.trim();
      if (GUID.test(input)) return input.toLowerCase();
      return this.setup.lookup.input === input ? this.setup.lookup.tenantId : null;
    },
    /** Same checks as the server's TenantOperation.Prepare, shown after the first Continue. */
    get setupErrors() {
      const f = this.setup.form;
      const errors = {};
      if (!this.setup.submitted) return errors;
      const input = f.tenant.trim();
      if (!input) errors.tenant = 'Enter the tenant ID, or a domain of the tenant such as contoso.onmicrosoft.com.';
      else if (!GUID.test(input) && !input.includes('.')) errors.tenant = 'The tenant ID is a GUID (Entra admin center → Overview → Tenant ID), or enter a domain such as contoso.onmicrosoft.com.';
      else if (!GUID.test(input) && this.setup.lookup.input === input && this.setup.lookup.error) errors.tenant = this.setup.lookup.error;
      if (f.signIn === 'own-app' && !GUID.test(f.clientId.trim())) errors.clientId = 'The client ID is the Application (client) ID of your app registration, a GUID.';
      if (!/^[a-z0-9-]+$/.test(f.alias)) errors.alias = 'Use lowercase letters, digits and dashes.';
      // Another real tenant's alias is for the server to judge: the same tenant again (reconnect) is fine.
      else if (this.tenants.some(t => t.alias === f.alias && t.demo)) errors.alias = 'This alias is used by the demo data. Pick another one.';
      return errors;
    },
    async submitApp() {
      this.setup.submitted = true;
      this.setup.error = null;
      if (this.setup.saving) return;
      if (!GUID.test(this.setup.form.tenant.trim())) await this.lookupTenant();
      if (Object.keys(this.setupErrors).length || !this.setupTenantId) return;
      const f = this.setup.form;
      this.setup.saving = true;
      try {
        await apiSend('POST', '/api/tenants', {
          alias: f.alias, tenantId: this.setupTenantId, signIn: f.signIn, displayName: f.displayName.trim() || null,
          clientId: f.signIn === 'own-app' ? f.clientId.trim() : null,
        });
        this.setup.alias = f.alias;
        remember('setupTenant', f.alias);
        this.tenants = (await getJson('/api/tenants')) ?? this.tenants;
        await this.loadTenant(f.alias);
        this.go('#/setup/signin');
      } catch (err) {
        this.setup.error = err.message;
      } finally {
        this.setup.saving = false;
      }
    },

    // ---- step 3: sign in
    /** The last sign-in result, when it is about the tenant being set up (or an admin consent, which has no tenant). */
    get setupNotice() {
      const n = this.signInNotice;
      return n && (n.alias === this.setup.alias || n.alias == null) ? n : null;
    },

    // ---- step 4: workspaces
    async discoverWorkspaces() {
      const d = this.setup.discover;
      Object.assign(d, { busy: true, loaded: false, alias: this.setup.alias, error: null, status: null, result: null, selected: {}, none: false });
      try {
        const response = await fetch(`/api/tenants/${encodeURIComponent(this.setup.alias)}/discover`, { cache: 'no-store' });
        const data = await response.json().catch(() => null);
        if (!response.ok) { d.error = data?.error ?? `HTTP ${response.status}`; d.status = response.status; return; }
        d.result = data;
        // Preselect what tenant.json has; on a first run every workspace with Microsoft Sentinel.
        const saved = this.docs.tenant?.workspaces;
        for (const w of data.workspaces)
          d.selected[w.workspaceId] = saved ? saved.some(s => s.workspaceId === w.workspaceId) : w.sentinel === 'enabled';
        d.none = Array.isArray(saved) && saved.length === 0;
        // Saved workspaces that discovery did not list (role on the workspace only) stay, as manual entries.
        d.manualIds = (saved ?? []).filter(s => !data.workspaces.some(w => w.workspaceId === s.workspaceId)).map(armWorkspaceId);
      } catch (err) {
        d.error = err.message;
      } finally {
        d.busy = false;
        d.loaded = true;
      }
    },
    get discoveredSentinel() { return (this.setup.discover.result?.workspaces ?? []).filter(w => w.sentinel !== 'notEnabled'); },
    get discoveredOther() { return (this.setup.discover.result?.workspaces ?? []).filter(w => w.sentinel === 'notEnabled'); },
    get selectedWorkspaceIds() {
      const d = this.setup.discover;
      const picked = (d.result?.workspaces ?? []).filter(w => d.selected[w.workspaceId]).map(armWorkspaceId);
      return [...picked, ...d.manualIds];
    },
    toggleNoWorkspace() {
      if (this.setup.discover.none) { this.setup.discover.selected = {}; this.setup.discover.manualIds = []; }
    },
    addManualWorkspace() {
      const d = this.setup.discover;
      const parsed = parseWorkspaceId(d.manual);
      if (!parsed) return;
      const id = `/subscriptions/${parsed.sub}/resourceGroups/${parsed.rg}/providers/Microsoft.OperationalInsights/workspaces/${parsed.name}`;
      if (!d.manualIds.includes(id)) d.manualIds.push(id);
      d.manual = '';
      d.none = false;
    },
    async saveWorkspaces() {
      const d = this.setup.discover;
      d.error = null;
      const ids = d.none ? [] : this.selectedWorkspaceIds;
      if (!d.none && !ids.length) { d.error = 'Select at least one workspace, or choose No Sentinel workspace.'; return; }
      this.setup.saving = true;
      try {
        await apiSend('PUT', `/api/tenants/${encodeURIComponent(this.setup.alias)}/workspaces`, { workspaces: ids });
        this.tenants = (await getJson('/api/tenants')) ?? this.tenants;
        await this.loadTenant(this.setup.alias);
        this.go('#/setup/collect');
      } catch (err) {
        d.error = err.message;
      } finally {
        this.setup.saving = false;
      }
    },
    /** Display: "law-sentinel in rg-sec" for a manual entry. */
    manualLabel(id) {
      const p = parseWorkspaceId(id);
      return p ? `${p.name} in ${p.rg}` : id;
    },

    // ---- step 5: collect
    async startCollection() {
      this.jobError = null;
      const c = this.setup.collect;
      try {
        await apiSend('PUT', `/api/tenants/${encodeURIComponent(this.setup.alias)}/settings`, {
          defaults: { activityDays: Number(c.activityDays), xdrActivityDays: Number(c.xdrActivityDays) },
        });
      } catch (err) {
        this.jobError = err.message;
        return;
      }
      await this.startJob('refresh');
    },
    /** The collect step shows the job only while it belongs to this tenant and is a collection. */
    get setupJob() {
      const job = this.job;
      return job && job.tenant === this.setup.alias && ['refresh', 'collect'].includes(job.kind) ? job : null;
    },

    // ---- step 6: done
    get doneTiles() {
      const counts = this.docs.inventory?.counts;
      // Counts come from the engine (inventory.counts); the UI only shows them.
      return [
        { label: 'Workspace tables', value: counts?.workspaceTables, icon: 'table', tone: 'tone-info' },
        { label: 'Workspace tables with data', value: counts?.workspaceTablesWithData, icon: 'database', tone: 'tone-info' },
        { label: 'Defender XDR tables', value: counts?.xdrTables, icon: 'shield', tone: 'tone-info' },
        { label: 'Defender XDR tables with data', value: counts?.xdrTablesWithData, icon: 'activity', tone: 'tone-info' },
      ];
    },
    finishSetup(hash) {
      remember('setupTenant', '');
      this.go(hash);
    },

    // ------------------------------------------------------------ settings
    get baselineLayers() { return BASELINE_LAYERS; },
    fillSettingsForm() {
      const t = this.docs.tenant;
      this.settingsMessage = null;
      this.settingsError = null;
      this.removeConfirm = '';
      this.removeOpen = false;
      // A copy of the compared profiles: the checkboxes edit the form, not the loaded tenant document.
      this.settingsForm = { displayName: t?.displayName ?? this.tenant ?? '', ...DEFAULTS, profile: '', ...(t?.defaults ?? {}),
        compareProfiles: [...(t?.defaults?.compareProfiles ?? [])] };
    },
    /** Choosing a profile headlines its layer; clearing it falls back to Recommended. */
    settingsProfileChanged() {
      const f = this.settingsForm;
      if (f.profile && (this.profiles.find(p => p.id === f.profile)?.layerTables ?? 0) > 0) f.baselineLayer = 'profile';
      else if (!f.profile && f.baselineLayer === 'profile') f.baselineLayer = 'recommended';
    },
    async saveSettings() {
      this.settingsMessage = null;
      this.settingsError = null;
      const f = this.settingsForm;
      const current = { ...DEFAULTS, profile: '', ...(this.docs.tenant?.defaults ?? {}) };
      // The main profile is never compared with itself.
      const compare = (f.compareProfiles ?? []).filter(id => id !== f.profile);
      // All three only change the assessment: assess again right away.
      const layerChanged = f.baselineLayer !== current.baselineLayer || (f.profile || '') !== (current.profile || '')
        || JSON.stringify([...compare].sort()) !== JSON.stringify([...(current.compareProfiles ?? [])].sort());
      try {
        await apiSend('PUT', `/api/tenants/${encodeURIComponent(this.tenant)}/settings`, {
          displayName: f.displayName.trim() || null,
          defaults: {
            activityDays: Number(f.activityDays), recentDays: Number(f.recentDays), xdrActivityDays: Number(f.xdrActivityDays),
            baselineLayer: f.baselineLayer, probeEmptyTables: !!f.probeEmptyTables, probeLowCostPlans: !!f.probeLowCostPlans,
            profile: f.profile || '', compareProfiles: compare,
          },
        });
        this.tenants = (await getJson('/api/tenants')) ?? this.tenants;
        await this.loadTenant(this.tenant);
        this.fillSettingsForm();
        // The layer only changes the assessment: assess again now; the windows and probes apply to the next collection.
        if (layerChanged && this.docs.inventory && !this.jobRunning) {
          await this.startJob('assess');
          this.settingsMessage = 'Settings saved. Assessing again with the new layer or profiles; the windows and probes apply to the next collection.';
        } else {
          this.settingsMessage = 'Settings saved. The windows and probes apply to the next collection; the layer to the next assessment.';
        }
      } catch (err) {
        this.settingsError = err.message;
      }
    },
    async signOut() {
      this.settingsError = null;
      try {
        await apiSend('POST', `/auth/logout?tenant=${encodeURIComponent(this.tenant)}`);
        const [tenants, session] = await Promise.all([getJson('/api/tenants'), loadSession(true)]);
        this.tenants = tenants ?? this.tenants;
        this.session = session ?? this.session;
        this.settingsMessage = 'Signed out. Collected data stays available; sign in again to collect.';
      } catch (err) {
        this.settingsError = err.message;
      }
    },
    async collectAgain() {
      this.go('#/data');
      await this.startJob('refresh');
    },
    /** The wizard's app step for the same alias and tenant ID; the rest follows from there. */
    reconnectTenant() {
      const t = this.docs.tenant;
      this.setup.alias = this.tenant;
      remember('setupTenant', this.tenant);
      this.setup.form = { signIn: signInOf(t), tenant: t?.tenantId ?? '', clientId: t?.auth?.clientId ?? '', displayName: t?.displayName ?? this.tenant, alias: this.tenant, aliasTouched: true };
      this.setup.submitted = false;
      this.setup.error = null;
      this.go('#/setup/app');
    },
    /** Edit the workspaces with the wizard's workspace step. */
    editWorkspaces() {
      this.setup.alias = this.tenant;
      remember('setupTenant', this.tenant);
      if (this.signedOut) { this.go('#/setup/signin'); return; }
      this.setup.discover.loaded = false;
      this.go('#/setup/workspaces');
    },
    async removeTenant() {
      const alias = this.tenant;
      if (this.removeConfirm !== alias) return;
      this.settingsError = null;
      try {
        await apiSend('DELETE', `/api/tenants/${encodeURIComponent(alias)}`);
        this.tenants = (await getJson('/api/tenants')) ?? [];
        if (this.setup.alias === alias) this.setup.alias = null;
        remember('tenant', '');
        const next = this.tenants.find(t => !t.demo) ?? this.tenants[0];
        this.tenant = null;
        this.docs = {};
        if (next) {
          await this.loadTenant(next.alias);
          this.go('#/coverage');
        } else {
          this.go('#/setup/welcome');
        }
      } catch (err) {
        this.settingsError = err.message;
      }
    },
    /** Empty states: collect from the tenant now (Data shows the progress). */
    async collectNow() {
      if (this.signedOut) { this.signIn(this.tenant, 'data'); return; }
      this.go('#/data');
      await this.startJob('refresh');
    },
  }));
});
