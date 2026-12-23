# Changelog

All notable changes to Log Source Prioritization are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The release workflow copies the section of a version
into its GitHub Release.

## [Unreleased]

### Added

### Changed

## [0.1.0-beta.6] - 2026-12-23

Ships the Log Baseline by Truls (infernux.no), data version 0.5.1 (revision `dcfa046`), CC BY 4.0,
unmodified, and an extract of MITRE ATT&CK® Enterprise 20.1, both unchanged since 0.1.0-beta.1.

### Changed

- Coverage: the layer and domain charts grow with their rows, so compared profiles no longer squeeze the
  labels onto each other and away from their bars.

## [0.1.0-beta.5] - 2026-12-23

Ships the Log Baseline by Truls (infernux.no), data version 0.5.1 (revision `dcfa046`), CC BY 4.0,
unmodified, and an extract of MITRE ATT&CK® Enterprise 20.1, both unchanged since 0.1.0-beta.1.

### Changed

- Coverage: a figure with tables marked as configured now reads "10 of 16 · 62.5 % · incl. 3 configured,
  no data". It used to read "10 of 16 · 3 configured, no data", which looked as if the 3 came on top of
  the 10. The chart rows get a short label that is no longer cut off, the full text stays in the tooltip,
  and the layer panel says covered = active + stale + configured.
- Tables: the layer filter lists every compared profile with a layer, also for an assessment made before
  compared profiles kept their tables. Such a list is empty, with a banner and an **Assess again** button.

## [0.1.0-beta.4] - 2026-12-23

Ships the Log Baseline by Truls (infernux.no), data version 0.5.1 (revision `dcfa046`), CC BY 4.0,
unmodified, and an extract of MITRE ATT&CK® Enterprise 20.1, both unchanged since 0.1.0-beta.1.

### Added

- Compare profiles: a compared profile's chart row and layer count open **Tables** on its layer
  (`layer=compare:<id>`, also in the layer filter), listing its tables as that profile's own run assessed
  them (`profiles[].tables` in `assessment.json`).

### Changed

- Coverage, the CLI summary and the report: when tables have fewer log sources than expected, the figure
  next to "short of log sources" now reads "N covered" instead of "N with data", because it includes stale
  tables and tables marked as configured without data. A test confirms that configured tables count in the
  percentage of layers, domains and value rules (13 of 16, not 10 of 16).
- A status segment of the layer chart now lists only tables of connectors in use or expected (new
  **Connector applies** filter, `applies=1`), which is what the chart counts. Before, a table of an unknown
  connector in a profile layer (or in the hunting schema) also showed up under "Not collected".

## [0.1.0-beta.3] - 2026-12-23

Ships the Log Baseline by Truls (infernux.no), data version 0.5.1 (revision `dcfa046`), CC BY 4.0,
unmodified, and an extract of MITRE ATT&CK® Enterprise 20.1, both unchanged since 0.1.0-beta.1.

### Added

- Compare profiles: in **Settings**, besides the main profile, a tenant can be compared with up to 10
  other profiles (`tenant.defaults.compareProfiles`). Each one is assessed as if it were the main profile.
  Coverage shows the layer of every profile by name next to the Log Baseline's layers, plus a **Profiles**
  table with each profile's layer coverage (counts and share), coverage index and number of
  recommendations, with **Make main** to switch. Tables and recommendations stay those of the main profile.
  `assessment.json` has a new `profiles` list (main first); the job log, the report and the footer
  attribution list the compared profiles too. A profile that a tenant compares with counts as in use, so it
  cannot be deleted.

### Changed

- Profiles are shown by name instead of "your profile": in Coverage, Tables, Settings, the report, the
  connector reasons ("Microsoft connector with tables in the layer of profile 'X'") and the score factor
  ("Layer of profile 'X'").
- The profile editor opens an existing profile on every Log Baseline table, as it does for a new one;
  "In this profile" is a filter.

## [0.1.0-beta.2] - 2026-12-04

Ships the Log Baseline by Truls (infernux.no), data version 0.5.1 (revision `dcfa046`), CC BY 4.0,
unmodified, and an extract of MITRE ATT&CK® Enterprise 20.1, both unchanged since 0.1.0-beta.1.

### Added

- Quiet tables: in **Tables**, **Mark as configured for ingestion** records that a table (or a product
  inside `CommonSecurityLog` / `Syslog`) is set up even though it rarely receives data, with an optional
  note (`applicability.json` `configuredTables`). Without data in the window the table gets the new status
  **Configured, no data**: it counts as covered, gets no collect recommendation, and every coverage figure
  says how many tables are configured without data (layers, domains, value rules, status counts, connectors,
  charts, CSV exports and the report). With older data it counts as active instead of stale, like the
  baseline's low-cadence tables. Data the collect finds always wins. A marked table makes its connector in
  use, unless you marked the connector not in use. The demo tenant marks `AADProvisioningLogs`.

- ATT&CK: **Export PNG** saves the matrix as shown (the selected domain, platform, search and whether
  techniques out of scope are shown) as a PNG, in light colours whatever the app's theme, for a document
  or a slide. The picture has the counts, the legend, what "covered in theory" means, MITRE's copyright
  notice and license, the not-affiliated line and the Log Baseline attribution. It is drawn in the
  browser; nothing is sent anywhere.
- Report: the last assessment of a tenant as one self-contained HTML page (no scripts, nothing loaded
  from elsewhere), to read, print as PDF or keep as a file. It has a summary, the coverage details
  (per layer, domain and value rule, the ATT&CK data components not covered), the MITRE ATT&CK®
  overview (techniques covered in theory per tactic and per domain, the techniques in scope per tactic,
  and the techniques within reach with the tables that would provide their missing data), every
  connector in use, expected, to confirm or not in use with its tables and their status, tier,
  retention, billable GB and last data, and the open recommendations, questions and data lake
  candidates. It carries the Log Baseline attribution and MITRE's notice and license. Open it with
  **Report** in the top bar (or download it next to it), from `GET /api/tenants/{alias}/report`
  (`?download=1` for the file), or write it with `logpriority report --tenant <alias> [--out <file>]`.
  The engine renders it from `assessment.json`; nothing is recomputed.
- Expected log sources. Tables that collect from many senders (Windows and syslog hosts, CEF devices,
  subscriptions, Azure resources, AWS accounts, Defender for Endpoint devices) now show how many distinct
  senders sent data, from a new seventh collect stage, **Log sources** (counts only, never names; Basic and
  Auxiliary tables only with the billed probes on). In the Tables view you set how many should send, per
  table or per product inside `CommonSecurityLog` / `Syslog` (stored in `applicability.json` as
  `expectedSources`). A covered table with fewer senders counts only for its share (sending / expected):
  layer, domain and value-rule coverage show an *effective* figure and their percentages use it, the coverage
  index weighs the table by its share, and a new recommendation kind, **Missing sources**, scores the
  missing share of the value and layer points (+15 for the kind). A table whose senders were not counted
  is never a gap. The report shows the sources per table and the effective figures. Coverage and Tables
  say when the assessment is from an earlier version and offer **Collect and assess**.

### Changed

- Coverage percentages are effective / applicable; without expected log sources that is the same as
  before. `summary.index.coveredWeight` is a number with one decimal.

## [0.1.0-beta.1] - 2026-11-17

First public beta. Ships the Log Baseline by Truls (infernux.no), data version 0.5.1 (revision
`dcfa046`), CC BY 4.0, unmodified, and an extract of MITRE ATT&CK® Enterprise 20.1 (© The MITRE
Corporation, used under the ATT&CK Terms of Use).

### Added

- Container image `ghcr.io/cerberus-cyber-consulting/logsourceprioritization` for linux/amd64 and
  linux/arm64: non-root, no shell, read-only root filesystem in the documented run command, health
  check. Release images carry an SBOM and provenance, are signed with cosign (keyless) and have a
  GitHub build attestation. `compose.yaml` runs the same configuration.
- Documentation site at <https://logsources.cerberuscyberconsulting.com>: quick start, setup guide,
  first run, baseline and methodology (statuses, coverage metrics, every scoring weight with its
  reason, ATT&CK techniques in theory, profiles), troubleshooting, privacy, security and license.
- Application shell: browser sign-in (authorization code with PKCE, tokens in memory only), setup
  wizard, background jobs with stages, per-tenant JSON storage, settings page, request guard and
  the daily release check. Listens on port 5181.
- Three delegated permissions only: Microsoft Graph `ThreatHunting.Read.All`, Azure Service
  Management `user_impersonation` and Log Analytics `Data.Read`. `tools/New-LspAppRegistration.ps1`
  creates an app registration with exactly these.
- Data contract per tenant: `tenant.json`, `inventory.json`, `applicability.json` (your decisions,
  written on request) and `assessment.json`; baseline profiles shared by tenants in `_profiles/`. Each
  with a JSON Schema in `schemas/`.
- Jobs `collect`, `assess` and `refresh` (collect, then assess).
- Collect from the tenant into `inventory.json`, in six stages shown as they run:
  - **Workspace tables**: every table of each selected workspace with its plan, retention (tables
    that inherit the workspace retention resolved to it), type and solutions. Restored and search-job
    tables are left out and counted.
  - **Workspace ingestion**: one `Usage` query per workspace gives the volume (GB, billable GB, last
    7 days), first and last hour with data and the number of days with data per table.
  - **Table probes**: tables the Usage table does not report, that are in the Log Baseline or custom
    (`_CL`), are counted with a cheap query, 20 at a time; a batch that fails is split to find the
    one table that breaks it. Basic and Auxiliary tables are only probed when turned on in Settings,
    one per query, because those queries are billed per GB scanned.
  - **Shared table sources**: for `CommonSecurityLog` and `Syslog` with data, one query per
    workspace attributes rows to the products the Log Baseline lists (Fortinet FortiGate, Cisco ISE,
    …): rows, GB and last row per source. A row counts for the first source whose filter matches.
    The biggest groups of rows that match no source are listed by vendor and product (Syslog: facility
    and process). Each filter from the baseline is checked with Microsoft's KQL parser first: only a
    plain condition on the table's columns is used; any other filter is skipped and reported, the
    other sources still count. Basic and Auxiliary tables are scanned only when the billed probes are
    turned on.
  - **Defender XDR tables**: the advanced hunting schema; a table counts as Defender XDR when the
    Log Baseline marks it so or no selected workspace has it.
  - **Defender XDR activity**: row count and newest row per table over the Defender XDR window,
    10 tables per query. When advanced hunting is throttled the job waits as the service asks, up to
    2 minutes, then reports the stage as failed and keeps what it measured.
  A Defender XDR table with data in a workspace is recorded as streamed there, with its plan and
  retention. A source your account may not read fails its own stage (or its own workspace) with the
  missing role; the rest is collected and written. If neither the workspace tables nor the Defender
  XDR tables can be read, nothing is written. `inventory.json` is written once, at the end.
- The Data page and the wizard's last step show how many tables were found and how many received
  data, and the warnings of the last collection.
- Tenant settings: activity window, recent window, Defender XDR window, baseline layer, and whether
  to probe tables (Basic and Auxiliary probes are off by default: they are billed per GB scanned).
- Command line: `logpriority assess --tenant <alias> [--baseline <dir>] [--profile <id|file>]`,
  `logpriority baseline info` and `logpriority profile list | check <id> | import <file>`.
- **Coverage**: the selected layer's coverage, the coverage index (with what it means), connectors in
  use, P1 recommendations, stale tables and open questions; coverage per layer and per domain as
  charts (select a segment to see its tables, or read the same figures as a table), coverage per value
  rule, the top 5 recommendations, and every ATT&CK data component the Log Baseline names, grouped by
  data source: covered (with the tables that provide it), not covered (with the tables that would),
  not measured, and not applicable (how many baseline tables provide it, with examples and their
  connectors), with filters per state. Counts come first, percentages next to them.
- **Recommendations**: ranked P1–P3 with every factor of the score under "Why this rank"; filters by
  priority, kind, domain and text; dismiss with a reason (kept in `applicability.json`, the
  recommendation stays visible as dismissed and can be restored); data lake candidates by billable GB
  on their own tab; the open questions on a third tab. CSV export.
- **Tables**: every table that matters for the tenant with status, tier and retention against the
  baseline's, billable GB, last data and findings; filters on every column, sorting, CSV export. The
  detail panel keeps what the baseline says apart from what this tenant does, lists the sources inside
  CommonSecurityLog and Syslog with the rows no source matched, and links to the recommendations.
  Tables that receive data but are not in the baseline can be classified (Log Horizon format).
- **Sources**: connectors grouped as questions, in use, expected, unknown (by domain) and not in use,
  searchable by name and baseline keywords. Mark a connector in use or not in use with a note; changes
  are saved together with the Save button and assessed right away.
- Nav badges for P1 recommendations and open questions. The Log Baseline attribution and its
  author's caveat under every assessment view.
- Light and dark theme: follows the system, or choose in Settings → Appearance (this browser only).
  Both are checked for contrast, including the coverage status colours.
- The page and its files are checked on every load (no-cache with an ETag; unchanged files answer
  304), so after an upgrade the browser never keeps running the previous version.
- Changing the baseline layer in Settings assesses again at once.
- The Log Baseline by Truls (infernux.no), data version 0.5.1 (revision `dcfa046`), CC BY 4.0, ships
  with the app in `baseline/log-baseline/`, unmodified. Its checksums are verified when the app
  starts; a changed or missing file stops the start and names the file. `LOGPRIORITY_BASELINE`
  points at another snapshot folder.
- `GET /api/baseline`: the baseline's version, attribution, layers, domains, tables, shared-table
  sources and connectors with their keywords for the UI. `logpriority baseline info` prints the revision, versions, counts and
  attribution.
- The Baseline view shows the vendored snapshot (revision, versions, counts, layer sizes) with its
  attribution and the author's caveat, the value rules C1–C9 and tier rules T1–T5, and the tables each
  layer adds.
- `tools/Update-Baseline.ps1` vendors a pinned revision of the Log Baseline, checks it against its
  manifest and lists what changed (tables added, removed, reclassified, tier and retention changes).
- `baseline-extensions/resource-dependence.json`: Log Source Prioritization's own list of connectors
  that only apply when an Azure resource exists (Azure Firewall, Application Gateway, Key Vault,
  Storage, Azure SQL, resources logging to `AzureDiagnostics`).
- Assessment: `assessment.json` compares the inventory with the Log Baseline and your decisions.
  It runs after every collection (`refresh`), as an `assess` job, and from the command line. It
  reads only files and gives the same result for the same input.
  - **Applicability per connector**: in use (its tables receive data, or you said so), not in use
    (you said so), expected (a Microsoft connector in the selected baseline layer), to confirm (a
    layer connector that needs an Azure resource, such as Azure Firewall) or unknown. Coverage only
    counts connectors that are in use or expected. Marking a connector not in use while its tables
    receive data gives a warning.
  - **Status per table**: active, stale (data in the activity window, none in the recent window),
    not collected, not measured (never counted as a gap) or not applicable. Tables that are quiet by
    nature (alerts, snapshots, indicators, admin actions, low volume) count as active with data
    anywhere in the window. Defender XDR tables take their status from advanced hunting; a table
    with no rows there usually means the product is not deployed or licensed; it names a workspace
    only when it is streamed there with data (Azure defines these tables in every Sentinel
    workspace, streamed or not). Sentinel platform tables never count as missing coverage.
  - **Findings**: an analytics table on Basic or the data lake (near-real-time rules cannot use it),
    retention below the baseline's, a Defender XDR table kept only 30 days, a legacy or deprecated
    table still in use, and data lake candidates (from 10 billable GB per 30 days).
  - **Coverage** for the Minimum, Recommended and Plus layers, per domain, per value rule (C1–C8),
    for ATT&CK data components, and a coverage index weighted by value rule. Every percentage comes
    with its counts; a domain without applicable sources shows no percentage.
  - **Recommendations** to collect, fix, change tier, extend retention or migrate, ranked P1–P3 by a
    score whose every factor is listed. The weights are Log Source Prioritization's own starting
    values, to be calibrated on real tenants. Defender XDR tables to stream to Sentinel are grouped
    per product. Data lake candidates are a separate list, never ranked with security gaps.
    Dismissed recommendations keep their id across runs and stay in the file, flagged.
  - **Questions**: layer connectors that need an Azure resource, and connectors whose vendor appears
    in the CommonSecurityLog or Syslog rows no source matched.
  - Tables with data that the baseline does not know are listed as unclassified.
- Saving `applicability.json` checks connector names against the baseline and custom
  classifications (Log Horizon format) against the baseline's field values; unknown names are refused.
- Demo tenant "Contoso (demo)" with two workspaces, Defender XDR tables, shared-table sources, a few
  decisions and a dismissal; its `assessment.json` is generated by `logpriority assess`.
- **Tables** also shows the volume the Log Baseline expects for each table (low, medium, high, very
  high) under the billable GB, so the measured and the expected volume sit side by side: a filter on
  it, the volume and its driver in the detail panel and two CSV columns. `assessment.json` carries
  `volumeClass` and `volumeDriver` per table; your own classification of a table can set the volume.
- **Profiles**: your own baseline on top of the Log Baseline, shared by every tenant that selects it
  in Settings. A profile holds only changes: a layer of its own, per-table changes to classification,
  value rule, tier, tier rule, retention, volume, domain or status, and tables the baseline does not
  have. The Log Baseline stays unmodified, and a newer baseline keeps applying to everything a
  profile does not touch.
  - The **Profiles** page lists them (contents, baseline version, the tenants that use them) and edits
    them: start from Minimum, Recommended or Plus, tick tables into the profile's layer, change a
    table's fields with the baseline's value shown next to each, add a note. Import and export as
    JSON; deleting a profile a tenant uses is refused.
  - After a baseline change a profile lists what to review: changes the baseline now makes as well,
    fields the baseline changed to a third value (take the baseline's or keep yours) and tables that
    are gone.
  - The assessment reports coverage for the profile's layer next to the baseline's layers, and a
    tenant can headline it. Microsoft connectors with tables in it are expected. In the score a gap
    in it weighs +20 (Minimum +25, Recommended +15, Plus +8; the higher one counts). The methodology
    page lists the factor and its reason.
  - Coverage, Recommendations and Tables say which profile was used, that it is adapted from the Log
    Baseline (CC BY 4.0) and what it changed; the Tables view shows the baseline's value next to the
    profile's. An exported profile carries the same attribution.
  - `logpriority assess --profile <id|file>`, `logpriority profile list | check <id> | import <file>`.
  - Stored in the data folder under `_profiles/` (`schemas/profile.schema.json`); `assessment.json`
    records the profile (id, name, SHA-256, counts) and per table `inProfileLayer`, `profileChanges`
    and `profileAdded`; `tenant.json` has `defaults.profile`, and `baselineLayer` accepts `profile`.

- **ATT&CK** view: theoretical MITRE ATT&CK® technique coverage from the data components your sources
  provide, by MITRE's own mapping (detection strategies and their analytics, ATT&CK v18 and later), for
  all domains or per Log Baseline domain. Only techniques in scope count: one of their analytics can
  be served entirely by the applicable tables (connectors in use or expected) of the selected domain.
  A technique in scope is covered in theory when one analytic has every data component it needs
  covered, partial when some are; the rest of the scope is within reach once the applicable tables
  that are not collected are. Techniques out of scope (data none of the domain's sources provide) are
  left out and shown on request. Domain buttons with "covered/in scope", tiles, a matrix by tactic
  with counts per tactic, a platform filter and search; the detail lists the technique's analytics
  with the state of each data component in the domain and the tables behind it, its sub-techniques
  and the link to attack.mitre.org. A component the selected domain does not provide says why: only in
  another domain (which domain and tables), no applicable source at all, or no Log Baseline table.
  - Ships an extract of MITRE ATT&CK Enterprise 20.1 in `attack/enterprise-attack.json`, made by
    `tools/Update-Attack.ps1` (never downloaded at runtime), with MITRE's copyright designation and
    license (THIRD-PARTY-NOTICES.md, `licenses/MITRE-ATTACK.txt`, the view's footer). `GET /api/attack`
    serves it. ATT&CK® is a registered trademark of The MITRE Corporation; Log Source Prioritization is
    not affiliated with or endorsed by MITRE.
  - `assessment.json` adds `techniques.scopes`: for all domains and per domain, the counts for
    techniques and sub-techniques (in scope, covered, partial, out of scope), per tactic, the ATT&CK
    data components with their state and tables, and the ids that are covered, partial or not covered.
  - `baseline-extensions/attack-component-aliases.json` maps the two Log Baseline component names that
    differ from ATT&CK's current names.


[Unreleased]: https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization/compare/v0.1.0-beta.1...HEAD
[0.1.0-beta.1]: https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization/releases/tag/v0.1.0-beta.1
