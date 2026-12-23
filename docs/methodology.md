---
title: Baseline and methodology
eyebrow: Reference
lede: What Log Source Prioritization compares your tenant with, how it decides whether a table receives data, how coverage is counted and how recommendations are ranked.
description: The Log Baseline, table statuses, coverage metrics, the coverage index and the scoring of recommendations in Log Source Prioritization, with every weight and its reason.
---

## The Log Baseline

Coverage is measured against the [Log Baseline](https://baseline.infernux.no) by Truls
(infernux.no), published at <https://github.com/lnfernux/log-baseline> under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It classifies Microsoft Sentinel and
Defender XDR tables: which connector writes them, whether they are primary (security evidence) or
secondary (health, metrics, inventory), a **value rule** (C1–C9: why the table matters), a **tier
rule** (T1–T5: why it belongs on the analytics tier or the data lake), a recommended tier and
retention, a domain, ATT&CK data components, and three **layers**:

- **Minimum**: a small set of tables every environment should have;
- **Recommended**: the default for an assessment;
- **Plus**: for environments that want more depth.

Log Source Prioritization ships one snapshot of the baseline with each release, **unmodified**: its
checksums are verified when the app starts. The revision and data version are on the **Baseline**
page of the app and in
[THIRD-PARTY-NOTICES.md](https://github.com/{{ site.repository }}/blob/main/THIRD-PARTY-NOTICES.md).
A newer baseline comes with a new release; the app never downloads it at runtime.

The classification is the baseline author's. In the author's words it is generic and AI-assisted
with partial human review, and the context of your environment takes precedence. Everything below,
the statuses, coverage figures and priorities, is Log Source Prioritization's own logic, not the
baseline's.

{% assign shot = site.static_files | where: "path", "/assets/img/screens/baseline.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/baseline.png' | relative_url }}" alt="Baseline page with demo data: the vendored snapshot with its revision and counts, the attribution, and the value and tier rules" width="1440" height="900" loading="lazy"></div>
{% endif %}

Log Source Prioritization adds one file of its own, kept apart from the baseline:
`baseline-extensions/resource-dependence.json`, the connectors that only apply when an Azure resource
exists (Azure Firewall, Application Gateway, Key Vault, Storage, Azure SQL, resources that log to
`AzureDiagnostics`).

## Which connectors count

Most of the baseline's connectors are third-party products a given tenant does not run, so coverage
is only counted over the connectors that apply. Each connector gets one state:

| State | When |
|---|---|
| In use | one of its tables (or its source in `CommonSecurityLog` / `Syslog`) received data, or you marked it in use, or you marked one of its tables as configured for ingestion |
| Expected | a Microsoft connector with tables in the selected layer that does not depend on an Azure resource: it applies to every Microsoft 365, Entra and Azure tenant |
| To confirm | a layer connector that needs an Azure resource (for example Azure Firewall): a question in **Sources** |
| Not in use | you marked it so; its tables are *not applicable* |
| Unknown | everything else: listed for review, not counted |

Your decision always wins. Marking a connector not in use while its tables receive data gives a
warning.

## Status of a table

| Status | Meaning |
|---|---|
| **Active** | data in the recent window (default 7 days). Tables that are quiet by nature (alerts, snapshots, indicators, admin actions, low volume) are active with data anywhere in the activity window (default 30 days). |
| **Stale** | data in the activity window, none in the recent window: the source probably stopped. |
| **Configured, no data** | no data in the activity window (or not measured), but you marked ingestion as configured: see [quiet tables](#quiet-tables-you-mark-as-configured). Counted as covered and shown apart. |
| **Not collected** | measured, no data in the activity window. |
| **Not measured** | could not be determined, for example a Basic or Auxiliary table that was not probed, or a stage that failed. Never counted as a gap; the reason is shown. |
| **Not applicable** | its connector is not in use. |

How "receives data" is measured:

- **Workspace tables**: the `Usage` table gives volume and the first and last hour with data. Tables
  that `Usage` does not report are counted with a row-count query. Basic and Auxiliary tables are
  only counted when you turn that on in Settings, because those queries are billed per GB scanned.
- **Defender XDR tables**: row count and newest row in advanced hunting, over the Defender XDR window
  (at most 30 days). A table in the schema with no rows usually means the Defender product that writes
  it is not deployed or licensed. A Defender XDR table that is also streamed to a workspace takes its
  tier and retention from the workspace copy.
- **`CommonSecurityLog` and `Syslog`** hold many products. Each product the baseline lists has a
  filter (for example on `DeviceVendor` and `DeviceProduct`); a row counts for the first product whose
  filter matches. Filters are checked with Microsoft's KQL parser first: only a plain condition on
  the table's columns is run. Rows that match no product are listed by vendor and product (Syslog:
  facility and process).
- Sentinel's own platform tables never count as missing coverage.

### Quiet tables you mark as configured

Some tables only receive data when something happens: provisioning runs, a rarely used admin action,
a firewall that only logs denies. When ingestion is set up (a connector, diagnostic setting or data
collection rule) but the window holds no rows, the table shows as *not collected* and gets a collect
recommendation. In **Tables**, open the table and choose **Mark as configured for ingestion** (an
optional note says how you know). The same works for a product inside `CommonSecurityLog` or `Syslog`.
The mark is stored in the tenant's `applicability.json` (`configuredTables`) and changes nothing in
your tenant.

| The collect found | With the mark |
|---|---|
| data in the recent window | **Active**, unchanged: data always wins |
| data in the activity window, none recently | **Active** instead of stale, as for tables that are quiet by nature: no fix recommendation |
| no data in the window, or not measured | **Configured, no data**: counted as covered, with no collect recommendation |

Coverage figures say how many covered tables are configured without data, next to the total, so a
figure never hides how much of it rests on your word rather than on data. A marked table also makes
its connector *in use*, unless you marked the connector not in use: that decision wins, with a warning.
The ATT&CK data components of a configured table count as provided, like those of any covered table.

## Findings on tables that receive data

| Finding | When |
|---|---|
| Detection gap | the baseline wants the analytics tier, the table is on Basic or the data lake: near-real-time analytics rules cannot use it |
| Retention gap | total retention below the baseline's recommendation |
| Defender XDR retention gap | a Defender XDR table kept only in advanced hunting (30 days) while the baseline recommends longer: stream it to Sentinel |
| Legacy in use | the baseline marks the table legacy or deprecated and it still receives data |
| Data lake candidate | the baseline puts the table in the data lake, it is on the analytics tier and it ingests at least 10 billable GB per 30 days (scaled to the activity window) |
| Fewer log sources than expected | you set how many computers, subscriptions or devices should send to the table, and fewer did (see [expected log sources](#expected-log-sources)) |

## Coverage

Every percentage comes with its counts. Covered means active, stale or configured without data (stale and configured are counted apart, next to the total).
Applicable means covered plus not collected; not measured, not applicable and unknown are reported
separately and never counted as gaps.

1. **Layer coverage**, the headline: covered of applicable tables of the Minimum, Recommended and
   Plus layers. The selected layer (Settings, default Recommended) is the main tile.
2. **Domain coverage**: the same over the primary tables of in-use and expected connectors, per
   domain of the baseline's taxonomy. A domain without applicable tables shows *no applicable
   sources*, not 0 %.
3. **Coverage per value rule** (C1–C8), because a gap in detections or authentication weighs more
   than one in collaboration logs.
4. **ATT&CK data components**: covered of the components that applicable primary tables can provide.
   Every component the baseline names is listed with its state: *covered* (and by which tables),
   *not covered* (the tables that would cover it are not collected), *not measured*, or *not
   applicable* (only tables of connectors that are not in use or expected provide it). The mapping is
   the Log Baseline's: most tables map to one or two components and some to none, so this is a coarse
   view of visibility, not of detection coverage.
5. **Coverage index**: a weighted share of the same primary tables, where each table weighs its value
   rule's points from the table below: `Σ weight(covered) × share / Σ weight(applicable)`, with *share*
   the [expected log sources](#expected-log-sources) share (1 when you set no number). It is an index
   for comparing runs, not a score out of 100.

When a covered table has fewer log sources than you expect, layer, domain and value-rule coverage show
an *effective* figure next to the counts: each covered table counts for its share. The percentage is
effective of applicable, for example "9.5 of 11 · 86.4 % (10 with data, 1 short of log sources)".

## Expected log sources

Some tables collect from many senders: `SecurityEvent` and `WindowsEvent` from every Windows machine,
`Syslog` and `CommonSecurityLog` from every forwarding host or network device, `AzureActivity` from every
subscription, `AzureDiagnostics` from every resource, the Defender for Endpoint `Device*` tables from
every onboarded device. Data in the table does not mean every sender is there.

The collect job counts, per table that receives data, the distinct non-empty values of one column (stage
*Log sources*), in the activity window and in the last *recent* days. It reads counts only, never the
values themselves. Which column identifies a sender is Log Source Prioritization's own list:

| Tables | Counted by | Column |
|---|---|---|
| `SecurityEvent`, `WindowsEvent`, `Event`, `WindowsFirewall`, `Heartbeat` | computers | `Computer` |
| `DnsEvents`, `W3CIISLog` | servers | `Computer` |
| `Syslog` | hosts | `Computer` |
| `CommonSecurityLog` (also per product inside it) | hosts, or devices | `Computer`, or `DeviceName` |
| `AzureActivity` | subscriptions | `SubscriptionId` |
| `AzureDiagnostics` | subscriptions, or resources | `SubscriptionId`, or `ResourceId` |
| Azure Firewall, Application Gateway, Key Vault, Storage and Azure SQL resource tables | resources | `_ResourceId` |
| `AWSCloudTrail` | AWS accounts | `RecipientAccountId` |
| Defender for Endpoint `Device*` tables (advanced hunting) | devices | `DeviceId` |

In the **Tables** view, open a table and set how many should send data, with an optional note (where the
number comes from: CMDB, Intune, the subscription list). For `CommonSecurityLog` and `Syslog` you can also
set it per product (for example four FortiGate firewalls). The number is stored in `applicability.json`,
so it changes nothing in the tenant and needs no new collection: the assessment runs again right away.

The assessment compares the number of senders in the last *recent* days (for a stale or low-cadence table:
the whole window) with your number:

| State | When | Effect |
|---|---|---|
| Complete | as many as expected | full points |
| Fewer than expected | fewer | the table earns *share* = sending / expected of its points |
| More than expected | more | full points; check your number |
| Not counted | Basic or Auxiliary plan not probed, a failed stage, or an inventory from before this version | full points: never a gap without a count |
| No data | the table receives nothing | the usual *collect* recommendation |

A table with 44 of 60 computers counts as 0.73 covered in layer, domain and value-rule coverage, adds 0.73 of
its weight to the coverage index, and gets a **Missing sources** recommendation (below). Counts are summed
over workspaces: a machine that sends to two workspaces counts twice. ATT&CK data components and techniques
are not scaled: a table with some senders still provides the data component.

## ATT&CK techniques in theory

The **ATT&CK** view turns the data component coverage into technique coverage, using MITRE's own
mapping. Since ATT&CK v18 every technique has detection strategies, and each strategy has *analytics*:
for a platform, the data components a detection needs. Log Source Prioritization ships an extract of
MITRE ATT&CK Enterprise (tactics, techniques and those analytics; version on the view and in
[THIRD-PARTY-NOTICES.md](https://github.com/{{ site.repository }}/blob/main/THIRD-PARTY-NOTICES.md)).

Only techniques that your sources could cover count. The view works for all domains together, or for
one domain of the Log Baseline taxonomy at a time (Identity, Endpoint, Network, …): then only that
domain's tables count, so the Endpoint figures say what your endpoint data alone could show.

| State | When |
|---|---|
| In scope | at least one analytic can be served entirely by the applicable tables (connectors in use or expected) of the selected domain, collected or not |
| Covered in theory | in scope, and one analytic has every data component it needs covered by a table that receives data |
| Partial | in scope, some of its data components are covered, but no analytic is complete |
| Not covered | in scope, none of its data components is covered |
| Out of scope | every analytic needs a data component that none of the selected domain's applicable sources provide; left out of the figures (shown on request) |
| No analytics | ATT&CK lists no analytic with data components for it (most of Reconnaissance and Resource Development) |

Coverage is *covered* of *in scope*. Everything in scope that is not covered is within reach: an
analytic gets all its data once the applicable tables that are not collected (or not measured) are.
An analytic that needs data from two domains (for example process creation and sign-ins) counts for
all domains together, but in neither domain on its own.

Covered in theory means the data such a detection needs exists in your tenant. It does not mean a
detection rule uses it, and the mapping from tables to data components is the Log Baseline's, which
maps most tables to one or two components and many to none: with Log Baseline 0.5.1 and ATT&CK 20.1, 73
of the 98 data components that ATT&CK's analytics use have no table in the baseline, so analytics that
need one of those can never be complete here. Read the view as
"where is the data missing", not as a detection score. The platform filter only hides techniques that
do not run on a platform; a technique's state counts the analytics of all platforms.

Two data component names of the Log Baseline differ from ATT&CK's current names; the bridge is Log
Source Prioritization's own (`baseline-extensions/attack-component-aliases.json`).

## Your own baseline: profiles

The Log Baseline is generic. A **profile** records where your environment differs: your policy keeps
authentication logs a year, a table the baseline puts in the data lake must stay on the analytics
tier for you, or a set of tables matters to you whatever layer the baseline puts them in. You build
profiles in the app under **Profiles** and choose a main profile per tenant in **Settings**; one profile
can serve many tenants.

A profile holds only your changes, never a copy of the baseline:

- **Its own layer**: a list of tables (from the baseline, or tables the profile adds). Coverage is
  reported for it next to Minimum, Recommended and Plus, and a tenant can headline it. Microsoft
  connectors with tables in it count as *expected*, as for the selected layer.
- **Field changes per table**: classification and value rule, tier and tier rule, retention, volume
  and its driver, domain, legacy or deprecated status. Not the connector: recommendations and your
  connector decisions are grouped by connector.
- **Added tables** that the baseline does not classify, in the same format as a classification in the
  Tables view.

Order: the Log Baseline, then the profile, then a tenant's own classifications in the Tables view,
then its connector decisions in Sources. The tenant always has the last word.

**Comparing profiles.** In Settings a tenant can also be compared with other profiles (up to 10). Each
compared profile is assessed as if it were the main one: its own layer, its field changes and the
Microsoft connectors it expects. Coverage then shows every profile's layer by name, side by side, with
its coverage index and number of recommendations. Tables, recommendations and the other figures stay
those of the main profile; **Make main** on the Coverage page switches to another profile and assesses
again.

Because a profile stores changes, a newer baseline still applies to everything the profile does not
touch. Every change also stores the value it replaced. When a release ships a newer baseline, the
profile lists what to review: a change the baseline now makes as well (it can go), a field the
baseline changed to a third value (take the baseline's or keep yours), and tables that are no longer
in the baseline.

A profile is an adaptation of the Log Baseline (CC BY 4.0). Wherever an assessment uses one, the app
says so: "Profile *name*, adapted from the Log Baseline v0.5.1 by Truls (infernux.no), CC BY 4.0: 3
tables changed, …", and the Tables view shows the baseline's value next to yours. An exported profile
carries the same attribution. Profiles are stored in the data folder under `_profiles/`; they hold no
tenant data, but a note or description you write is exported with the profile.

## Recommendations and their score

Recommendations are per connector (that is what you onboard or fix) and list its tables:

| Kind | When |
|---|---|
| Fix | an applicable connector has stale primary tables |
| Collect | an in-use or expected connector has primary tables that are not collected |
| Tier | a detection gap: move the table to the analytics tier |
| Retention | a retention gap; for Defender XDR tables one "stream to Sentinel" per product and tier |
| Migrate | a legacy or deprecated table still in use |
| Missing sources | an active table (or product inside a shared table) has fewer log sources than you expect; per table |

The score is the sum of these factors; **Why this rank** in the app shows each one. Factors worth
0 points are left out.

| Factor | Points | Reason |
|---|---|---|
| Value rule of the most valuable affected table | C1 30 · C2 30 · C3 25 · C4 25 · C5 20 · C6 15 · C7 15 · C8 15 · C9 5 (primary without a value rule: 15) | detections and authentication first, then changes and endpoint activity, then network, SaaS, data access and enrichment |
| Lowest layer of an affected table | Minimum +25 · Recommended +15 · Plus +8 · the main profile's layer +20 (the higher one counts, never both) | a gap in a smaller layer is more basic; tables you chose yourself rank above the baseline's broader layers, but not above its smallest common set |
| Breadth | +3 per affected primary table beyond the first, at most +9 | more tables is more evidence, but one connector with many tables must not outrank a single critical table |
| ATT&CK data components | +2 per component it would add, at most +10 | new visibility counts more than more of the same |
| Domain coverage of its domain | below 50 % +10 · below 75 % +5 | gaps in a weakly covered domain matter more |
| Kind | fix +15 · missing sources +15 · tier +10 · collect 0 · retention −5 · migrate −5 | a broken source is already paid for and set up, so cheap to restore (missing senders are usually an agent, a DCR association or a diagnostic setting); for retention and migrate the data is already collected |

For **Missing sources** the value and layer points are multiplied by the missing share: with 16 of 60
computers missing (26.7 %), a C4 table earns 25 × 0.267 = 7 value points. A table earns all of its points
only when every expected sender sends data; the gap is worth the part that is missing.

**P1** from 70 points, **P2** from 45, **P3** below. Ties go to the higher value rule, then the
smaller layer, then the connector name, so the order is the same on every run.

Data lake candidates are a separate list ordered by billable GB: savings never outrank security gaps.
A dismissed recommendation keeps its id across runs, so the dismissal sticks; it stays in the list,
flagged, and can be restored.

These weights are Log Source Prioritization's own starting values, not a standard and not part of the
Log Baseline. They are calibrated on real tenants; every change is listed below with its reason.

## Calibration log

| Version | Change | Reason |
|---|---|---|
| 0.1.0-beta.1 | Starting values as above. | First public beta. Checked on a lab tenant; no change needed yet. |
| Unreleased | New factor value: a table in your profile's layer +20. | Profiles add a layer of your own; it needs a weight. Between Minimum and Recommended, so your choices outrank the baseline's broader layers but not its smallest common set. |
| Unreleased | Expected log sources: covered tables earn their sending share in coverage and the index; new kind *missing sources* (+15) with value and layer points × the missing share. | A table that receives data from half its computers is not as covered as one that receives it from all of them. The kind weighs like *fix*: the source is set up and partly broken. |

## Known limits

- **Granularity.** `Usage` reports per hour, so first and last data are accurate to the hour. Defender
  XDR activity is a row count and the newest row, not a volume.
- **Basic and Auxiliary tables are not probed by default** (billed per GB scanned). Until you turn
  that on, those tables are *not measured* unless `Usage` reports them.
- **Table insights has no API.** What the Defender portal shows per table is not available to the app;
  it measures with `Usage` and row counts instead.
- **Applicability is a judgement.** *Expected* assumes every Microsoft connector of the layer applies
  to your tenant. Mark connectors in **Sources** to correct that; every figure follows.
- **The baseline is generic.** Your detections, obligations and threat model come first. Record them
  in a profile, or add your own classifications for custom tables in the app (Log Horizon format).
- **Log source counts.** Distinct counts use `dcount` at its highest precision (error below 0.2 %; small
  numbers are exact). Counts are summed over workspaces, and the column a table is counted by is fixed by
  the app; a table that is not in that list cannot get an expected number.
- **Profiles cover tables, not shared-table sources.** A profile can put `CommonSecurityLog` or
  `Syslog` in its layer, but not change or add the products inside them: those filters are KQL and
  only the vetted ones from the baseline are run.
- **Shared tables.** A row counts for the first product whose filter matches; products whose filter
  could not be checked are skipped and reported.
