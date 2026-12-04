---
title: First run
eyebrow: Get started
lede: The setup wizard takes you from an empty container to your first overview. This page shows what each step asks and what happens behind it.
description: Walkthrough of the Log Source Prioritization setup wizard and first data collection.
---

Open **<http://localhost:5181>**. With no tenant connected yet, the app starts the wizard. You can
leave it at any point; it picks up where you stopped. Use **Add tenant** in the sidebar to run it
again for another tenant.

{% assign shot = site.static_files | where: "path", "/assets/img/screens/wizard-app.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/wizard-app.png' | relative_url }}" alt="Setup wizard, app registration step" width="1440" height="900"></div>
{% endif %}

1.  **Welcome**

    What the app does and how it treats your data: what it collects stays in your data volume, there
    is no backend, and sign-in tokens stay in memory.

    **Explore with demo data** opens the app with a fictitious tenant, Contoso: two workspaces,
    Defender XDR tables, a few decisions and a dismissed recommendation. It is read-only and clearly
    marked as demo. Useful to look around before you register an app.

2.  **How to sign in**

    Choose one of two options; [the setup guide compares them]({{ '/setup/#choose-how-to-sign-in' | relative_url }}).

    - **Your own app registration (recommended).** Consent applies to this tool only. Enter its
      **Application (client) ID**. The wizard shows the redirect URI it must have:
      `http://localhost:5181/auth/callback`. Don't have one yet? See
      [create the app registration]({{ '/setup/#create-the-app-registration' | relative_url }}).
    - **Microsoft's apps (quick start).** No app registration: the app signs in as *Microsoft Graph
      Command Line Tools* and *Microsoft Azure PowerShell*, Microsoft's public apps. Consent for the
      security permissions is then given to Graph Command Line Tools, so it also applies to everyone's
      Graph PowerShell in your tenant.

    | Field | Where to find it |
    |---|---|
    | Tenant ID | Entra admin center → Overview, or printed by the script. A domain such as `contoso.onmicrosoft.com` also works; the wizard looks up the id. |
    | Application (client) ID | own app registration only: App registrations → Log Source Prioritization → Overview |
    | Display name | Free text, for example *Contoso production* |
    | Alias | Short name used for the data folder, for example `contoso` |

    There is no field for a secret, because none is needed in either option.

3.  **Sign in**

    **Sign in with Microsoft** sends your browser to the Microsoft sign-in page of your tenant. Your
    normal sign-in policies apply: MFA, Conditional Access, account picker. Afterwards Microsoft sends
    you back to `localhost:5181` and the app keeps the tokens in memory. With Microsoft's apps there
    are two sign-ins in a row (Graph Command Line Tools, then Azure PowerShell); the second usually
    only asks you to pick your account.

    If Microsoft shows an error code such as `AADSTS50011`, the app explains it; the full list is in
    [troubleshooting]({{ '/troubleshooting/#sign-in-errors' | relative_url }}).

4.  **Workspaces**

    The app lists the subscriptions you can see and the Log Analytics workspaces with Microsoft Sentinel
    enabled. Select the ones to include. Defender XDR only? Choose **No Sentinel workspace**.

5.  **Collect**

    Choose the **activity window** (default 30 days: a table that received data in this window counts
    as receiving data) and the **Defender XDR window** (at most 30 days, because advanced hunting keeps
    30 days), then start. You see each stage as it runs:

    | Stage | Reads |
    |---|---|
    | Workspace tables | every table of each selected workspace, with its plan and retention |
    | Workspace ingestion | volume, first and last hour with data per table, from the `Usage` table |
    | Table probes | a row count for baseline and custom tables that `Usage` does not report, 20 tables per query |
    | Shared table sources | rows per product inside `CommonSecurityLog` and `Syslog` |
    | Defender XDR tables | the advanced hunting schema |
    | Defender XDR activity | row count and newest row per Defender XDR table, 10 tables per query |
    | Log sources | how many distinct computers, subscriptions or devices send to the tables that collect from many (counts only) |

    Then the assessment runs: it compares what was found with the Log Baseline. Only counts, sizes,
    timestamps and the vendor and product names in `CommonSecurityLog` and `Syslog` are read, never log
    content. Basic and Auxiliary tables are not probed unless you turn that on in **Settings**, because
    those queries are billed per GB scanned.

    A stage you lack permissions for fails with the missing role; the others continue. A collection
    usually takes one to a few minutes.

6.  **Done**

    How many tables were found and how many received data, any stage that could not complete, and
    the next step: the questions in **Sources**, or **Open coverage**.
{: .steps}

## After the first collection

1.  **Coverage** answers "how well is this environment covered?". The headline is the coverage of the
    selected baseline layer (Recommended by default) as a count and a percentage, next to the
    coverage index, the connectors in use, the P1 recommendations and stale tables. Below it, coverage
    per layer and per domain (select a segment to see its tables), per value rule, and every ATT&CK
    data component with the tables that provide it or would. [How these are calculated]({{ '/methodology/' | relative_url }}).
2.  **Sources** groups the connectors of the Log Baseline: *questions* first (a connector that needs
    an Azure resource, or a vendor seen in `CommonSecurityLog` / `Syslog` that no source matched),
    then *in use*, *expected*, *unknown* and *not in use*. Mark a connector in use or not in use, with
    a note, and **Save**: the assessment runs again right away. Coverage only counts connectors that
    are in use or expected, so these answers sharpen every figure.
3.  **Recommendations** lists what to do, ranked P1 to P3: collect a missing table, fix a table that
    stopped, move a table to the analytics tier, extend retention, stream Defender XDR tables to
    Sentinel, or migrate from a legacy table. **Why this rank** shows every factor of the score.
    Dismiss one with a reason when it does not apply; it stays visible as dismissed and can be
    restored. **Data lake candidates** (large tables that do not need the analytics tier) are on their
    own tab, never ranked with security gaps.
4.  **Tables** has every table that matters for this tenant: status (active, configured without data, stale, not collected,
    not measured, not applicable), tier and retention against the baseline's, billable GB, last data
    and findings. Open a table for what the baseline says about it next to what this tenant does,
    and for the products inside `CommonSecurityLog` and `Syslog`. Below the billable GB it shows the
    volume the baseline expects, so you can compare the two. For tables that collect from many
    computers, subscriptions or devices it shows how many sent data; set how many should, and a table
    with fewer counts as covered only for that share. [How that works]({{ '/methodology/#expected-log-sources' | relative_url }}).
    A table that is set up but rarely receives data can be marked as configured for ingestion; it then
    counts as covered and shows as *Configured, no data*. [Quiet tables]({{ '/methodology/#quiet-tables-you-mark-as-configured' | relative_url }}).
5.  **ATT&CK** maps the data you collect to MITRE ATT&CK® techniques, for all domains or one domain at
    a time. Only techniques in scope count: those your applicable sources could provide all the data
    for. A technique is *covered in theory* when one MITRE analytic for it has all its data; the rest
    of the scope is what collecting the missing tables would add. Select a technique for its analytics,
    the data each one needs and the tables behind it. **Export PNG** saves the matrix as shown (domain
    and filters) as a picture in light colours, with MITRE's notice and license on it; it shows the
    tenant's name. [How it works]({{ '/methodology/#attck-techniques-in-theory' | relative_url }}).
6.  **Baseline** shows the Log Baseline snapshot that ships with this version, its value and tier
    rules, and the tables each layer adds.
7.  **Profiles** records where your policy differs from the baseline: a layer of tables that matter to
    you, and per table another retention, tier or value. Start one from a baseline layer, then select
    it for a tenant in **Settings**; one profile can serve many tenants.
    [How profiles work]({{ '/methodology/#your-own-baseline-profiles' | relative_url }}).
8.  **Report** (top right, once a tenant is assessed) opens the last assessment as one page: a summary,
    the coverage details, the MITRE ATT&CK® overview per tactic with the techniques within reach, every
    connector in use, expected, to confirm or not in use with its tables and their status, and the open
    recommendations. Print it from the browser to keep it as a PDF, or download it as an HTML file
    that opens without the app. It shows the tenant's name, id and workspace names: share it as you
    would the assessment. `logpriority report --tenant <alias> --out <file>` writes the same file.
9.  Run **Collect and assess** on the **Data** page whenever you want fresh numbers. The app does not
    run on a schedule.

{% assign shot = site.static_files | where: "path", "/assets/img/screens/sources.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/sources.png' | relative_url }}" alt="Sources page with demo data: connectors grouped as questions, in use, expected, unknown and not in use" width="1440" height="900" loading="lazy"></div>
{% endif %}

{% assign shot = site.static_files | where: "path", "/assets/img/screens/recommendations.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/recommendations.png' | relative_url }}" alt="Recommendations page with demo data: ranked P1 to P3 with their kind, tables and score" width="1440" height="900" loading="lazy"></div>
{% endif %}

{% assign shot = site.static_files | where: "path", "/assets/img/screens/tables.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/tables.png' | relative_url }}" alt="Tables page with demo data: filters on every column, including the baseline's volume, and per table its status, layer, value rule, domain and tier" width="1440" height="900" loading="lazy"></div>
{% endif %}

{% assign shot = site.static_files | where: "path", "/assets/img/screens/attack.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/attack.png' | relative_url }}" alt="ATT&amp;CK view with demo data: domain buttons, tiles and the matrix of techniques by tactic, covered in theory, partial or not covered" width="1440" height="900" loading="lazy"></div>
{% endif %}

{% assign shot = site.static_files | where: "path", "/assets/img/screens/profiles.png" | first %}
{% if shot %}
<div class="shot"><img src="{{ '/assets/img/screens/profiles.png' | relative_url }}" alt="Profile editor with demo data: the profile's layer, its changed tables and the Log Baseline catalog" width="1440" height="900" loading="lazy"></div>
{% endif %}

{: .note}
After restarting the container you sign in again. Your collected data and decisions are still there;
only the tokens are gone, by design.
