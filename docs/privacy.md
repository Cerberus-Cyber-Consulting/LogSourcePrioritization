---
title: Privacy statement
eyebrow: Project
description: 'How Log Source Prioritization handles data: everything stays on your machine, tokens in memory only, no telemetry.'
# Generated from PRIVACY.md by tools/Sync-DocsPages.ps1. Edit PRIVACY.md, not this file.
---

*Log Source Prioritization — effective for version 0.1.0-beta.1 and later, last updated 2026-11-17.*

Log Source Prioritization is software you run yourself. Cerberus Cyber Consulting BV ("we") publishes
the source code and the container image. **We do not operate any service for it, we do not receive
any of your data, and we cannot see how or where you use it.**

## The short version

- The app runs in a container on your own computer and is only reachable from that computer
  (when started as documented, `127.0.0.1:5181`).
- It reads data from **your** Microsoft tenant with **your** sign-in, and stores the results in
  **your** Docker volume. You sign in either through **your own** app registration (recommended) or
  through Microsoft's own public apps (quick start); see [Sign-in options](#sign-in-options).
- Nothing is sent to us. There is no telemetry, no analytics, no crash reporting, no account.
- Sign-in tokens are kept in memory only and are gone when the container stops.
- Once a day the app asks GitHub whether a newer release exists. You can turn that off.

## What the app processes and where it stays

| Data | Source | Where it is kept | How long |
|---|---|---|---|
| Table configuration of each selected workspace: table names, plan (Analytics, Basic, Auxiliary), retention, table type and solutions | Azure Resource Manager | `/data/<tenant>/inventory.json` in your volume | until you delete it |
| Ingestion per table: GB, billable GB, first and last hour with data, days with data | Log Analytics (the `Usage` table) | `/data/<tenant>/inventory.json` | until you delete it |
| Row counts and the time of the newest row per table | Log Analytics, advanced hunting (Microsoft Graph) | `/data/<tenant>/inventory.json` | until you delete it |
| Names of the Defender XDR tables and their columns' names (to find the time column) | advanced hunting schema (Microsoft Graph) | table names in `/data/<tenant>/inventory.json`; column names are not kept | until you delete it |
| In `CommonSecurityLog` and `Syslog` only: rows, GB and newest row per product the Log Baseline lists, and the 20 biggest groups of rows that match no product, as vendor and product names (`CommonSecurityLog`) or facility and process names (`Syslog`) with a row count | Log Analytics | `/data/<tenant>/inventory.json` | until you delete it |
| Per table that collects from many senders: how many distinct computers, subscriptions, resources, AWS accounts or devices sent data (counts only, not their names or ids) | Log Analytics, advanced hunting (Microsoft Graph) | `/data/<tenant>/inventory.json` | until you delete it |
| Your expected number of log sources per table, with your note | you, in the app | `/data/<tenant>/applicability.json` | until you delete it |
| The comparison with the Log Baseline: status per table, coverage, recommendations | calculated locally | `/data/<tenant>/assessment.json` | until you delete it |
| The report: the assessment as one HTML page, with the tenant's display name, tenant id, workspace names, your notes on connectors and the figures per table | made locally, when you open or download it | not kept by the app: shown in your browser, or saved where you save it (`logpriority report` writes the file you name) | as long as you keep the file |
| Your decisions: connectors marked in use or not in use with your note, dismissed recommendations with your reason, your own table classifications | you, in the app | `/data/<tenant>/applicability.json` | until you delete it |
| Baseline profiles: your changes to the Log Baseline (tables, tiers, retention, notes), shared by the tenants you select them for; no tenant data, but notes and descriptions are included when you export a profile | you, in the app | `/data/_profiles/<id>.json` | until you delete it |
| Raw API responses, **only when you tick *Save raw API responses*** for a run (troubleshooting): the full response bodies of that run, plus the request URLs | Microsoft Graph, Azure Resource Manager, Log Analytics | `/data/<tenant>/raw/<time of the run>/` | until you delete the folder |
| Tenant id, sign-in option, app registration (client) id when you use your own, workspace ids and names, display name | you, in the setup wizard | `/data/<tenant>/tenant.json` | until you delete it |
| Signed-in user's name (UPN) and tenant id from the sign-in | Microsoft Entra ID | container memory only | until sign-out or container stop |
| Access and refresh tokens | Microsoft Entra ID | container memory only, **never written to disk or logs** | until sign-out or container stop |
| Update check result: newest stable and newest release (version, release URL, release date, first 500 characters of the release notes), time of check, ETag | GitHub | `/data/.app/update-check.json` | overwritten daily |

Every file in a tenant folder keeps one previous version next to it (`*.bak`), so a failed write never
loses data; removing the tenant deletes those too.

**What the app does not read: the content of your logs.** Every query it runs returns aggregates
per table (counts, sizes, timestamps, and how many distinct senders a table has). The only values taken from inside log rows are the vendor,
product, facility and process names in `CommonSecurityLog` and `Syslog` described above, which name
the devices and programs that send data, not users or events. Raw API responses contain the same
aggregates, plus the table and workspace configuration.

Container logs (`docker logs`, which your container runtime keeps on your computer) contain one line
per request (method, path, status), the start and end of each job with the tenant's alias, and error
messages. They do not contain tokens, authorization codes, query results, workspace names or the
signed-in account. The step-by-step log of a job is kept in memory and shown in the app.

## Sign-in options

Both options use the same sign-in in your browser (authorization code with PKCE), read only, with
your own account and its roles. In both, **tokens stay in container memory only**; neither uses the
Azure CLI, PowerShell modules or any other token cache.

| | Your own app registration (recommended) | Microsoft's apps (quick start) |
|---|---|---|
| Which app signs in | the app registration you created in your tenant | Microsoft Graph Command Line Tools (Microsoft Graph) and Microsoft Azure PowerShell (Microsoft Sentinel, Log Analytics), Microsoft's public client apps |
| What consent covers | this tool only; you can limit it to assigned users and delete it when done | Microsoft's apps: a consent for the security permissions also applies to everyone's use of Graph PowerShell (`Connect-MgGraph`) in your tenant |
| What your sign-in logs show | sign-ins to your app registration | sign-ins to "Microsoft Graph Command Line Tools" and "Microsoft Azure PowerShell" from a browser |

The quick start depends on what Microsoft allows these apps to do; Microsoft can change that (its
guidance for tools that use Microsoft's app IDs is to register their own), and some organisations
block these apps with Conditional Access. A token for Graph Command Line Tools can also carry
permissions consented to that app earlier for other work; Log Source Prioritization only sends the
read requests listed in the setup guide. A consent given to Graph Command Line Tools stays until an
administrator removes it; Microsoft's app itself cannot be deleted. For regular or shared use,
create your own app registration.

## Network connections the app makes

| Host | When | Why |
|---|---|---|
| `login.microsoftonline.com` | sign-in, token refresh, tenant lookup in the wizard | Microsoft Entra ID sign-in |
| `graph.microsoft.com` | data collection | advanced hunting schema and row counts of the Defender XDR tables |
| `management.azure.com` | data collection, workspace discovery | subscriptions, workspaces, Microsoft Sentinel onboarding state, workspace tables |
| `api.loganalytics.azure.com` | data collection | `Usage` and row-count queries in your Log Analytics workspace |
| `api.github.com` | at start-up and once every 24 hours, unless disabled | check for a newer release |

Calls to Microsoft are made with your delegated sign-in, inside your own tenant, and are subject to
your Microsoft agreements. The update check sends no tenant data: GitHub receives your public IP
address and a `User-Agent` header with the app version (for example `LogSourcePrioritization/0.1.0-beta.1`),
as with any request to GitHub; [GitHub's privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
applies to that request. Turn it off with the environment variable `LOGPRIORITY_UPDATE_CHECK=false`.

Downloading the image from GitHub Container Registry (`ghcr.io`) is done by your container runtime,
not by the app, and is also covered by GitHub's privacy statement.

## Who is responsible for the data

Because the app runs entirely under your control, **you (or your organisation) decide what data is
processed and for what purpose**. Under the GDPR, that makes you the controller for the data the app
processes. We are not a processor: we have no access to the data and process none of it on your behalf.
If you run the app for a customer's tenant, agree with that customer how their data in your volume
is handled, as you would for any other tool you run.

## Deleting data

- One tenant: **Settings → Remove tenant** in the app (deletes `/data/<tenant>/`).
- Everything: `docker rm -f logsourceprioritization` and `docker volume rm lsp-data`.
- Tokens: sign out, or stop the container.
- To revoke the app's access in your tenant: with your own app registration, delete it (or its
  enterprise application) in Microsoft Entra ID. With Microsoft's apps, remove the permissions you
  consented to from the *Microsoft Graph Command Line Tools* enterprise application (Permissions);
  remember that other Graph PowerShell users in your tenant may rely on them.

## The documentation website

The documentation site (`logsources.cerberuscyberconsulting.com`) is hosted by
GitHub Pages. It uses no cookies, analytics or third-party scripts, and loads no external fonts.
GitHub may log technical data such as IP addresses when serving it; see GitHub's privacy statement.

## Issues and contributions

Anything you post in a GitHub issue or pull request is public. Do not include tenant ids, user
names, workspace names, `inventory.json` or `assessment.json` of a real tenant, or screenshots of
real data.

## Changes

Changes to this statement are listed in the [changelog](https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization/blob/main/CHANGELOG.md) and dated at the top.
If a new version starts calling a new host or storing a new kind of data, this statement is updated
in the same release.
