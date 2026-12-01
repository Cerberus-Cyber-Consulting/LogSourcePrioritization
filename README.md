<p align="center">
  <img src="docs/assets/img/favicon.svg" width="72" height="72" alt="">
</p>

<h1 align="center">Log Source Prioritization</h1>

<p align="center">
  Which <b>Microsoft Sentinel</b> and <b>Defender XDR</b> tables receive data, how that compares with the
  <a href="https://baseline.infernux.no">Log Baseline</a>,<br>and which log sources to work on first. Runs locally, reads only.
</p>

<p align="center">
  <a href="https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization/actions/workflows/ci.yml"><img src="https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  &nbsp;<b>Public beta</b>&nbsp;·&nbsp;MIT license&nbsp;·&nbsp;runs on your machine
</p>

<p align="center">
  <a href="https://logsources.cerberuscyberconsulting.com/">Documentation</a> ·
  <a href="https://logsources.cerberuscyberconsulting.com/quick-start/">Quick start</a> ·
  <a href="https://logsources.cerberuscyberconsulting.com/setup/">Setup guide</a> ·
  <a href="PRIVACY.md">Privacy</a> ·
  <a href="https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization/releases">Releases</a>
</p>

![Log Source Prioritization coverage view with demo data](docs/assets/img/screens/coverage.png)

## Why

A Sentinel workspace lists hundreds of tables, and Defender XDR adds its own. The portals show you
what a table costs, but not whether your environment collects the logs that matter for detection
and investigation, which of those quietly stopped, and what to fix first.

Log Source Prioritization reads your tenant and answers three questions:

1. **What do I collect?** Every workspace table and Defender XDR table, with its plan, retention, the
   volume it ingests and when it last received data. Inside `CommonSecurityLog` and `Syslog` it also
   tells the products apart (Fortinet FortiGate, Cisco ISE, …).
2. **How well does that cover what matters?** A comparison with the
   [Log Baseline](https://baseline.infernux.no) by Truls (infernux.no), a classification of Sentinel
   and Defender XDR tables by value, tier and retention, in three layers (Minimum, Recommended,
   Plus). Coverage per layer, per domain and per value rule, always with the counts. The **ATT&CK**
   view maps the data you collect to MITRE ATT&CK® techniques, per domain: which techniques your
   sources could show in theory, and what is still missing.
3. **What should I do first?** Recommendations to collect, fix, change tier, extend retention or
   stream Defender XDR tables to Sentinel, ranked P1–P3 with every factor of the score shown. Data lake
   candidates (large tables that do not need the analytics tier) are a separate list.

You decide what applies: mark a connector in use or not in use, dismiss a recommendation with a
reason, and record where your policy differs from the baseline in a **profile** (your own layer of
tables, other retention or tiers), shared by every tenant you select it for. The app only reads; it
never changes a workspace, a table or a connector.

## Quick start

You need a container runtime (Docker Desktop, Docker Engine, Podman or Rancher Desktop) and an
administrator who can consent to the read permissions. To use your own app registration (recommended)
you also need to be able to create one, or someone who can.

**1. Start the container**

```sh
docker run -d --name logsourceprioritization \
  -p 127.0.0.1:5181:5181 -v lsp-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --restart unless-stopped \
  ghcr.io/cerberus-cyber-consulting/logsourceprioritization:beta
```

Or with Compose: download [`compose.yaml`](compose.yaml) and run `docker compose up -d`.

**2. Choose how to sign in**

- **Your own app registration (recommended).** One single-tenant app registration in your own tenant,
  platform *Mobile and desktop applications*, redirect URI `http://localhost:5181/auth/callback`, no
  secret. Run [`tools/New-LspAppRegistration.ps1`](tools/New-LspAppRegistration.ps1) (Azure CLI) or
  follow the [portal steps](https://logsources.cerberuscyberconsulting.com/setup/#create-the-app-registration),
  then grant admin consent. Consent covers this tool only.
- **Microsoft's apps (quick start).** No app registration: the app signs in as Microsoft Graph Command
  Line Tools and Microsoft Azure PowerShell. An administrator still consents to the security
  permissions, and that consent then also applies to everyone's Graph PowerShell in the tenant.
  [Compare the options](https://logsources.cerberuscyberconsulting.com/setup/#choose-how-to-sign-in).

**3. Open <http://localhost:5181>**

The setup wizard asks how to sign in and for the tenant id (and your client id), signs you in with
Microsoft, lets you pick your Sentinel workspaces and runs the first collection. No connected tenant
yet? Choose *Explore with demo data*.

## Permissions

Delegated permissions, on your own app registration or consented for Microsoft's apps. The app can never do more than the signed-in user
is allowed to do, and it only reads.

| API | Permission | Used for |
|---|---|---|
| Microsoft Graph | `ThreatHunting.Read.All` | Defender XDR tables (advanced hunting schema) and their activity (advanced hunting queries) |
| Azure Service Management | `user_impersonation` | subscriptions, workspaces, workspace tables (plan, retention) |
| Log Analytics API | `Data.Read` | `Usage` and activity queries in your workspace |

The signed-in user also needs **Log Analytics Reader** or **Microsoft Sentinel Reader** on each
workspace, and a Defender XDR role with advanced hunting: **Security Reader**, or Unified RBAC
"Security data basics (read)" (Email & collaboration tables also need "Email & collaboration
metadata (read)").

## Privacy in one paragraph

Log Source Prioritization has no backend. It runs in a container on your computer, signs in with your
own app registration or Microsoft's public apps, and writes its results only to your Docker volume. Tokens are kept in memory
and never saved. There is no telemetry. The only call that does not go to Microsoft is a daily check
of this repository's GitHub Releases for a newer version, which you can turn off with
`-e LOGPRIORITY_UPDATE_CHECK=false`. Details: [PRIVACY.md](PRIVACY.md).

## Upgrade, verify, remove

```sh
# upgrade (your data stays in the lsp-data volume)
docker pull ghcr.io/cerberus-cyber-consulting/logsourceprioritization:beta
docker rm -f logsourceprioritization      # then run the same docker run command again

# verify the image was built by this repository's release workflow
gh attestation verify oci://ghcr.io/cerberus-cyber-consulting/logsourceprioritization:beta \
  -R Cerberus-Cyber-Consulting/LogSourcePrioritization

# remove everything
docker rm -f logsourceprioritization && docker volume rm lsp-data
```

The app shows a notice when a newer release is available. It never updates itself.

## Good to know

- **Beta.** Expect rough edges. Data formats may still change between beta versions.
- **Port 5181 is fixed** because the sign-in redirect URI points to it. Keep `127.0.0.1:` in the
  port mapping so only your own computer can reach the app.
- **Docker Desktop licensing:** Docker Desktop is free for personal use and small businesses, but
  larger organisations need a paid subscription. Podman Desktop, Rancher Desktop and Docker Engine
  (also inside WSL2) work without one. See the [setup guide](https://logsources.cerberuscyberconsulting.com/setup/#container-runtime).
- **Cost:** the queries on Analytics tables are free. Basic and Auxiliary (data lake) tables are
  billed per GB scanned, so they are only probed when you turn that on in Settings.
- **The baseline is a starting point.** It is generic and partly AI-assisted (its author says so);
  your environment, detections and obligations come first. The scoring weights are Log Source
  Prioritization's own and are explained in the
  [methodology](https://logsources.cerberuscyberconsulting.com/methodology/).
- Defender XDR keeps 30 days in advanced hunting, so its activity window is at most 30 days.

## Log Baseline

The classification that coverage is measured against is the
[Log Baseline](https://github.com/lnfernux/log-baseline) by Truls (infernux.no), CC BY 4.0. It ships
with the image unmodified, at a pinned revision listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); a newer baseline comes with a new release. The
statuses, coverage figures and priorities are Log Source Prioritization's own logic, not the
baseline author's. A profile is labelled as an adaptation of the baseline wherever it is used.

## MITRE ATT&CK

The ATT&CK view uses an extract of [MITRE ATT&CK®](https://attack.mitre.org) Enterprise (version in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)): its techniques and the data components their
detection strategies need. © The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation. "Covered in theory" means the data such a detection needs is
collected, not that a detection rule uses it; see the
[methodology](https://logsources.cerberuscyberconsulting.com/methodology/#attck-techniques-in-theory).

## Building from source

```sh
dotnet test                                   # .NET 10 SDK
dotnet run --project src/LogPriority.Cli -- serve --data samples
docker build --build-arg VERSION=0.0.0-dev -t logsourceprioritization:dev .
```

Contributions are welcome: open an issue first for anything larger than a fix. Never include tenant
data in issues, tests or screenshots.

## License

[MIT](LICENSE) © 2026 Cerberus Cyber Consulting BV. Provided as is, without warranty of any kind.
Third-party components and their licenses: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Trademarks

The Cerberus Cyber Consulting name, logo and hound mark belong to Cerberus Cyber Consulting BV and
are not licensed under MIT; forks must not use them to suggest they are the original project.
Microsoft, Microsoft Sentinel, Microsoft Defender XDR, Microsoft Entra and Azure are trademarks of
the Microsoft group of companies. Log Source Prioritization is not affiliated with or endorsed by Microsoft.
MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation; Log Source
Prioritization is not affiliated with or endorsed by MITRE.

---

Made in Belgium by [Cerberus Cyber Consulting](https://cerberuscyberconsulting.com).
