# Third-party notices

Log Source Prioritization is MIT-licensed (see [LICENSE](LICENSE)). It ships with the following
third-party components. Their license texts are in [`licenses/`](licenses/) and in the container
image under `/app/licenses/`.

| Component | Used for | License | Text |
|---|---|---|---|
| Kusto Query Language parser (`Microsoft.Azure.Kusto.Language` 12.4.1, NuGet package by Microsoft) | checking the KQL filters of the Log Baseline before they are used in a query | Microsoft Software License Terms, Azure Data Explorer SDK (see below) | `licenses/EULA-Kusto.Language.txt` |
| [.NET runtime](https://github.com/dotnet/runtime) (self-contained) | runtime | MIT | `licenses/MIT-dotnet.txt` |
| [Alpine.js](https://github.com/alpinejs/alpine) | UI behaviour | MIT | `licenses/MIT-alpinejs.txt` |
| [Apache ECharts](https://github.com/apache/echarts) | charts | Apache-2.0, includes parts of d3 (BSD-3-Clause) | `licenses/Apache-2.0.txt`, `licenses/NOTICE-echarts.txt`, `licenses/LICENSE-d3.txt` |
| [Lucide](https://github.com/lucide-icons/lucide) | icons | ISC | `licenses/ISC-lucide.txt` |
| [Montserrat](https://github.com/JulietaUla/Montserrat) | UI font | SIL Open Font License 1.1 | `licenses/OFL-Montserrat.txt` |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) | code font | SIL Open Font License 1.1 | `licenses/OFL-JetBrainsMono.txt` |
| [Log Baseline](https://github.com/lnfernux/log-baseline) by Truls (infernux.no), data version 0.5.1, revision `dcfa046907a25524afa812f5f0677961d76baf1e` | the classification of tables that coverage is measured against | data: CC BY 4.0; scripts and schemas: MIT (see below) | `licenses/CC-BY-4.0.txt`, `licenses/MIT-log-baseline.txt`, `baseline/log-baseline/LICENSE.md` |
| [MITRE ATT&CK®](https://attack.mitre.org) Enterprise 20.1 (an extract of [attack-stix-data](https://github.com/mitre-attack/attack-stix-data)) | tactics, techniques and the data components of their detection strategies, for the ATT&CK view | ATT&CK Terms of Use (see below) | `licenses/MITRE-ATTACK.txt` |

**Kusto Query Language parser.** The parser in the app and the container image is Microsoft's
`Microsoft.Azure.Kusto.Language` NuGet package. It is not covered by the MIT license of Log Source
Prioritization: it is licensed by Microsoft under the *Microsoft Software License Terms, Azure Data Explorer
SDK*, included in full in [`licenses/EULA-Kusto.Language.txt`](licenses/EULA-Kusto.Language.txt)
(in the image: `/app/licenses/EULA-Kusto.Language.txt`). By using or redistributing Log Source
Prioritization or its image, you agree to those terms for that component. (The parser's source code is also
published by Microsoft under Apache-2.0 at <https://github.com/microsoft/Kusto-Query-Language>; the
binary shipped here is the NuGet package, so its terms apply.)

**Log Baseline.** Log Source Prioritization measures coverage against the Log Baseline, a
classification of Microsoft Sentinel and Defender XDR tables by Truls (infernux.no), published at
<https://github.com/lnfernux/log-baseline> and <https://baseline.infernux.no>.

- Copyright (c) 2026 Truls @ infernux.no.
- Data (`data/`, `baselines/`) and documentation: Creative Commons Attribution 4.0 International
  (CC BY 4.0), <https://creativecommons.org/licenses/by/4.0/>; legal code in
  [`licenses/CC-BY-4.0.txt`](licenses/CC-BY-4.0.txt). Scripts and JSON Schemas: MIT, in
  [`licenses/MIT-log-baseline.txt`](licenses/MIT-log-baseline.txt). Log Source Prioritization ships
  the data only, not the upstream scripts or schemas.
- Snapshot: revision `dcfa046907a25524afa812f5f0677961d76baf1e` (2026-10-26), data version 0.5.1,
  schema version 1.4.0, in `baseline/log-baseline/` (in the image: `/app/baseline/log-baseline/`).
  `SNAPSHOT.json` records the revision; `LICENSE.md` is the upstream licensing statement.
- Changes: none to the data. The files are vendored unmodified and read at runtime; their SHA-256
  checksums are verified against the upstream manifest when the app starts.
- The classification is the author's, not Cerberus Cyber Consulting's. The statuses, coverage
  figures and priorities that Log Source Prioritization computes from it are its own logic.
- The author's caveat: the classification is generic and AI-assisted with partial human review;
  the context of your environment takes precedence, so check it against your own detections,
  obligations and threat model.

**MITRE ATT&CK®.** The ATT&CK view uses an extract of MITRE ATT&CK Enterprise.

- © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- License: The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use
  ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is
  authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.
  (<https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>; also in
  [`licenses/MITRE-ATTACK.txt`](licenses/MITRE-ATTACK.txt), in the image `/app/licenses/MITRE-ATTACK.txt`.)
- Source: `enterprise-attack-20.1.json` from <https://github.com/mitre-attack/attack-stix-data>
  (2026-11-05); the SHA-256 of the bundle is recorded in `attack/enterprise-attack.json`.
- Changes: `tools/Update-Attack.ps1` extracts the tactics, the techniques and sub-techniques that are
  not revoked or deprecated (with tactics and platforms), and per technique the analytics of its
  detection strategies reduced to their platforms and data components. Descriptions and other objects
  are left out. The extract carries the notice and license above.
- `baseline-extensions/attack-component-aliases.json` is Log Source Prioritization's own: it maps two
  data component names of the Log Baseline to ATT&CK's current names.
- ATT&CK® is a registered trademark of The MITRE Corporation. Log Source Prioritization is not affiliated
  with or endorsed by MITRE. Which techniques count as covered in theory is Log Source Prioritization's
  own logic, not MITRE's.

The .NET runtime carries its own third-party notices:
<https://github.com/dotnet/runtime/blob/main/THIRD-PARTY-NOTICES.TXT>.

The Cerberus Cyber Consulting name, logos and hound mark are not covered by the MIT license; see
the trademark note in the [README](README.md#trademarks).

Microsoft, Microsoft Sentinel, Microsoft Defender XDR, Microsoft Entra and Azure are trademarks of
the Microsoft group of companies. Log Source Prioritization is not affiliated with or endorsed by Microsoft.
