---
layout: home
title: Log Source Prioritization
description: Free, local assessment of which Microsoft Sentinel and Defender XDR tables receive data, how that compares with the Log Baseline, and which log sources to work on first.
---

<section class="hero">
  <div>
    <div class="chips">
      <span class="chip">Public beta</span>
      <span class="chip secure">Runs on your machine</span>
      <span class="chip neutral">Free · MIT</span>
    </div>
    <h1>Know which log sources to work on first.</h1>
    <p class="lede">See which Microsoft Sentinel and Defender XDR tables receive data, how that compares
    with the Log Baseline, and a ranked list of what to collect, fix, re-tier or keep longer.</p>
    <div class="actions">
      <a class="btn primary" href="{{ '/quick-start/' | relative_url }}">Quick start</a>
      <a class="btn" href="{{ '/setup/' | relative_url }}">Setup guide</a>
      <a class="btn" href="https://github.com/{{ site.repository }}">View on GitHub</a>
    </div>
    <div class="hero-cmd">
<pre><code>docker run -d --name logsourceprioritization \
  -p 127.0.0.1:5181:5181 -v lsp-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges \
  {{ site.image }}:beta</code></pre>
    </div>
  </div>
  <img class="hero-mark" src="{{ '/assets/img/mark-dogs-bone.svg' | relative_url }}" alt="">
</section>

{% assign shot = site.static_files | where: "path", "/assets/img/screens/coverage.png" | first %}
{% if shot %}
<section class="band">
  <div class="shot"><img src="{{ '/assets/img/screens/coverage.png' | relative_url }}" alt="Coverage page with demo data: coverage of the Recommended layer with counts, the coverage index, coverage per layer and per domain" width="1440" height="900"></div>
</section>
{% endif %}

<section class="band">
  <p class="eyebrow">What it shows</p>
  <h2>Three questions about your logs</h2>
  <div class="cards">
    <div class="card">
      <div class="icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg></div>
      <p class="eyebrow">Inventory</p>
      <h3>What do I collect?</h3>
      <p>Every workspace and Defender XDR table with its plan, retention, volume and last data. Inside <code>CommonSecurityLog</code> and <code>Syslog</code> it tells the products apart.</p>
    </div>
    <div class="card">
      <div class="icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12c.552 0 1.005-.449.95-.998a10 10 0 0 0-8.953-8.951c-.55-.055-.998.398-.998.95v8a1 1 0 0 0 1 1z"/><path d="M21.21 15.89A10 10 0 1 1 8 2.83"/></svg></div>
      <p class="eyebrow">Coverage</p>
      <h3>How well does it cover what matters?</h3>
      <p>Compared with the <a href="https://baseline.infernux.no">Log Baseline</a>: coverage per layer, domain and value rule, and which MITRE ATT&amp;CK® techniques your data could show in theory, per domain. Counts next to every percentage.</p>
    </div>
    <div class="card">
      <div class="icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12h4"/><path d="M3 6h8"/><path d="M3 18h12"/><path d="m17 9 3-3 3 3"/><path d="M20 6v12"/></svg></div>
      <p class="eyebrow">Priorities</p>
      <h3>What should I do first?</h3>
      <p>Recommendations ranked P1–P3, each with every factor of its score. Data lake candidates on a separate list, so savings never outrank security gaps. <a href="{{ '/methodology/' | relative_url }}">Methodology</a>.</p>
    </div>
  </div>
</section>

<section class="band">
  <p class="eyebrow">How it works</p>
  <h2>From container to coverage in three steps</h2>
  <div class="flow">
    <div>
      <h3>Run the container</h3>
      <p>One <code>docker run</code> or <code>docker compose up</code>. Works with Docker Desktop, Docker Engine, Podman and Rancher Desktop, on x64 and Arm.</p>
    </div>
    <div>
      <h3>Choose your sign-in</h3>
      <p>Recommended: your own single-tenant app registration with three read-only delegated permissions (script or portal, no secrets). Quick start: sign in through Microsoft's own apps, no registration needed.</p>
    </div>
    <div>
      <h3>Follow the wizard</h3>
      <p>Open <code>http://localhost:5181</code>, sign in with Microsoft, pick your Sentinel workspaces and collect. Then tell the app which connectors apply in <b>Sources</b>.</p>
    </div>
  </div>
</section>

<section class="band split">
  <div>
    <p class="eyebrow">Built for SOC and detection engineers</p>
    <h2>What you get in the beta</h2>
    <ul>
      <li>Sentinel workspace tables and Defender XDR tables in one inventory, with plan, retention and last data</li>
      <li>Coverage against the Log Baseline's Minimum, Recommended and Plus layers</li>
      <li>Ranked recommendations: collect, fix, tier, retention, stream to Sentinel, migrate</li>
      <li>MITRE ATT&amp;CK® techniques your sources could show in theory, per domain, and the data still missing</li>
      <li>Profiles: your own layer, retention and tiers on top of the Log Baseline, shared across tenants</li>
      <li>Your decisions per connector and dismissals with a reason, kept across runs</li>
      <li>Demo data to explore before you connect a tenant</li>
    </ul>
  </div>
  <div>
    <p class="eyebrow">Good to know</p>
    <h2>Beta limits</h2>
    <ul>
      <li>Read-only: the app never changes a workspace, a table or a connector.</li>
      <li>Basic and Auxiliary tables are only probed when you turn that on: those queries are billed per GB scanned.</li>
      <li>The baseline is generic; your environment comes first. The scoring weights are still being calibrated.</li>
      <li>Data formats may still change between beta versions.</li>
    </ul>
    <p><a href="https://github.com/{{ site.repository }}/issues">Report an issue or suggest an idea</a>, without tenant data please.</p>
    <p>Coverage is measured against the <a href="https://github.com/lnfernux/log-baseline">Log Baseline</a> by Truls (infernux.no), CC BY 4.0, shipped unmodified.</p>
  </div>
</section>
