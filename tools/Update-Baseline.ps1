<#
.SYNOPSIS
    Vendors a pinned revision of the Log Baseline (github.com/lnfernux/log-baseline) into
    baseline/log-baseline/, unmodified, and writes baseline/log-baseline/SNAPSHOT.json.

.DESCRIPTION
    The Log Baseline by Truls (infernux.no) is licensed CC BY 4.0 (data) and MIT (scripts, schemas).
    Log Source Prioritization ships a pinned copy and never downloads it at runtime: upgrading the
    baseline is a deliberate commit made with this script.

    Steps:
      1. clone the repository into a temporary folder and check out the revision (default: the
         newest commit on main);
      2. verify every SHA-256 listed in data/manifest.json (`files` and `baselines`);
      3. print what changed against the snapshot that is vendored now (tables added, removed,
         reclassified, tier or retention changes): copy it into the CHANGELOG;
      4. replace baseline/log-baseline/{data,baselines,LICENSE.md} with the files listed in the
         manifest, byte for byte (no reformatting), and write SNAPSHOT.json;
      5. run the baseline tests (skip with -SkipTests).

    Requirements: PowerShell 7+, git, and for step 5 the .NET SDK.

.PARAMETER Revision
    Commit SHA (full or abbreviated) to vendor. Default: the newest commit on -Branch.

.PARAMETER Repository
    Clone URL. Default: https://github.com/lnfernux/log-baseline

.PARAMETER Branch
    Branch to clone and to take the newest commit from. Default: main.

.PARAMETER SkipTests
    Do not run the baseline tests afterwards.

.EXAMPLE
    pwsh ./tools/Update-Baseline.ps1
    pwsh ./tools/Update-Baseline.ps1 -Revision dcfa046907a25524afa812f5f0677961d76baf1e
#>
[CmdletBinding()]
param(
    [string] $Revision,
    [string] $Repository = 'https://github.com/lnfernux/log-baseline',
    [string] $Branch = 'main',
    [switch] $SkipTests
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Target = Join-Path $Root 'baseline' 'log-baseline'

function Invoke-Git {
    # core.autocrlf=false: the checksums in the manifest are over the bytes upstream commits (LF).
    $out = & git -c core.autocrlf=false @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed: $($out -join ' ')" }
    return $out
}

function Read-Json([string] $Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -Depth 50 }

function Get-Sha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git not found.' }

$work = Join-Path ([System.IO.Path]::GetTempPath()) "lsp-baseline-$([guid]::NewGuid().ToString('N'))"
try {
    # ------------------------------------------------------------------ 1. clone and check out
    Write-Host "Cloning $Repository ($Branch)..."
    Invoke-Git clone --quiet --no-checkout --branch $Branch $Repository $work | Out-Null
    if (-not $Revision) { $Revision = (Invoke-Git -C $work rev-parse HEAD | Select-Object -Last 1).Trim() }
    Invoke-Git -C $work checkout --quiet $Revision | Out-Null
    $sha = (Invoke-Git -C $work rev-parse HEAD | Select-Object -Last 1).Trim()
    $commitDate = (Invoke-Git -C $work log -1 --format=%cI | Select-Object -Last 1).Trim()
    $subject = (Invoke-Git -C $work log -1 --format=%s | Select-Object -Last 1).Trim()
    Write-Host "Revision $sha ($commitDate) $subject"

    # ------------------------------------------------------------------ 2. verify the manifest
    $manifestPath = Join-Path $work 'data' 'manifest.json'
    if (-not (Test-Path $manifestPath)) { throw "data/manifest.json not found at $sha." }
    if (-not (Test-Path (Join-Path $work 'LICENSE.md'))) { throw "LICENSE.md not found at $sha." }
    $manifest = Read-Json $manifestPath
    $listed = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $manifest.files.PSObject.Properties) { $listed.Add([pscustomobject]@{ Rel = "data/$($p.Name)"; Hash = $p.Value }) }
    foreach ($p in $manifest.baselines.PSObject.Properties) { $listed.Add([pscustomobject]@{ Rel = "baselines/$($p.Name)"; Hash = $p.Value }) }
    $bad = foreach ($f in $listed) {
        $path = Join-Path $work $f.Rel
        if (-not (Test-Path -LiteralPath $path)) { "$($f.Rel): missing" }
        elseif ((Get-Sha256 $path) -ne $f.Hash) { "$($f.Rel): SHA-256 $(Get-Sha256 $path) does not match the manifest ($($f.Hash))" }
    }
    if ($bad) { throw "The snapshot at $sha does not match its own manifest:`n  $($bad -join "`n  ")" }
    Write-Host "Verified $($listed.Count) files against data/manifest.json (data $($manifest.dataVersion), schema $($manifest.schemaVersion))."

    # ------------------------------------------------------------------ 3. what changed
    $newTables = Read-Json (Join-Path $work 'data' 'log-classifications.json')
    $oldPath = Join-Path $Target 'data' 'log-classifications.json'
    $oldSnapshotPath = Join-Path $Target 'SNAPSHOT.json'
    if (Test-Path $oldPath) {
        $old = @{}; foreach ($t in (Read-Json $oldPath)) { $old[$t.tableName.ToLowerInvariant()] = $t }
        $new = @{}; foreach ($t in $newTables) { $new[$t.tableName.ToLowerInvariant()] = $t }
        $prop = { param($o, $n) if ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
        $added = @($new.Keys | Where-Object { -not $old.ContainsKey($_) } | ForEach-Object { $new[$_].tableName } | Sort-Object)
        $removed = @($old.Keys | Where-Object { -not $new.ContainsKey($_) } | ForEach-Object { $old[$_].tableName } | Sort-Object)
        $reclassified = [System.Collections.Generic.List[string]]::new()
        $tier = [System.Collections.Generic.List[string]]::new()
        $retention = [System.Collections.Generic.List[string]]::new()
        $lifecycle = [System.Collections.Generic.List[string]]::new()
        foreach ($k in ($new.Keys | Where-Object { $old.ContainsKey($_) } | Sort-Object)) {
            $o = $old[$k]; $n = $new[$k]
            $oc = "$($o.classification) $(& $prop $o 'valueRule')"; $nc = "$($n.classification) $(& $prop $n 'valueRule')"
            if ($oc -ne $nc) { $reclassified.Add("$($n.tableName): $oc -> $nc") }
            $ot = "$($o.recommendedTier) $(& $prop $o 'tierRule')"; $nt = "$($n.recommendedTier) $(& $prop $n 'tierRule')"
            if ($ot -ne $nt) { $tier.Add("$($n.tableName): $ot -> $nt") }
            if ($o.recommendedRetentionDays -ne $n.recommendedRetentionDays) { $retention.Add("$($n.tableName): $($o.recommendedRetentionDays) -> $($n.recommendedRetentionDays) days") }
            $os = & $prop $o 'status'; $ns = & $prop $n 'status'
            if ("$os" -ne "$ns") { $lifecycle.Add("$($n.tableName): $(if ($os) { $os } else { 'current' }) -> $(if ($ns) { $ns } else { 'current' })") }
        }
        $from = if (Test-Path $oldSnapshotPath) { $s = Read-Json $oldSnapshotPath; "$($s.dataVersion) ($($s.revision.Substring(0, 7)))" } else { 'the vendored snapshot' }
        Write-Host ''
        Write-Host "Changes from $from to $($manifest.dataVersion) ($($sha.Substring(0, 7))), for the CHANGELOG:" -ForegroundColor Cyan
        $show = { param($label, $items) Write-Host ("  {0}: {1}" -f $label, $items.Count); $items | Select-Object -First 25 | ForEach-Object { Write-Host "    $_" }; if ($items.Count -gt 25) { Write-Host "    ... and $($items.Count - 25) more" } }
        & $show 'Tables added' $added
        & $show 'Tables removed' $removed
        & $show 'Reclassified (classification / value rule)' $reclassified
        & $show 'Tier changes (tier / tier rule)' $tier
        & $show 'Retention changes' $retention
        & $show 'Lifecycle changes (legacy / deprecated)' $lifecycle
    }
    else {
        Write-Host 'No vendored snapshot yet: first import.'
    }

    # ------------------------------------------------------------------ 4. copy, unmodified
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    foreach ($old in 'data', 'baselines') { $p = Join-Path $Target $old; if (Test-Path $p) { Remove-Item -LiteralPath $p -Recurse -Force } }
    New-Item -ItemType Directory -Force -Path (Join-Path $Target 'data'), (Join-Path $Target 'baselines') | Out-Null
    # Only the manifest and the files it lists (and verified): nothing unverified enters the repo.
    Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $Target 'data' 'manifest.json')
    foreach ($f in $listed) { Copy-Item -LiteralPath (Join-Path $work $f.Rel) -Destination (Join-Path $Target $f.Rel) }
    Copy-Item -LiteralPath (Join-Path $work 'LICENSE.md') -Destination (Join-Path $Target 'LICENSE.md')

    $snapshot = [ordered]@{
        repository    = $Repository
        revision      = $sha
        commitDate    = $commitDate
        dataVersion   = $manifest.dataVersion
        schemaVersion = $manifest.schemaVersion
        importedOn    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
    }
    $json = ($snapshot | ConvertTo-Json) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText((Join-Path $Target 'SNAPSHOT.json'), $json + "`n", [System.Text.UTF8Encoding]::new($false))

    # ------------------------------------------------------------------ summary
    $shared = Read-Json (Join-Path $Target 'data' 'shared-table-sources.json')
    $layerCounts = foreach ($l in 'minimum', 'recommended', 'plus') { "$l $(@(Read-Json (Join-Path $Target 'baselines' "$l.json")).Count)" }
    $status = { param($s) @($newTables | Where-Object { $_.PSObject.Properties['status'] -and $_.status -eq $s }).Count }
    Write-Host ''
    Write-Host 'Vendored into baseline/log-baseline/:' -ForegroundColor Green
    Write-Host "  revision        $sha"
    Write-Host "  commit date     $commitDate"
    Write-Host "  data version    $($manifest.dataVersion)"
    Write-Host "  schema version  $($manifest.schemaVersion)"
    Write-Host "  tables          $(@($newTables).Count) ($(& $status 'legacy') legacy, $(& $status 'deprecated') deprecated)"
    Write-Host "  connectors      $(@($newTables.connector | Sort-Object -Unique).Count)"
    Write-Host "  shared sources  $(@($shared).Count) ($((@($shared) | Group-Object table | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '))"
    Write-Host "  layers          $($layerCounts -join ', ')"
    Write-Host 'Next: update THIRD-PARTY-NOTICES.md (revision, data version) and the CHANGELOG, then commit.'
}
finally {
    if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

# ------------------------------------------------------------------ 5. tests
if (-not $SkipTests) {
    Write-Host ''
    Write-Host 'Running the baseline tests...'
    & dotnet test (Join-Path $Root 'LogPriority.sln') --filter 'FullyQualifiedName~Baseline' --nologo
    if ($LASTEXITCODE -ne 0) { throw 'The baseline tests failed: do not commit this snapshot until they pass.' }
}
