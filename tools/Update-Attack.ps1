<#
.SYNOPSIS
    Extracts a pinned version of MITRE ATT&CK Enterprise (STIX 2.1, github.com/mitre-attack/attack-stix-data)
    into attack/enterprise-attack.json: tactics, techniques and the data components of each technique's
    detection strategies. Log Source Prioritization never downloads ATT&CK at runtime.

.DESCRIPTION
    ATT&CK® is © The MITRE Corporation, used under its Terms of Use (non-exclusive, royalty-free, for
    research, development and commercial purposes, provided MITRE's copyright designation and the license
    are reproduced in every copy). The extract carries both, and licenses/MITRE-ATTACK.txt holds them for
    the image. Updating is a deliberate commit made with this script.

    Since ATT&CK v18 a technique's data components are found through its detection strategies:
      x-mitre-detection-strategy --detects--> attack-pattern
      x-mitre-detection-strategy.x_mitre_analytic_refs --> x-mitre-analytic
      x-mitre-analytic.x_mitre_log_source_references[].x_mitre_data_component_ref --> x-mitre-data-component
    Revoked and deprecated objects are left out. Descriptions are not copied.

    Steps: download the bundle into a temporary folder, record its SHA-256, extract, write the file
    sorted and indented (same input, same bytes), print the counts and what changed against the
    current extract, then run the tests (skip with -SkipTests).

.PARAMETER Version
    The ATT&CK Enterprise version to extract, as listed in the repository's index.json (e.g. 20.1).

.PARAMETER Source
    A local copy of enterprise-attack-<Version>.json instead of downloading it.

.EXAMPLE
    pwsh ./tools/Update-Attack.ps1 -Version 20.1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Version,
    [string] $Source,
    [switch] $SkipTests
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$target = Join-Path $repo 'attack/enterprise-attack.json'
$url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-$Version.json"

if (-not $Source) {
    $Source = Join-Path ([IO.Path]::GetTempPath()) "enterprise-attack-$Version.json"
    Write-Host "Downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $Source -UseBasicParsing
}
$sha = (Get-FileHash $Source -Algorithm SHA256).Hash.ToLowerInvariant()
$bundle = Get-Content $Source -Raw | ConvertFrom-Json -Depth 100 -AsHashtable
$objects = $bundle['objects']
function Current($o) { -not $o['revoked'] -and -not $o['x_mitre_deprecated'] }
function AttackId($o) { ($o['external_references'] | Where-Object { $_['source_name'] -eq 'mitre-attack' } | Select-Object -First 1)['external_id'] }

$byId = @{}
foreach ($o in $objects) { $byId[$o['id']] = $o }

$collection = $objects | Where-Object { $_['type'] -eq 'x-mitre-collection' } | Select-Object -First 1
if ($collection['x_mitre_version'] -ne $Version) { throw "The bundle is version $($collection['x_mitre_version']), not $Version." }
$matrix = $objects | Where-Object { $_['type'] -eq 'x-mitre-matrix' -and (Current $_) } | Select-Object -First 1
$tactics = foreach ($ref in $matrix['tactic_refs']) {
    $t = $byId[$ref]
    [ordered]@{ id = AttackId $t; shortName = $t['x_mitre_shortname']; name = $t['name'] }
}

$components = @{}
foreach ($o in $objects | Where-Object { $_['type'] -eq 'x-mitre-data-component' -and (Current $_) }) { $components[$o['id']] = $o }

# Technique (STIX id) → its analytics (platforms + the data components each one needs), through the
# detection strategies that detect it. Identical analytics (same platforms and components) are kept once.
$techniqueAnalytics = @{}
foreach ($rel in $objects | Where-Object { $_['type'] -eq 'relationship' -and $_['relationship_type'] -eq 'detects' -and (Current $_) }) {
    $strategy = $byId[$rel['source_ref']]
    if (-not $strategy -or $strategy['type'] -ne 'x-mitre-detection-strategy' -or -not (Current $strategy)) { continue }
    if (-not $techniqueAnalytics.ContainsKey($rel['target_ref'])) { $techniqueAnalytics[$rel['target_ref']] = [ordered]@{} }
    foreach ($analyticRef in $strategy['x_mitre_analytic_refs']) {
        $analytic = $byId[$analyticRef]
        if (-not $analytic -or -not (Current $analytic)) { continue }
        $names = @($analytic['x_mitre_log_source_references'] | Where-Object { $_ } | ForEach-Object {
            $ref = $_['x_mitre_data_component_ref']
            if ($ref -and $components.ContainsKey($ref)) { $components[$ref]['name'] }
        } | Sort-Object -Unique)
        if ($names.Count -eq 0) { continue }
        $platforms = @($analytic['x_mitre_platforms'] | Sort-Object)
        $key = ($platforms -join ',') + '|' + ($names -join ',')
        $techniqueAnalytics[$rel['target_ref']][$key] = [ordered]@{ platforms = $platforms; dataComponents = $names }
    }
}

$techniques = foreach ($o in $objects | Where-Object { $_['type'] -eq 'attack-pattern' -and (Current $_) }) {
    $id = AttackId $o
    if (-not $id) { continue }
    [ordered]@{
        id             = $id
        name           = $o['name']
        tactics        = @($o['kill_chain_phases'] | Where-Object { $_['kill_chain_name'] -eq 'mitre-attack' } | ForEach-Object { $_['phase_name'] } | Sort-Object)
        platforms      = @($o['x_mitre_platforms'] | Sort-Object)
        parent         = if ($o['x_mitre_is_subtechnique']) { $id.Split('.')[0] } else { $null }
        analytics      = @(if ($techniqueAnalytics.ContainsKey($o['id'])) {
                $techniqueAnalytics[$o['id']].GetEnumerator() | Sort-Object Key | ForEach-Object { $_.Value } })
    }
}
$techniques = @($techniques | Sort-Object { $_.id })

$year = ([datetime]$collection['modified']).Year
$extract = [ordered]@{
    schemaVersion  = 1
    source         = [ordered]@{
        name        = 'MITRE ATT&CK Enterprise'
        version     = $Version
        url         = $url
        sha256      = $sha
        modified    = ([datetime]$collection['modified']).ToUniversalTime().ToString('yyyy-MM-dd')
        extractedOn = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
    }
    notice         = "© $year The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
    license        = 'The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE''s copyright designation and this license in any such copy.'
    changes        = 'Extracted by Log Source Prioritization (tools/Update-Attack.ps1): tactics in matrix order, techniques and sub-techniques that are not revoked or deprecated with their tactics and platforms, and per technique the analytics of its detection strategies reduced to their platforms and the data components they use (identical ones kept once). Descriptions and other objects are not included.'
    tactics        = @($tactics)
    dataComponents = @($components.Values | ForEach-Object { [ordered]@{ id = AttackId $_; name = $_['name'] } } | Sort-Object { $_.name })
    techniques     = $techniques
}

$previous = if (Test-Path $target) { Get-Content $target -Raw | ConvertFrom-Json -AsHashtable } else { $null }
New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
$json = $extract | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText($target, $json.Replace("`r`n", "`n") + "`n", [Text.UTF8Encoding]::new($false))

$parents = @($techniques | Where-Object { -not $_.parent })
$withComponents = @($techniques | Where-Object { $_.analytics.Count -gt 0 })
Write-Host "Wrote $target"
Write-Host "  ATT&CK Enterprise $Version ($($extract.source.modified)), sha256 $sha"
Write-Host "  $($tactics.Count) tactics, $($parents.Count) techniques, $($techniques.Count - $parents.Count) sub-techniques, $($components.Count) data components"
Write-Host "  $($withComponents.Count) of $($techniques.Count) techniques and sub-techniques have data components"
if ($previous) {
    $old = @{}; foreach ($t in $previous['techniques']) { $old[$t['id']] = $t }
    $new = @{}; foreach ($t in $techniques) { $new[$t.id] = $t }
    $added = @($new.Keys | Where-Object { -not $old.ContainsKey($_) } | Sort-Object)
    $removed = @($old.Keys | Where-Object { -not $new.ContainsKey($_) } | Sort-Object)
    $sig = { param($t) (@($t['analytics'] ?? $t.analytics) | ForEach-Object { ($_['platforms'] -join ',') + '|' + ($_['dataComponents'] -join ',') }) -join ';' }
    $changed = @($new.Keys | Where-Object { $old.ContainsKey($_) -and ((& $sig $old[$_]) -ne (& $sig $new[$_])) } | Sort-Object)
    Write-Host "  against the previous extract ($($previous['source']['version'])): $($added.Count) added, $($removed.Count) removed, $($changed.Count) with other analytics"
}
if (-not $SkipTests) {
    dotnet test (Join-Path $repo 'tests/LogPriority.Tests') --filter 'FullyQualifiedName~Attack'
}
