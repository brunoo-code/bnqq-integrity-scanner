$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '..\Bnqq.Analysis.psm1') -Force
$script:checks=0
function Check($Condition,[string]$Message) {
    if(-not $Condition){throw $Message}
    $script:checks++
}
function MetadataFile([string]$Hash,[string]$Path='C:\Fixture\renamed.bin') {
    [pscustomobject]@{path=$Path;exists=$true;sha256=$Hash;signature_status='Valid';pe_image=$true}
}
# These are rule-routing/metadata regression tests. No malicious samples are
# acquired, reconstructed, executed or certified by this suite.
$community=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\config\community-cheat-indicators.json') | ConvertFrom-Json
$drivers=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\config\driver-indicators.json') | ConvertFrom-Json
foreach($i in @($community.indicators)){
    $f=MetadataFile $i.sha256
    $r=@(Get-BnqqFindings -Files @($f) -Indicators $community)
    Check ($r.Count -eq 1) 'Each published source hash must route to exactly one finding.'
    Check ($r[0].rule_id -eq 'CHEAT.PUBLISHER_REPORTED_FIVEM_HASH') 'FiveM attribution must retain its source-reported rule class.'
    Check ($r[0].confidence -eq 'publisher_reported') 'A source claim must not be promoted to sample-verified confidence.'
    Check ($r[0].limitations -match 'not independently analyzed') 'Independent-validation limitation must be shown.'
    Check (($r[0].evidence -join ' ') -match [regex]::Escape($i.source)) 'The evidence must name the actual source.'
}
foreach($i in @($drivers.indicators)){
    $f=MetadataFile $i.sha256
    $r=@(Get-BnqqFindings -Files @($f) -Indicators $drivers)
    Check ($r.Count -eq 1 -and $r[0].rule_id -eq 'DRIVER.KNOWN_VULNERABLE_HASH') 'A catalogued driver must not be classified as a cheat.'
    Check ($r[0].limitations -match 'does not establish driver loading, exploitation or cheating') 'Driver presence requires a misuse limitation.'
}
$item=$drivers.indicators[0]
$f=MetadataFile $item.sha256
$duplicates=[pscustomobject]@{indicators=@($item,$item)}
$r=@(Get-BnqqFindings -Files @($f) -Indicators $duplicates)
Check ($r.Count -eq 1) 'Duplicate hash/source records must not multiply findings.'
Check (($r[0].evidence -join ' ') -notmatch 'Artifact=') 'Without a matching artifact, the finding must not invent a running driver.'
$links=@([pscustomobject]@{kind='driver';name='fixture';path=$f.path;state='Running';pid=$null})
$r=@(Get-BnqqFindings -Files @($f) -Artifacts $links -Indicators $drivers)
Check (($r[0].evidence -join ' ') -match 'Artifact=driver;name=fixture;state=Running') 'Matching observed service state should be retained as context.'
$unrelated=@([pscustomobject]@{kind='driver';name='other';path='C:\other.sys';state='Running'})
$r=@(Get-BnqqFindings -Files @($f) -Artifacts $unrelated -Indicators $drivers)
Check (($r[0].evidence -join ' ') -notmatch 'Artifact=') 'Running state from an unrelated path must not be transferred to a hash hit.'
$uppercase=MetadataFile $item.sha256.ToUpperInvariant()
Check (@(Get-BnqqFindings -Files @($uppercase) -Indicators $drivers).Count -eq 1) 'Hash casing must not change identity.'
$bad=[pscustomobject]@{indicators=@([pscustomobject]@{sha256=('a'*64);label='x';type='known_vulnerable_driver';source='not a URL'})}
$rejected=$false
try { Get-BnqqFindings -Files @() -Indicators $bad } catch {$rejected=$true}
Check $rejected 'Specialized source attribution must reject a missing HTTPS provenance URL.'
Write-Host "BNQQ indicator metadata routing: $script:checks checks passed. Not a binary sample validation."
