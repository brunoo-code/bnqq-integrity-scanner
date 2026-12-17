#Requires -Version 5.1
[CmdletBinding()]
param([switch]$VerifyUpstream)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '..\Bnqq.Analysis.psm1') -Force
$feed=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\config\author-source-indicators.json') | ConvertFrom-Json
$script:checks=0
function Check($Condition,[string]$Message) {
    if(-not $Condition){throw $Message}
    $script:checks++
}
function Artifact([string]$Hash,[string]$Path='C:\Fixture\renamed.txt') {
    [pscustomobject]@{path=$Path;exists=$true;sha256=$Hash;signature_status='NotSigned';pe_image=$false}
}
Check ($feed.indicators.Count -eq 2) 'Expected the two reviewed historical source identities.'
foreach($indicator in $feed.indicators){
    $f=Artifact $indicator.sha256
    $r=@(Get-BnqqFindings -Files @($f) -Indicators $feed)
    Check ($r.Count -eq 1) 'Each exact source hash should yield one identity finding.'
    Check ($r[0].rule_id -eq 'ARTIFACT.AUTHOR_PUBLISHED_VALORANT_SOURCE') 'Historical source identity must not become a CHEAT verdict.'
    Check ($r[0].confidence -eq 'author_source_identity') 'Confidence must name source identity.'
    Check ($r[0].severity -eq 'medium') 'Presence of historical source is a review-level finding.'
    Check (($r[0].evidence -join ' ') -match [regex]::Escape($indicator.source_commit)) 'Finding must preserve the pinned commit.'
    Check (($r[0].evidence -join ' ') -match "License=$($indicator.license)") 'Finding must preserve license attribution.'
    Check ($r[0].limitations -match 'not executed|not independently|not a functioning') 'Finding must preserve non-execution/current-game limits.'
    $f.sha256='f'*64
    Check (@(Get-BnqqFindings -Files @($f) -Indicators $feed).Count -eq 0) 'Different source bytes must not match.'
}
foreach($path in @('C:\Fixture\Valorant.py','C:\Fixture\Spotify.exe','C:\Fixture\Razer.exe','C:\Fixture\Logitech.exe')){
    Check (@(Get-BnqqFindings -Files @((Artifact ('e'*64) $path)) -Indicators $feed).Count -eq 0) 'Names alone must not match an author artifact.'
}
$entry=$feed.indicators[0]
foreach($field in @('source_commit','license','raw_url','license_source','sample_form','source')){
    $copy=$entry|ConvertTo-Json -Depth 8|ConvertFrom-Json
    $copy.$field=''
    $bad=[pscustomobject]@{indicators=@($copy)}
    $rejected=$false
    try {$null=Get-BnqqFindings -Files @() -Indicators $bad}catch{$rejected=$true}
    Check $rejected "Missing $field must reject an author-source feed before matching."
}
$copy=$entry|ConvertTo-Json -Depth 8|ConvertFrom-Json
$copy.raw_url=$copy.raw_url.Replace($copy.source_commit,'main')
$rejected=$false
try {$null=Get-BnqqFindings -Files @() -Indicators ([pscustomobject]@{indicators=@($copy)})}catch{$rejected=$true}
Check $rejected 'Mutable branch raw URLs must not pass a pinned source check.'
if($VerifyUpstream){
    Add-Type -AssemblyName System.Net.Http
    $client=New-Object Net.Http.HttpClient
    $client.Timeout=[TimeSpan]::FromSeconds(30)
    try {
        foreach($indicator in $feed.indicators){
            # Inspect author-published source as bytes in memory only; never save or execute.
            $bytes=$client.GetByteArrayAsync([string]$indicator.raw_url).GetAwaiter().GetResult()
            $sha=[Security.Cryptography.SHA256]::Create()
            try {$actual=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
            Check ($actual -eq $indicator.sha256) 'Pinned upstream source hash differs.'
            Check ($bytes.Length -eq $indicator.size_bytes) 'Pinned upstream source size differs.'
        }
    } finally {$client.Dispose()}
}
Write-Host ("BNQQ historical author-source identity: {0} checks passed. Upstream byte identity checked: {1}. No source executed or current game functionality validated." -f $script:checks,[bool]$VerifyUpstream)
