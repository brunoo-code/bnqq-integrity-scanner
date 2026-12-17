#Requires -Version 5.1
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '..\Bnqq.Analysis.psm1') -Force
$script:checks=0
function Check($Condition,$Message){if(-not $Condition){throw $Message};$script:checks++}
# These are metadata routing fixtures, not binary cheat samples.
$hash='bb7ed6a952c5738c786dd63a3fbe503ff2ecddc0d1ee6204c1cea504fd7982fc'
$indicator=[pscustomobject]@{
    sha256=$hash;label='Phase.uno loader, source-reported'
    type='publisher_reported_multigame_loader'
    source='https://clubhouseac.com/research/phase-uno-cheat-suite'
    games_claimed=@('FiveM','Valorant');payload_games_recovered=@('FiveM')
    validation='source_text_checked_not_independently_sample_verified'
    independent_corroboration='not_found_in_public_search'
    sample_acquired=$false
}
$feed=[pscustomobject]@{indicators=@($indicator)}
$file=[pscustomobject]@{path='C:\Fixture\renamed.exe';exists=$true;sha256=$hash;signature_status='NotSigned';pe_image=$true}
$r=@(Get-BnqqFindings -Files @($file) -Indicators $feed)
Check ($r.Count -eq 1) 'Expected one exact sourced identity match.'
Check ($r[0].rule_id -eq 'CHEAT.PUBLISHER_REPORTED_MULTIGAME_HASH') 'Multigame source attribution must have its own rule.'
Check ($r[0].confidence -eq 'publisher_reported') 'Source attribution must not be promoted to independently validated.'
Check ($r[0].title -notmatch 'validated|proven|Valorant cheat') 'Title must not claim verified Valorant functionality.'
Check ($r[0].limitations -match 'Valorant functionality is unverified') 'Limitations must preserve the missing Valorant validation.'
Check ($r[0].limitations -match 'does not establish execution') 'Identity alone must not imply execution.'
Check (($r[0].evidence -join ' ') -match 'SampleAcquired=False') 'Report must expose lack of sample acquisition.'
Check (($r[0].evidence -join ' ') -match 'PayloadGamesRecovered=FiveM') 'Claimed games and recovered payload games must remain distinct.'
Check (($r[0].evidence -join ' ') -notmatch 'Artifact=') 'No observed process must be invented.'
$file.sha256='a'*64
Check (@(Get-BnqqFindings -Files @($file) -Indicators $feed).Count -eq 0) 'An unrelated hash must not match.'
$file.sha256=$hash;$file.path='C:\Fixture\Spotify.exe'
Check (@(Get-BnqqFindings -Files @($file) -Indicators $feed).Count -eq 1) 'Familiar file names must not suppress exact identity evidence.'
$indicator.source='http://example.test/report'
$rejected=$false
try{Get-BnqqFindings -Files @() -Indicators $feed}catch{$rejected=$true}
Check $rejected 'Multigame attribution must require HTTPS provenance.'
Write-Host "BNQQ multigame attribution: $script:checks checks passed. Metadata routing only; no cheat binary tested."
