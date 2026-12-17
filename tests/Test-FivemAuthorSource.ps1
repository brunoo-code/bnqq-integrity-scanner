#Requires -Version 5.1
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '..\Bnqq.Analysis.psm1') -Force
$feed=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\config\fivem-author-source-indicators.json')|ConvertFrom-Json
$checks=0
function Check($Condition,[string]$Message){if(-not $Condition){throw $Message};$script:checks++}
Check ($feed.indicators.Count -eq 1) 'Expected one reviewed game-specific FiveM source identity.'
$entry=$feed.indicators[0]
Check ($entry.game -eq 'FiveM' -and $entry.sample_form -eq 'cpp_source') 'Expected game-specific C++ source metadata.'
$file=[pscustomobject]@{path='C:\Fixture\renamed.txt';exists=$true;sha256=$entry.sha256;signature_status='NotSigned';pe_image=$false}
$result=@(Get-BnqqFindings -Files @($file) -Indicators $feed)
Check ($result.Count -eq 1) 'Exact source identity should produce one finding.'
Check ($result[0].rule_id -eq 'ARTIFACT.AUTHOR_PUBLISHED_FIVEM_SOURCE') 'FiveM source identity must retain its specific artifact class.'
Check ($result[0].rule_id -notlike 'CHEAT.*') 'Source possession is not a functioning-cheat detection.'
Check ($result[0].severity -eq 'medium') 'Historical source possession is a review-level observation.'
Check (($result[0].evidence -join ' ') -match [regex]::Escape($entry.source_commit)) 'Pinned source revision must be preserved.'
Check (($result[0].limitations -join ' ') -match 'not establish|does not establish') 'Runtime and efficacy limitations must remain explicit.'
$file.path='C:\Fixture\image.jpg'
Check (@(Get-BnqqFindings -Files @($file) -Indicators $feed).Count -eq 1) 'Renaming source text must not change exact-byte identity.'
$file.sha256='0'*64;$file.path='C:\Fixture\esp.cpp'
Check (@(Get-BnqqFindings -Files @($file) -Indicators $feed).Count -eq 0) 'A familiar filename with different bytes must not match.'
foreach($change in @(@{field='sample_form';value='pe_binary'},@{field='game';value='Valorant'},@{field='raw_url';value=$entry.raw_url.Replace($entry.source_commit,'main')})){
    $copy=$entry|ConvertTo-Json -Depth 8|ConvertFrom-Json
    $copy.($change.field)=$change.value
    $rejected=$false
    try{$null=Get-BnqqFindings -Files @() -Indicators ([pscustomobject]@{indicators=@($copy)})}catch{$rejected=$true}
    Check $rejected ("Incompatible or unpinned "+$change.field+" must be rejected.")
}
Write-Output "BNQQ FiveM published-source metadata: $checks checks passed. No source executed and no binary/current-game efficacy tested."
