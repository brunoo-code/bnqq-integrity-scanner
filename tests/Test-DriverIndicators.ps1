#Requires -Version 5.1
[CmdletBinding()]
param([switch]$VerifyUpstream)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$feed=Get-Content -Raw -LiteralPath (Join-Path $root 'config\driver-indicators.json') | ConvertFrom-Json
if($feed.indicators.Count -lt 1 -or $feed.indicators.Count -gt 20){throw 'Unexpected curated-feed size'}
if($feed.source_commit -notmatch '^[a-f0-9]{40}$'){throw 'Source is not commit-pinned'}
$seen=@{}
foreach($entry in $feed.indicators){
    if($entry.sha256 -notmatch '^[a-f0-9]{64}$'){throw 'Malformed indicator hash'}
    if($seen.ContainsKey($entry.sha256)){throw 'Duplicate hash'}
    $seen[$entry.sha256]=$true
    if($entry.type -ne 'known_vulnerable_driver'){throw 'Incorrect indicator semantics'}
    if($entry.upstream_verified -ne 'TRUE' -or $entry.upstream_category -ne 'vulnerable driver'){throw 'Unverified category'}
    $expected="https://github.com/magicsword-io/LOLDrivers/blob/$($feed.source_commit)/yaml/$($entry.source_record).yaml"
    if($entry.source -ne $expected){throw 'Record source is not commit-pinned'}
    if([string]::IsNullOrWhiteSpace($entry.limitation)){throw 'Missing interpretation caveat'}
}
if($VerifyUpstream){
    $raw=(Invoke-WebRequest -UseBasicParsing -Uri $feed.source_url -TimeoutSec 20).Content
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($raw)))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
    if($digest -ne $feed.source_utf8_sha256){throw 'Pinned source snapshot digest differs'}
    foreach($entry in $feed.indicators){
        $recordUrl="https://raw.githubusercontent.com/magicsword-io/LOLDrivers/$($feed.source_commit)/yaml/$($entry.source_record).yaml"
        $record=(Invoke-WebRequest -UseBasicParsing -Uri $recordUrl -TimeoutSec 20).Content
        if($record -notmatch [regex]::Escape($entry.sha256)){throw "Hash not present in pinned source record: $($entry.sha256)"}
    }
}
Write-Output ("BNQQ driver indicators: {0} unique sourced hashes validated. Upstream verified: {1}" -f $feed.indicators.Count,[bool]$VerifyUpstream)
