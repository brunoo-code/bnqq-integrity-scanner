#Requires -Version 5.1
[CmdletBinding()]
param([string]$PackagePath=$PSScriptRoot)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($PackagePath).TrimEnd('\')+'\'
$manifest=Join-Path $root 'SHA256SUMS.txt'
$expected=@{}
foreach($line in Get-Content -LiteralPath $manifest){
    if($line -notmatch '^([a-fA-F0-9]{64})  ([^:]+)$'){throw 'Malformed package manifest'}
    $hash=$Matches[1];$relative=$Matches[2]
    if($relative -match '(^[/\\]|(^|[/\\])\.\.([/\\]|$))'){throw 'Unsafe manifest path'}
    $file=[IO.Path]::GetFullPath((Join-Path $root $relative))
    if(-not $file.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw 'Manifest path leaves package'}
    if($expected.ContainsKey($file)){throw 'Duplicate manifest entry'}
    $expected[$file]=$true
    if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hash){throw "Package digest mismatch: $relative"}
}
$extras=@(Get-ChildItem -LiteralPath $root -Recurse -Force -File | Where-Object {
    $_.FullName -ne $manifest -and -not $expected.ContainsKey($_.FullName)
})
if($extras.Count){throw 'Package contains unexpected files; do not distribute reports or unlisted content'}
if(-not $expected.Count){throw 'Empty package manifest'}
Write-Output ("BNQQ package: {0} file hashes verified. This is integrity checking, not publisher authentication." -f $expected.Count)
