$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-package-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$checks=0
try {
    $payload=Join-Path $scratch 'payload.txt'
    'benign fixture' | Set-Content -LiteralPath $payload -Encoding ASCII
    $digest=(Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash
    $manifest=Join-Path $scratch 'SHA256SUMS.txt'
    "$digest  payload.txt" | Set-Content -LiteralPath $manifest -Encoding ASCII
    $verify=Join-Path $PSScriptRoot '..\Verify-BnqqPackage.ps1'
    & $verify -PackagePath $scratch | Out-Null
    $checks++
    'changed' | Set-Content -LiteralPath $payload -Encoding ASCII
    $rejected=$false
    try {& $verify -PackagePath $scratch | Out-Null} catch {$rejected=$true}
    if(-not $rejected){throw 'Changed payload not detected'};$checks++
    "$digest  ../outside.txt" | Set-Content -LiteralPath $manifest -Encoding ASCII
    $rejected=$false
    try {& $verify -PackagePath $scratch | Out-Null} catch {$rejected=$true}
    if(-not $rejected){throw 'Traversal path not rejected'};$checks++
    $digest=(Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash
    "$digest  payload.txt" | Set-Content -LiteralPath $manifest -Encoding ASCII
    'private fixture' | Set-Content -LiteralPath (Join-Path $scratch 'report.json') -Encoding ASCII
    $rejected=$false
    try {& $verify -PackagePath $scratch | Out-Null} catch {$rejected=$true}
    if(-not $rejected){throw 'Unexpected private file not detected'};$checks++
    "BNQQ package: $checks checks passed."
} finally {
    if([IO.Path]::GetFullPath($scratch).StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase)){
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}
