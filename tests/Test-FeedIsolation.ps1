#Requires -Version 5.1
$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-feed-isolation-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $bad=Join-Path $scratch 'invalid.json'
    '{"indicators":[{"sha256":"not-a-hash","source":"fixture","type":"fixture","label":"fixture"}]}' | Set-Content -LiteralPath $bad -Encoding UTF8
    $out=Join-Path $scratch 'reports'
    $null=& (Join-Path $PSScriptRoot '..\Scan-BnqqIntegrity.ps1') -Indicators $bad -MaxFiles 1 -SkipSignatures -CimTimeoutSeconds 2 -FileBudgetSeconds 10 -OutputPath $out 6>$null
    $json=Get-ChildItem -LiteralPath $out -Filter '*.json' -File | Select-Object -First 1
    if(-not $json){throw 'Expected partial-coverage report'}
    $r=Get-Content -Raw -LiteralPath $json.FullName | ConvertFrom-Json
    if(@($r.indicator_feeds | Where-Object {$_.kind -eq 'custom' -and $_.status -eq 'failed'}).Count -ne 1){throw 'Invalid custom feed must be reported failed'}
    if(@($r.indicator_feeds | Where-Object {$_.kind -eq 'known_vulnerable_drivers' -and $_.status -eq 'loaded' -and $_.count -gt 0}).Count -ne 1){throw 'Valid default feed must remain loaded'}
    if(@($r.coverage | Where-Object {$_.collector -eq 'analysis' -and $_.status -eq 'complete'}).Count -ne 1){throw 'Malformed custom feed must not suppress analysis'}
    'BNQQ feed isolation: 4 checks passed. Invalid custom feed excluded; valid feed analysis continued.'
} finally {
    $resolved=[IO.Path]::GetFullPath($scratch)
    if($resolved.StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($resolved) -match '^bnqq-feed-isolation-[a-f0-9]{32}$'){
        Remove-Item -LiteralPath $resolved -Recurse -Force
    } else {throw 'Refusing cleanup outside test directory'}
}
