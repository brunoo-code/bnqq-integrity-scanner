# Real collector smoke using benign Windows bytes; no malicious sample is acquired.
$ErrorActionPreference='Stop'
$checks=0
function Check($Condition,[string]$Message) {
    if(-not $Condition){throw $Message}
    $script:checks++
}
$tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$scratch=Join-Path $tempRoot ('bnqq-e2e-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$timer=[Diagnostics.Stopwatch]::StartNew()
try {
    $inputs=Join-Path $scratch 'inputs'
    $reports=Join-Path $scratch 'reports'
    New-Item -ItemType Directory -Path $inputs | Out-Null
    $image=Join-Path $inputs 'benign-notepad.jpg'
    $text=Join-Path $inputs 'ordinary.dat'
    $known=Join-Path $scratch 'benign-indicator.json'
    $notepad=Join-Path $env:WINDIR 'System32\notepad.exe'
    Check (Test-Path -LiteralPath $notepad -PathType Leaf) 'Windows Notepad fixture unavailable'
    Copy-Item -LiteralPath $notepad -Destination $image
    'BNQQ benign text fixture: this is not a PE image.' | Set-Content -LiteralPath $text -Encoding UTF8
    $hash=(Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash
    @{
        schema='bnqq.indicators.v1'
        indicators=@(@{
            sha256=$hash;label='BENIGN Windows Notepad test fixture';type='benign_test_fixture'
            source='BNQQ end-to-end test: copied local Windows Notepad'
        })
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $known -Encoding UTF8
    $collector=Join-Path $PSScriptRoot '..\Scan-BnqqIntegrity.ps1'
    $arguments=@{ScanPath=$inputs;Indicators=$known;MaxFiles=4;SkipSignatures=$true;CimTimeoutSeconds=2;FileBudgetSeconds=15;CommunityCheatIndicators=$true;OutputPath=$reports}
    $null=& $collector @arguments 6>$null
    $reportFile=@(Get-ChildItem -LiteralPath $reports -Filter '*.json' -File)
    Check ($reportFile.Count -eq 1) 'Expected exactly one JSON report'
    $r=Get-Content -Raw -LiteralPath $reportFile[0].FullName | ConvertFrom-Json
    Check ($r.schema -eq 'bnqq.integrity.v3') 'Collector schema mismatch'
    Check (Test-Path -LiteralPath ([IO.Path]::ChangeExtension($reportFile[0].FullName,'.html'))) 'HTML evidence report absent'
    $observed=@($r.files|Where-Object {$_.path -eq $image})
    Check ($observed.Count -eq 1 -and $observed[0].pe_image -eq $true) 'Copied executable PE evidence missing'
    Check ($observed[0].sha256 -eq $hash) 'Actual copied-file hash must be preserved'
    Check ($observed[0].stable_snapshot -eq $true) 'Copied-file inspection must be stable'
    Check (@($r.findings|Where-Object {$_.rule_id -eq 'FILE.PE_DISGUISED_EXTENSION' -and $_.path -eq $image}).Count -eq 1) 'Disguised benign PE must be found'
    Check (@($r.findings|Where-Object {$_.rule_id -eq 'FILE.PE_DISGUISED_EXTENSION' -and $_.path -eq $text}).Count -eq 0) 'Ordinary text DAT must not trigger PE camouflage'
    Check (@($r.findings|Where-Object {$_.rule_id -eq 'IOC.SHA256' -and $_.path -eq $image}).Count -eq 1) 'Benign fixture IOC must be routed end to end'
    Check (@($r.indicator_feeds|Where-Object {$_.status -eq 'loaded'}).Count -eq 3) 'Expected custom, driver and optional community feeds to load'
    Check (@($r.coverage|Where-Object {$_.collector -eq 'analysis' -and $_.status -eq 'complete'}).Count -eq 1) 'Analysis must finish successfully'
    Write-Host ('BNQQ end-to-end: {0} checks passed; {1} artifacts, {2} files inspected in {3:N1}s. Benign fixtures only.' -f $checks,$r.summary.artifacts,$r.summary.inspected_files,$timer.Elapsed.TotalSeconds)
} finally {
    $resolved=[IO.Path]::GetFullPath($scratch)
    if($resolved.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase) -and
        [IO.Path]::GetFileName($resolved) -match '^bnqq-e2e-[a-f0-9]{32}$'){
        Remove-Item -LiteralPath $resolved -Recurse -Force
    } else {throw 'Refusing cleanup outside validated test directory'}
}
