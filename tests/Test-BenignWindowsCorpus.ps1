#Requires -Version 5.1
[CmdletBinding()]
param([switch]$Live)
$ErrorActionPreference='Stop'
if(-not $Live){
    Write-Output 'BNQQ Windows benign controls: skipped. Use -Live for a consented local read-only scan.'
    return
}
$run=Join-Path $env:LOCALAPPDATA ('BNQQ\Trace\benign-controls\'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $run | Out-Null
$candidates=@(
    (Join-Path $env:WINDIR 'System32\cmd.exe'),
    (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'),
    (Join-Path $env:WINDIR 'System32\kernel32.dll'),
    (Join-Path $env:WINDIR 'System32\advapi32.dll'),
    (Join-Path $env:WINDIR 'System32\user32.dll'),
    (Join-Path $env:WINDIR 'System32\notepad.exe'),
    (Join-Path $env:WINDIR 'System32\ntdll.dll')
)
$baseline=[Collections.Generic.List[object]]::new()
$samples=[Collections.Generic.List[object]]::new()
foreach($path in $candidates){
    if($samples.Count -eq 5){break}
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){continue}
    $signature=Get-AuthenticodeSignature -LiteralPath $path
    if($signature.Status -ne 'Valid'){continue}
    $digest=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $baseline.Add([pscustomobject]@{
        path=$path;sha256=$digest;signature_status=[string]$signature.Status
        signer=$signature.SignerCertificate.Subject;observed_utc=[DateTime]::UtcNow.ToString('o')
    })
    $samples.Add([pscustomobject]@{
        path=$path;sha256=$digest;label='benign';game='none'
        source='Local Windows-bundled file with Authenticode Valid at baseline; this is a negative control, not universal proof of benignness.'
        expected_rule_ids=@()
    })
}
if($samples.Count -ne 5){throw 'Could not obtain five signature-valid Windows controls; no completed-control claim may be made.'}
$baseline.ToArray() | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $run 'baseline.json') -Encoding UTF8
$manifest=Join-Path $run 'manifest.json'
@{samples=$samples.ToArray()} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest -Encoding UTF8
$evaluation=Join-Path $run 'evaluation.json'
$null=& (Join-Path $PSScriptRoot '..\Test-BnqqCorpus.ps1') -ManifestPath $manifest -OutputPath $evaluation -CommunityCheatIndicators -CommunityMultigameIndicators -AuthorSourceIndicators
$result=Get-Content -Raw -LiteralPath $evaluation | ConvertFrom-Json
$negative=@($result.metrics | Where-Object {$_.game -eq 'none'})
if($negative.Count -ne 1 -or $negative[0].evaluated -ne 5 -or $negative[0].true_negative -ne 5 -or $negative[0].false_positive -ne 0){
    throw "Windows controls failed or were not fully evaluated. Inspect local evidence: $run"
}
foreach($game in @('FiveM','Valorant')){
    if(@($result.metrics|Where-Object {$_.game -eq $game -and $_.status -eq 'not_evaluated'}).Count -ne 1){
        throw 'A benign control corpus must not assert positive game-specific sample validation.'
    }
}
Write-Output 'BNQQ Windows benign controls: five observed files, five evaluated, zero CHEAT-rule positives.'
if(@($result.samples | Where-Object {@($_.heuristic_rule_ids | Where-Object {$_ -like 'ARTIFACT.AUTHOR_PUBLISHED_*_SOURCE'}).Count -gt 0}).Count){
    throw 'A Windows control incorrectly matched a published-source identity.'
}
Write-Output 'Zero historical author-source identity matches on the five Windows controls.'
Write-Output 'This small Windows-only control set does not measure a population false-positive rate or cheating recall.'
Write-Output ("Private baseline and reports retained locally: {0}" -f $run)
