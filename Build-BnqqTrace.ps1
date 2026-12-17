[CmdletBinding()]
param([string]$OutputDirectory)
$ErrorActionPreference='Stop'
if(-not $OutputDirectory){$OutputDirectory=Join-Path $PSScriptRoot 'dist'}
$dist=[IO.Path]::GetFullPath($OutputDirectory)
$allowed=@(
    'BNQQ-Trace.exe','Scan-BnqqIntegrity.ps1','Bnqq.Analysis.psm1',
    'Render-BnqqReport.ps1','Compare-BnqqReports.ps1','Verify-BnqqPackage.ps1','Test-BnqqCorpus.ps1',
    'README.md','LICENSE','SHA256SUMS.txt',
    'config\indicators.json','config\driver-indicators.json','config\community-cheat-indicators.json','config\community-multigame-indicators.json','config\author-source-indicators.json','config\fivem-author-source-indicators.json',
    'licenses\LOLDrivers-Apache-2.0.txt','docs\research\DRIVER-SOURCES.md',
    'docs\research\CHEAT-SOURCES.md','docs\research\PRIVACY.md','docs\research\FIVEM-VALIDATION-v03.md','docs\research\VALORANT-VALIDATION-v03.md','docs\CORPUS-VALIDATION.md','docs\isolation\PUBLIC-SAMPLES-v2.md','docs\isolation\FIVEM-AUTHOR-SOURCE.md','docs\isolation\GUEST-VALIDATION-v04.md'
)
if(Test-Path -LiteralPath $dist){
    $unexpected=@(Get-ChildItem -LiteralPath $dist -Recurse -Force -File | Where-Object {
        $_.FullName.Substring($dist.Length+1) -notin $allowed
    })
    if($unexpected.Count){throw 'Output directory contains files outside the distribution allowlist. Choose a fresh -OutputDirectory; no files were deleted.'}
}
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:winexe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/out:$dist\BNQQ-Trace.exe" "$PSScriptRoot\BnqqTrace.cs"
if($LASTEXITCODE -ne 0){throw 'Build failed'}
foreach($f in $allowed | Where-Object {$_ -notin @('BNQQ-Trace.exe','SHA256SUMS.txt')}){
    $destination=Join-Path $dist $f
    New-Item -ItemType Directory -Force -Path (Split-Path $destination -Parent) | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $f) -Destination $destination
}
$manifest=foreach($f in $allowed | Where-Object {$_ -ne 'SHA256SUMS.txt'} | Sort-Object){
    '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $dist $f) -Algorithm SHA256).Hash.ToLowerInvariant(),$f.Replace('\','/')
}
$manifest | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII
& (Join-Path $dist 'Verify-BnqqPackage.ps1') -PackagePath $dist
Write-Output (Join-Path $dist 'BNQQ-Trace.exe')
