$ErrorActionPreference='Stop'
$dist=Join-Path $PSScriptRoot 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:winexe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/out:$dist\BNQQ-Trace.exe" "$PSScriptRoot\BnqqTrace.cs"
if($LASTEXITCODE -ne 0){throw 'Build failed'}
foreach($f in @('Scan-BnqqIntegrity.ps1','Bnqq.Analysis.psm1','Render-BnqqReport.ps1','README.md','LICENSE')){
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $f) -Destination $dist
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'config') -Destination $dist -Recurse -Force
Write-Output (Join-Path $dist 'BNQQ-Trace.exe')
