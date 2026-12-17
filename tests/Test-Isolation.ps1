#Requires -Version 5.1
$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-isolation-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch|Out-Null
$checks=0
try{
    $inputFile=Join-Path $scratch 'status.json'
    $outputFile=Join-Path $scratch 'gate.json'
    $tool=Join-Path $PSScriptRoot '..\Test-BnqqIsolation.ps1'
    $fixture=[ordered]@{
        schema='bnqq.isolation.v1'
        target=[ordered]@{
            name='BNQQ-Trace-Isolated-01';phase='blank_guest_unprovisioned'
            network_adapters=0
            integration_services=@(@{Name='fixture';Enabled=$false})
            disks=@(@{Path='C:\Fixture\isolated.vhdx';DiskNumber=$null})
        }
    }
    $fixture|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $inputFile -Encoding UTF8
    $null=& $tool -ReportPath $inputFile -OutputPath $outputFile
    $r=Get-Content -Raw -LiteralPath $outputFile|ConvertFrom-Json
    if($r.status -ne 'shell_created_not_ready' -or $r.sample_import_allowed){throw 'Blank VM must be refused'}
    $checks++
    if(($r.issues -join ' ') -notmatch 'dda_device_count.*unknown'){throw 'Absent device inventory must remain unknown'}
    $checks++
    $fixture.target.phase='hardened_guest_offline'
    $fixture.target.network_adapters=1
    $fixture|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $inputFile -Encoding UTF8
    $null=& $tool -ReportPath $inputFile -OutputPath $outputFile
    $r=Get-Content -Raw -LiteralPath $outputFile|ConvertFrom-Json
    if($r.status -ne 'boundary_incomplete' -or $r.sample_import_allowed){throw 'Networked or incomplete VM must be refused'}
    $checks++
    $fixture.target.network_adapters=0
    foreach($field in @('dda_device_count','gpu_partition_count')){$fixture.target[$field]=0}
    foreach($field in @('secure_boot_verified','vtpm_verified','guest_rdp_disabled','basic_session_only','dedicated_disk_boundary_verified','clean_baseline_verified')){$fixture.target[$field]=$true}
    $fixture|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $inputFile -Encoding UTF8
    $null=& $tool -ReportPath $inputFile -OutputPath $outputFile
    $r=Get-Content -Raw -LiteralPath $outputFile|ConvertFrom-Json
    if($r.status -ne 'requires_live_attestation' -or $r.sample_import_allowed){throw 'Offline asserted settings cannot authorize imports'}
    $checks++
    if($r.source_report_sha256 -ne (Get-FileHash $inputFile -Algorithm SHA256).Hash){throw 'Input digest was not preserved'}
    $checks++
    "BNQQ isolation gate: $checks checks passed."
}finally{
    $full=[IO.Path]::GetFullPath($scratch)
    if($full.StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($full) -match '^bnqq-isolation-test-[a-f0-9]{32}$'){
        Remove-Item -LiteralPath $full -Recurse -Force
    }else{throw 'Unsafe test cleanup path'}
}
