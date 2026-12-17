#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ReportPath,
    [string]$OutputPath
)
$ErrorActionPreference='Stop'
$report=Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
$issues=[Collections.Generic.List[string]]::new()
if($report.schema -ne 'bnqq.isolation.v1'){$issues.Add('Unsupported or missing report schema')}
if($report.error){$issues.Add('Provisioning or inspection reported an error')}
$target=$report.target
if(-not $target){$issues.Add('Target VM was not observed')}
else {
    if($target.name -ne 'BNQQ-Trace-Isolated-01'){$issues.Add('Unexpected VM identity')}
    if($target.phase -ne 'hardened_guest_offline'){$issues.Add('Guest OS and hardening are not complete')}
    if($null -eq $target.network_adapters -or $target.network_adapters -ne 0){$issues.Add('Zero network adapters was not verified')}
    if($null -eq $target.integration_services -or @($target.integration_services).Count -eq 0){$issues.Add('Integration-service state is unknown')}
    elseif(@($target.integration_services|Where-Object {$_.Enabled -ne $false}).Count){$issues.Add('An integration service is enabled or unknown')}
    if(@($target.disks).Count -eq 0){$issues.Add('No dedicated virtual disk was observed')}
    foreach($disk in @($target.disks)){
        if(-not $disk){continue}
        if($null -ne $disk.DiskNumber){$issues.Add('Physical disk passthrough is present')}
        if(-not $disk.Path -or [IO.Path]::GetExtension([string]$disk.Path) -ne '.vhdx'){$issues.Add('Dedicated VHDX identity is missing')}
    }
    foreach($field in @('dda_device_count','gpu_partition_count')){
        $property=$target.PSObject.Properties[$field]
        if(-not $property -or $null -eq $property.Value -or $property.Value -ne 0){$issues.Add("$field is nonzero or unknown")}
    }
    foreach($field in @('secure_boot_verified','vtpm_verified','guest_rdp_disabled','basic_session_only','dedicated_disk_boundary_verified','clean_baseline_verified')){
        $property=$target.PSObject.Properties[$field]
        if(-not $property -or $property.Value -ne $true){$issues.Add("$field is not verified")}
    }
}
$status=if(-not $target){'target_unknown'}elseif($target.phase -eq 'blank_guest_unprovisioned'){'shell_created_not_ready'}elseif($issues.Count){'boundary_incomplete'}else{'requires_live_attestation'}
$result=[ordered]@{
    schema='bnqq.isolation-gate.v1';generated_utc=[DateTime]::UtcNow.ToString('o')
    source_report_sha256=(Get-FileHash -LiteralPath $ReportPath -Algorithm SHA256).Hash
    status=$status;sample_import_allowed=$false;issues=$issues.ToArray()
    limitations=@('This offline report review does not authenticate the report or attest the current VM configuration.','Even complete reported settings require live host verification and an authorized sample acquisition route.','A blank VM is infrastructure only and must not receive suspicious samples.')
}
$json=$result|ConvertTo-Json -Depth 8
if($OutputPath){
    $directory=Split-Path ([IO.Path]::GetFullPath($OutputPath)) -Parent
    New-Item -ItemType Directory -Force -Path $directory|Out-Null
    $json|Set-Content -LiteralPath $OutputPath -Encoding UTF8
    $OutputPath
}else{$json}
