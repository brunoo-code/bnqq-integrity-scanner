#Requires -Version 5.1
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\Install-BnqqIsolatedGuest.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile([IO.Path]::GetFullPath($source),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Guest installer has parser errors'}
$guard=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-TargetBoundary'},$true)
if(-not $guard){throw 'Boundary guard missing'}
# Execute only the real read-only boundary function with controlled Hyper-V inventory.
# The deployment body, disk formatting and image application are never invoked.
. ([scriptblock]::Create($guard.Extent.Text))
$vmName='BNQQ-Trace-Isolated-01'
$ExpectedVmId=[Guid]'83217cd3-76f2-4abf-a3e1-ad8340088226'
$diskPath='C:\Fixture\isolated.vhdx'
$script:scenario='valid'
function Get-VM {
    [CmdletBinding()]param($Name)
    [pscustomobject]@{Id=if($script:scenario -eq 'identity'){[Guid]::Empty}else{$ExpectedVmId};State=if($script:scenario -eq 'running'){'Running'}else{'Off'};Generation=2}
}
function Get-VMNetworkAdapter {[CmdletBinding()]param($VMName) if($script:scenario -eq 'network'){[pscustomobject]@{Name='NIC'}}}
function Get-VMIntegrationService {[CmdletBinding()]param($VMName) [pscustomobject]@{Enabled=($script:scenario -eq 'integration')}}
function Get-VMHardDiskDrive {
    [CmdletBinding()]param($VMName)
    [pscustomobject]@{Path=if($script:scenario -eq 'disk_path'){'C:\Fixture\other.vhdx'}else{$diskPath};DiskNumber=if($script:scenario -eq 'physical'){0}else{$null}}
}
function Get-VMAssignableDevice {[CmdletBinding()]param($VMName) if($script:scenario -eq 'dda'){[pscustomobject]@{Name='assigned'}}}
function Get-VMGpuPartitionAdapter {[CmdletBinding()]param($VMName) if($script:scenario -eq 'gpu'){[pscustomobject]@{Name='GPU'}}}
function Get-VMFirmware {[CmdletBinding()]param($VMName) [pscustomobject]@{SecureBoot=if($script:scenario -eq 'secure_boot'){'Off'}else{'On'}}}
function Get-VMSecurity {[CmdletBinding()]param($VMName) [pscustomobject]@{TpmEnabled=($script:scenario -ne 'tpm')}}
function Get-VHD {
    [CmdletBinding()]param($Path)
    [pscustomobject]@{Attached=($script:scenario -eq 'attached');VhdType='Dynamic';ParentPath=if($script:scenario -eq 'parent'){'C:\Fixture\base.vhdx'}else{$null}}
}
$checks=0
$valid=Assert-TargetBoundary
if($valid.Id -ne $ExpectedVmId){throw 'Valid fixture did not retain its VM identity'}
$checks++
$cases=@{
    identity='identity differs';running='powered-off';network='no network';integration='integration service'
    disk_path='dedicated VHDX';physical='dedicated VHDX';dda='Assignable device';gpu='GPU partition'
    secure_boot='Secure Boot';tpm='Virtual TPM';attached='detached';parent='independent'
}
foreach($entry in $cases.GetEnumerator()){
    $script:scenario=$entry.Key;$rejected=$false
    try{$null=Assert-TargetBoundary}catch{
        if($_.Exception.Message -notmatch [regex]::Escape($entry.Value)){throw "Wrong failure for $($entry.Key): $($_.Exception.Message)"}
        $rejected=$true
    }
    if(-not $rejected){throw "Unsafe inventory was accepted: $($entry.Key)"}
    $checks++
}
Write-Output "BNQQ guest installer: $checks boundary checks passed using controlled read-only inventory. No deployment executed."
