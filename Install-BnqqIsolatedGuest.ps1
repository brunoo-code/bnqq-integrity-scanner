#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$IsoPath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedIsoSha256,
    [Parameter(Mandatory=$true)][Guid]$ExpectedVmId,
    [ValidateRange(1,20)][int]$ImageIndex=1,
    [switch]$StartGuest
)
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop
Import-Module Dism -ErrorAction Stop
$vmName='BNQQ-Trace-Isolated-01'
$root=Join-Path $env:LOCALAPPDATA 'BNQQ\Isolation'
$diskPath=[IO.Path]::GetFullPath((Join-Path $root 'BNQQ-Trace-Isolated-01\isolated.vhdx'))
$private=Join-Path $root 'private'
New-Item -ItemType Directory -Force -Path $root|Out-Null
$progressPath=Join-Path $root 'guest-install.log'
$isoMountedByUs=$false
$vhdMounted=$false
$credentialPath=$null
$answerFile=$null
$stage='preflight'
$failure=$null
$applied=$false
$started=$false
$imageName=$null
$drive=(Get-PSDrive -Name ([IO.Path]::GetPathRoot($diskPath).Substring(0,1)))
function Set-Stage([string]$Value){
    $script:stage=$Value
    $line=('{0} [BNQQ] {1}' -f [DateTime]::UtcNow.ToString('o'),$Value)
    $line|Add-Content -LiteralPath $progressPath -Encoding UTF8
    Write-Host $line
}
function Assert-FreeSpace {
    param([long]$AdditionalBytes=0)
    $available=(Get-PSDrive -Name $drive.Name).Free
    if($available -lt (20GB+$AdditionalBytes)){throw 'Insufficient host free space: preserve 20 GiB plus the expected applied image size.'}
}
function Assert-TargetBoundary {
    $target=Get-VM -Name $vmName -ErrorAction Stop
    if($target.Id -ne $ExpectedVmId){throw 'VM identity differs from the reviewed isolated VM.'}
    if($target.State -ne 'Off'){throw 'Only the powered-off isolated VM may be provisioned.'}
    if($target.Generation -ne 2){throw 'Generation 2 is required.'}
    if(@(Get-VMNetworkAdapter -VMName $vmName).Count){throw 'Isolated VM must have no network adapters.'}
    if(@(Get-VMIntegrationService -VMName $vmName|Where-Object {$_.Enabled}).Count){throw 'An integration service is enabled.'}
    $attached=@(Get-VMHardDiskDrive -VMName $vmName)
    if($attached.Count -ne 1 -or -not $attached[0].Path -or [IO.Path]::GetFullPath($attached[0].Path) -ne $diskPath -or $null -ne $attached[0].DiskNumber){
        throw 'VM must contain only the newly created dedicated VHDX.'
    }
    if(@(Get-VMAssignableDevice -VMName $vmName -ErrorAction Stop).Count){throw 'Assignable device present.'}
    if(Get-Command Get-VMGpuPartitionAdapter -ErrorAction SilentlyContinue){
        if(@(Get-VMGpuPartitionAdapter -VMName $vmName -ErrorAction Stop).Count){throw 'GPU partition present.'}
    } else {throw 'GPU partition query is unavailable; boundary is unknown.'}
    if((Get-VMFirmware -VMName $vmName).SecureBoot -ne 'On'){throw 'Secure Boot is not enabled.'}
    if(-not (Get-VMSecurity -VMName $vmName).TpmEnabled){throw 'Virtual TPM is not enabled.'}
    $vhd=Get-VHD -Path $diskPath -ErrorAction Stop
    if($vhd.Attached -or $vhd.VhdType -ne 'Dynamic' -or $vhd.ParentPath){throw 'Expected a detached, independent dynamic VHDX.'}
    $target
}
try {
    Set-Stage 'preflight'
    $vm=Assert-TargetBoundary
    Assert-FreeSpace
    $iso=Get-Item -LiteralPath $IsoPath -ErrorAction Stop
    if($iso.PSIsContainer -or $iso.Extension -ne '.iso' -or ($iso.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Provide a literal, regular ISO file.'}
    Write-Host '[BNQQ] Verifying official-media file identity...'
    $actual=(Get-FileHash -LiteralPath $iso.FullName -Algorithm SHA256).Hash
    if($actual -ne $ExpectedIsoSha256){throw 'ISO SHA-256 differs from the reviewed expected value.'}
    # SHA equality validates identity only; obtain the expected value independently.
    $image=Get-DiskImage -ImagePath $iso.FullName
    if(-not $image.Attached){$image=Mount-DiskImage -ImagePath $iso.FullName -PassThru;$isoMountedByUs=$true}
    $volumes=@($image|Get-Volume|Where-Object {$_.DriveLetter})
    if($volumes.Count -ne 1){throw 'Expected exactly one mounted installation-media volume.'}
    $mediaRoot=([string]$volumes[0].DriveLetter)+':\'
    $wim=Join-Path $mediaRoot 'sources\install.wim'
    if(-not (Test-Path -LiteralPath $wim)){$wim=Join-Path $mediaRoot 'sources\install.esd'}
    if(-not (Test-Path -LiteralPath $wim)){throw 'Installation image was not found on the ISO.'}
    $info=Get-WindowsImage -ImagePath $wim -Index $ImageIndex
    $imageName=$info.ImageName
    if($info.EditionId -notin @('EnterpriseSEval','EnterpriseEval')){throw "Selected image is not an expected Enterprise evaluation edition: $($info.EditionId)"}
    if($info.Architecture -notin @(9,'x64','amd64')){throw 'Expected an x64 Windows image.'}
    if([long]$info.ImageSize -le 0){throw 'Applied image size is unknown; host-space reserve cannot be checked.'}
    Assert-FreeSpace -AdditionalBytes ([long]$info.ImageSize)
    Set-Stage 'verify_blank_virtual_disk'
    $mounted=Mount-VHD -Path $diskPath -NoDriveLetter -Passthru
    $vhdMounted=$true
    $disk=Get-Disk -Number $mounted.DiskNumber -ErrorAction Stop
    $verified=Get-VHD -DiskNumber $disk.Number -ErrorAction Stop
    if([IO.Path]::GetFullPath($verified.Path) -ne $diskPath){throw 'Mounted disk identity mismatch; refusing to partition.'}
    if($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW'){throw 'Target is not a blank, non-system virtual disk; no partition changes performed.'}
    Set-Stage 'partition_blank_virtual_disk'
    Write-Host '[BNQQ] Initializing only the verified blank isolated VHDX...'
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT | Out-Null
    $efi=New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -AssignDriveLetter
    $efi|Format-Volume -FileSystem FAT32 -NewFileSystemLabel 'BNQQ EFI' -Confirm:$false|Out-Null
    New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'|Out-Null
    $windows=New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    $windows|Format-Volume -FileSystem NTFS -NewFileSystemLabel 'BNQQ Isolated' -Confirm:$false|Out-Null
    $windowsRoot=([string]$windows.DriveLetter)+':\'
    $efiRoot=([string]$efi.DriveLetter)+':\'
    Set-Stage 'apply_official_windows_image'
    Write-Host ('[BNQQ] Applying {0}; this can take several minutes...' -f $imageName)
    Expand-WindowsImage -ImagePath $wim -Index $ImageIndex -ApplyPath $windowsRoot -CheckIntegrity -Verify -LogPath (Join-Path $root 'guest-image-apply.log')|Out-Null
    $applied=$true
    Assert-FreeSpace
    Set-Stage 'configure_guest_first_boot'
    & (Join-Path $env:WINDIR 'System32\bcdboot.exe') (Join-Path $windowsRoot 'Windows') /s $efiRoot /f UEFI
    if($LASTEXITCODE -ne 0){throw 'BCDBoot failed for the isolated EFI partition.'}
    New-Item -ItemType Directory -Force -Path $private|Out-Null
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.SetOwner($sid)
    foreach($entry in @($sid,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))){
        $rule=New-Object Security.AccessControl.FileSystemAccessRule($entry,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $private -AclObject $acl
    $bytes=New-Object byte[] 24
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
    $password='Bq!'+([BitConverter]::ToString($bytes)).Replace('-','')+'a'
    $credential=New-Object Management.Automation.PSCredential('BNQQAnalyst',(ConvertTo-SecureString $password -AsPlainText -Force))
    $credentialPath=Join-Path $private 'guest-credential.clixml'
    $credential|Export-Clixml -LiteralPath $credentialPath
    $xml=@"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>BNQQ-ISOLATED</ComputerName><TimeZone>UTC</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v fDisableClip /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>3</Order><Path>reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v fDisableCdm /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>1</ProtectYourPC></OOBE>
      <UserAccounts><LocalAccounts><LocalAccount wcm:action="add">
        <Name>BNQQAnalyst</Name><DisplayName>BNQQ Analyst</DisplayName><Group>Administrators</Group>
        <Password><Value>$password</Value><PlainText>true</PlainText></Password>
      </LocalAccount></LocalAccounts></UserAccounts>
    </component>
  </settings>
</unattend>
"@
    [xml]$answer=$xml
    $panther=Join-Path $windowsRoot 'Windows\Panther'
    New-Item -ItemType Directory -Force -Path $panther|Out-Null
    $answerFile=Join-Path $panther 'unattend.xml'
    $answer.Save($answerFile)
    $password=$null;$xml=$null;$answer=$null
    Set-Stage 'guest_image_prepared'
} catch {
    $failure=$_.Exception.Message
    ('{0} [BNQQ] FAILED stage={1}: {2}' -f [DateTime]::UtcNow.ToString('o'),$stage,$failure)|Add-Content -LiteralPath $progressPath -Encoding UTF8
} finally {
    if($vhdMounted){try{Dismount-VHD -Path $diskPath -ErrorAction Stop}catch{if(-not $failure){$failure=$_.Exception.Message}}}
    if($isoMountedByUs){try{Dismount-DiskImage -ImagePath $iso.FullName -ErrorAction Stop}catch{if(-not $failure){$failure=$_.Exception.Message}}}
}
if(-not $failure -and $StartGuest){
    try{
        $null=Assert-TargetBoundary
        Assert-FreeSpace
        Start-VM -Name $vmName|Out-Null
        $started=$true;Set-Stage 'first_boot_started'
    }catch{$failure=$_.Exception.Message}
}
$report=[ordered]@{
    schema='bnqq.guest-install.v1';generated_utc=[DateTime]::UtcNow.ToString('o')
    vm_name=$vmName;vm_id=[string]$ExpectedVmId;image_name=$imageName
    iso_sha256=$ExpectedIsoSha256;stage=$stage;image_applied=$applied;guest_started=$started
    credential_path=$credentialPath;progress_log=$progressPath;error=$failure;sample_import_allowed=$false
    limitations=@('No suspicious sample is imported or executed.','Expected ISO hash must be independently reviewed.','First boot completion, guest hardening, answer-file secret cleanup, patching and live isolation admission remain mandatory.','The host credential is DPAPI-protected for the provisioning user; the guest answer file contains a temporary cleartext password until verified cleanup.')
}
New-Item -ItemType Directory -Force -Path $root|Out-Null
$reportPath=Join-Path $root 'guest-install-status.json'
$report|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $reportPath -Encoding UTF8
$reportPath
if($failure){throw $failure}
