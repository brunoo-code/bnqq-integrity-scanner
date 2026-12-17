$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '..\Bnqq.Analysis.psm1') -Force
$script:checks=0
function Assert-Fp($Condition,[string]$Message) {
    if(-not $Condition){throw $Message}
    $script:checks++
}
function New-ObservedFile([string]$Path,[string]$Signature='Valid',[bool]$PE=$true) {
    [pscustomobject]@{
        path=$Path;exists=$true;signature_status=$Signature;pe_image=$PE
        sha256=('b'*64);company='Fixture Publisher';original_filename=[IO.Path]::GetFileName($Path)
    }
}

# Names are deliberately not evidence. Simulate the same valid signature/path facts.
$legitimate=@(
    'C:\Users\Fixture\AppData\Roaming\Spotify\Spotify.exe',
    'C:\Users\Fixture\AppData\Local\Discord\Update.exe',
    'C:\Program Files\Razer\Razer Synapse\Razer Synapse.exe',
    'C:\Program Files\LGHUB\lghub.exe'
)
foreach($path in $legitimate) {
    $file=New-ObservedFile $path
    $startup=[pscustomobject]@{kind='autorun';name=[IO.Path]::GetFileNameWithoutExtension($path);path=$path}
    Assert-Fp (@(Get-BnqqFindings -Files @($file) -Artifacts @($startup)).Count -eq 0) "Legitimate signed startup fixture flagged: $path"
}

# A kernel file with no embedded signature can still be signed by catalog.
$driver=New-ObservedFile 'C:\Windows\System32\drivers\peripheral.sys' 'NotSigned'
$driverArtifact=[pscustomobject]@{kind='driver';name='Peripheral';path=$driver.path;state='Running'}
Assert-Fp (@(Get-BnqqFindings -Files @($driver) -Artifacts @($driverArtifact)).Count -eq 0) 'NotSigned driver must not alone become an invalid-signature finding.'

# A trust-engine failure needs a review caveat instead of a cheating verdict.
$driver.signature_status='UnknownError'
$result=@(Get-BnqqFindings -Files @($driver) -Artifacts @($driverArtifact))
Assert-Fp ($result.Count -eq 1 -and $result[0].rule_id -eq 'DRIVER.SIGNATURE_REVIEW') 'Trust errors should require driver review.'
Assert-Fp ($result[0].limitations -match 'Network trust failures|catalog') 'Driver trust review must retain catalog/network caveat.'

# Popular vendor names do not suppress evidence of corruption.
foreach($path in $legitimate) {
    $file=New-ObservedFile $path 'HashMismatch'
    $result=@(Get-BnqqFindings -Files @($file))
    Assert-Fp ($result.Count -eq 1 -and $result[0].rule_id -eq 'FILE.SIGNATURE_HASH_MISMATCH') "Familiar name suppressed digest mismatch: $path"
    Assert-Fp ($result[0].limitations -match 'not proof of cheating') 'Digest mismatch must not establish cheating.'
}

# Unsigned profile location by itself is common and must not trigger.
$unsigned=New-ObservedFile 'C:\Users\Fixture\Downloads\hello.exe' 'NotSigned'
Assert-Fp (@(Get-BnqqFindings -Files @($unsigned)).Count -eq 0) 'Unsigned downloaded EXE without other evidence must not trigger.'
$data=New-ObservedFile 'C:\Users\Fixture\Downloads\notes.dat' 'NotSigned' $false
Assert-Fp (@(Get-BnqqFindings -Files @($data)).Count -eq 0) 'Non-PE data with a DAT extension must not trigger camouflage.'
$unavailable=New-ObservedFile 'C:\Users\Fixture\Downloads\missing.exe' 'UnknownError'
$unavailable.exists=$false
Assert-Fp (@(Get-BnqqFindings -Files @($unavailable)).Count -eq 0) 'Unavailable file is a coverage issue rather than a malicious file.'

# Correlation must link the actual path, not just a shared vendor/process name.
$otherPersistence=[pscustomobject]@{kind='task';name='hello';path='C:\Different\hello.exe'}
Assert-Fp (@(Get-BnqqFindings -Files @($unsigned) -Artifacts @($otherPersistence)).Count -eq 0) 'Unrelated persistence must not correlate solely by name.'

Write-Host "BNQQ false-positive regression: $script:checks checks passed."
