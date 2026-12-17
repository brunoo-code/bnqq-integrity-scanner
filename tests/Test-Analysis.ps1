$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '..\Bnqq.Analysis.psm1') -Force
$script:checks=0
function Assert($Condition,$Message) {
    if (-not $Condition) { throw $Message }
    $script:checks++
}
function File($Path,$Status='Valid',$Pe=$true) {
    [pscustomobject]@{path=$Path;signature_status=$Status;exists=$true;pe_image=$Pe;sha256=('a'*64)}
}
$empty=[pscustomobject]@{indicators=@()}
$f=File 'C:\Users\Fixture\AppData\Local\Discord\Discord.exe'
$a=@([pscustomobject]@{kind='autorun';name='Discord';path=$f.path})
Assert (@(Get-BnqqFindings -Files @($f) -Artifacts $a -Indicators $empty).Count -eq 0) 'Signed per-user startup application must not produce a finding.'
$f=File 'C:\Windows\System32\drivers\vendor.sys' 'NotSigned'
$a=@([pscustomobject]@{kind='driver';name='Vendor';state='Running';path=$f.path})
Assert (@(Get-BnqqFindings -Files @($f) -Artifacts $a).Count -eq 0) 'Catalog-only signing cannot be treated as an invalid driver signature.'
$f=File 'C:\Users\Fixture\AppData\Local\Spotify\Spotify.exe' 'HashMismatch'
$r=@(Get-BnqqFindings -Files @($f))
Assert ($r[0].rule_id -eq 'FILE.SIGNATURE_HASH_MISMATCH') 'A familiar vendor name must not suppress a digest mismatch.'
Assert (($r[0].evidence -join ' ') -match 'Get-AuthenticodeSignature') 'Finding must name its evidence source.'
$f=File 'C:\Users\Fixture\AppData\Local\data.dat'
$r=@(Get-BnqqFindings -Files @($f))
Assert ($r[0].rule_id -eq 'FILE.PE_DISGUISED_EXTENSION') 'PE images with disguised extensions must be reported.'
$f.pe_image=$false
Assert (@(Get-BnqqFindings -Files @($f)).Count -eq 0) 'An ordinary DAT file must not be flagged.'
$f=File 'C:\Users\Fixture\AppData\Local\tool.exe' 'NotSigned'
$a=@([pscustomobject]@{kind='task';name='Fixture';path=$f.path})
Assert (@(Get-BnqqFindings -Files @($f)).Count -eq 0) 'Unsigned file without correlation must not produce a persistence finding.'
Assert (@(Get-BnqqFindings -Files @($f) -Artifacts $a)[0].rule_id -eq 'PERSISTENCE.UNSIGNED_PROFILE_IMAGE') 'Unsigned profile-resident persistence must be correlated.'
$feed=[pscustomobject]@{indicators=@([pscustomobject]@{sha256=('a'*64);label='Fixture only';type='synthetic';source='test fixture'})}
Assert (@(Get-BnqqFindings -Files @($f) -Indicators $feed)[0].rule_id -eq 'IOC.SHA256') 'Exact hash must match.'
$f.sha256='b'*64
Assert (@(Get-BnqqFindings -Files @($f) -Indicators $feed).Count -eq 0) 'Non-matching hashes must not match.'
$bad=[pscustomobject]@{indicators=@([pscustomobject]@{sha256='abc';label='x';type='x';source='x'})}
$rejected=$false
try { Get-BnqqFindings -Files @($f) -Indicators $bad } catch {$rejected=$true}
Assert $rejected 'Malformed indicators must be rejected.'
Write-Host "BNQQ analysis: $script:checks checks passed."
