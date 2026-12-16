[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PWD "reports"),
    [string]$AllowList,
    [switch]$Deep
)

# BNQQ Integrity Scanner - evidence collector for a machine you own.
# It reports unusual state; a human must interpret the evidence.
$ErrorActionPreference = "SilentlyContinue"
New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
$allow = @{}
if ($AllowList -and (Test-Path -LiteralPath $AllowList)) {
    $doc = Get-Content -Raw -LiteralPath $AllowList | ConvertFrom-Json
    foreach ($item in @($doc.paths)) { $allow[$item.ToLowerInvariant()] = $true }
}
function Normalize-Path([string]$Path) {
    if (-not $Path) { return $null }
    $p = $Path.Trim().Trim('"').Replace('/', '\')
    if ($p -match '^(.*?\.exe|.*?\.dll)') { return $Matches[1] }
    return $p
}
function Writable-ByUser([string]$Path) {
    if (-not $Path) { return $false }
    $p = $Path.ToLowerInvariant()
    return ($p -like "$env:USERPROFILE\*" -or $p -like "$env:LOCALAPPDATA\*" -or $p -like "$env:APPDATA\*" -or $p -like "c:\users\public\*")
}
function File-Evidence([string]$Path) {
    $file = Normalize-Path $Path
    $e = [ordered]@{ path=$file; exists=$false; writable_by_user=(Writable-ByUser $file); trusted_path=$false; signature=$null; sha256=$null }
    if (-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf)) { return $e }
    $e.exists = $true
    $e.trusted_path = $allow.ContainsKey($file.ToLowerInvariant())
    $sig = Get-AuthenticodeSignature -LiteralPath $file
    $e.signature = [ordered]@{ status=[string]$sig.Status; signer=if($sig.SignerCertificate){$sig.SignerCertificate.Subject}else{$null} }
    if ($Deep) { $h=Get-FileHash -Algorithm SHA256 -LiteralPath $file; $e.sha256=$h.Hash }
    return $e
}
function Finding([string]$Kind,[string]$Subject,[int]$Score,[string]$Reason) {
    [ordered]@{ kind=$Kind; subject=$Subject; score=$Score; reason=$Reason }
}
$findings = [System.Collections.Generic.List[object]]::new()
$processes = @(Get-CimInstance Win32_Process | ForEach-Object {
    $file=File-Evidence $_.ExecutablePath
    if ($file.writable_by_user -and -not $file.trusted_path) { $findings.Add((Finding "process_path" $_.Name 2 "Executable is under a user-writable directory")) }
    [ordered]@{ name=$_.Name; pid=$_.ProcessId; parent_pid=$_.ParentProcessId; command_line=$_.CommandLine; file=$file }
})
$drivers = @(Get-CimInstance Win32_SystemDriver | ForEach-Object {
    $file=File-Evidence $_.PathName
    if ($file.exists -and $file.signature.status -notin @("Valid","NotSigned")) { $findings.Add((Finding "driver_signature" $_.Name 4 "Driver signature status is $($file.signature.status)")) }
    [ordered]@{ name=$_.Name; state=$_.State; start_mode=$_.StartMode; path=$_.PathName; file=$file }
})
$services = @(Get-CimInstance Win32_Service | Where-Object {$_.StartMode -eq "Auto"} | ForEach-Object {
    $file=File-Evidence $_.PathName
    if ($file.writable_by_user) { $findings.Add((Finding "service_path" $_.Name 3 "Auto-start service points to a user-writable location")) }
    [ordered]@{ name=$_.Name; state=$_.State; account=$_.StartName; path=$_.PathName; file=$file }
})
$autoruns = [System.Collections.Generic.List[object]]::new()
foreach ($key in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run","HKLM:\Software\Microsoft\Windows\CurrentVersion\Run","HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")) {
    if (Test-Path $key) { (Get-ItemProperty $key).PSObject.Properties | Where-Object {$_.Name -notmatch '^PS'} | ForEach-Object {
        $file=File-Evidence ([string]$_.Value); $autoruns.Add([ordered]@{source=$key; name=$_.Name; command=$_.Value; file=$file})
        if ($file.writable_by_user) { $findings.Add((Finding "autorun_path" $_.Name 3 "Registry autorun points to a user-writable location")) }
    }}
}
$tasks = @(Get-ScheduledTask | ForEach-Object {
    $actions=($_.Actions | ForEach-Object {$_.Execute}) -join "; "
    $file=File-Evidence $actions
    if ($file.writable_by_user) { $findings.Add((Finding "scheduled_task" $_.TaskName 3 "Scheduled task action points to a user-writable location")) }
    [ordered]@{ task=$_.TaskName; path=$_.TaskPath; state=[string]$_.State; actions=$actions; file=$file }
})
$modules=@()
if ($Deep) {
    foreach ($p in @(Get-Process | Where-Object {$_.Id -gt 4})) {
        try { foreach ($m in $p.Modules) { $modules += [ordered]@{process=$p.ProcessName; pid=$p.Id; path=$m.FileName} } } catch {}
    }
}
$secureBoot=$null
try { $secureBoot=[bool](Confirm-SecureBootUEFI) } catch {}
$tpm=$null
try { $t=Get-Tpm; $tpm=[ordered]@{ present=$t.TpmPresent; ready=$t.TpmReady; manufacturer=$t.ManufacturerIdTxt } } catch {}
$guard=$null
try {
    $g=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $guard=[ordered]@{ security_services_configured=$g.SecurityServicesConfigured; security_services_running=$g.SecurityServicesRunning; vbs_status=$g.VirtualizationBasedSecurityStatus; code_integrity=$g.CodeIntegrityPolicyEnforcementStatus }
} catch {}
$platform=[ordered]@{ secure_boot=$secureBoot; tpm=$tpm; device_guard=$guard; kernel_dma_note="Verify in msinfo32: Kernel DMA Protection" }
$report=[ordered]@{
    schema="bnqq.integrity.v2"; generated_utc=(Get-Date).ToUniversalTime().ToString("o")
    host=[ordered]@{ computer=$env:COMPUTERNAME; user=$env:USERNAME; os=(Get-CimInstance Win32_OperatingSystem).Caption }
    platform=$platform
    policy=[ordered]@{ read_only=$true; deep_mode=[bool]$Deep; allowlist_supplied=[bool]$AllowList }
    summary=[ordered]@{ processes=$processes.Count; drivers=$drivers.Count; auto_services=$services.Count; autoruns=$autoruns.Count; scheduled_tasks=$tasks.Count; modules=$modules.Count; findings=$findings.Count; risk_score=(($findings | Measure-Object score -Sum).Sum) }
    findings=@($findings); processes=$processes; drivers=$drivers; auto_services=$services; autoruns=@($autoruns); scheduled_tasks=$tasks; modules=$modules
}
$file=Join-Path $OutputPath ("bnqq-integrity-{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
$report | ConvertTo-Json -Depth 12 | Set-Content -Encoding UTF8 -LiteralPath $file
Write-Host "BNQQ Integrity report: $file"
Write-Host ("Findings: {0} | Risk score: {1}" -f $report.summary.findings,$report.summary.risk_score)
