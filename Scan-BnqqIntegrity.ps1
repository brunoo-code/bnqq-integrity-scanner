[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PWD "reports"),
    [string]$AllowList,
    [switch]$HashExecutables
)
$ErrorActionPreference = "Stop"
$started = Get-Date
New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
$allow = @{}
if ($AllowList -and (Test-Path -LiteralPath $AllowList)) {
    $doc = Get-Content -Raw -LiteralPath $AllowList | ConvertFrom-Json
    foreach ($item in $doc.paths) { $allow[$item.ToLowerInvariant()] = $true }
}
function Get-Signature([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path
        return [ordered]@{ status = [string]$s.Status; signer = if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null} }
    } catch { return [ordered]@{ status = "Unavailable"; signer = $null } }
}
function Get-FileEvidence([string]$Path) {
    $p = $Path.ToLowerInvariant()
    $e = [ordered]@{ path=$Path; trusted_path=$allow.ContainsKey($p); signature=(Get-Signature $Path) }
    if ($HashExecutables -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        try { $e.sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash } catch { $e.sha256 = $null }
    }
    return $e
}
$processes = @(Get-CimInstance Win32_Process | ForEach-Object {
    [ordered]@{ name=$_.Name; pid=$_.ProcessId; parent_pid=$_.ParentProcessId; path=$_.ExecutablePath; command_line=$_.CommandLine; file=Get-FileEvidence $_.ExecutablePath }
})
$drivers = @(Get-CimInstance Win32_SystemDriver | ForEach-Object {
    [ordered]@{ name=$_.Name; state=$_.State; start_mode=$_.StartMode; path=$_.PathName; file=Get-FileEvidence $_.PathName }
})
$services = @(Get-CimInstance Win32_Service | Where-Object {$_.StartMode -eq "Auto"} | ForEach-Object {
    [ordered]@{ name=$_.Name; state=$_.State; start_mode=$_.StartMode; path=$_.PathName }
})
$startup = @(Get-CimInstance Win32_StartupCommand | ForEach-Object {
    [ordered]@{ name=$_.Name; command=$_.Command; location=$_.Location; user=$_.User }
})
$report = [ordered]@{
    schema="bnqq.integrity.v1"; generated_utc=(Get-Date).ToUniversalTime().ToString("o")
    host=[ordered]@{ computer=$env:COMPUTERNAME; os=(Get-CimInstance Win32_OperatingSystem).Caption }
    policy=[ordered]@{ read_only=$true; hash_executables=[bool]$HashExecutables; allowlist_supplied=[bool]$AllowList }
    processes=$processes; drivers=$drivers; auto_services=$services; startup=$startup
    summary=[ordered]@{ process_count=$processes.Count; driver_count=$drivers.Count; startup_count=$startup.Count }
}
$file = Join-Path $OutputPath ("bnqq-integrity-{0}.json" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
$report | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -LiteralPath $file
Write-Host "Report written to $file"
