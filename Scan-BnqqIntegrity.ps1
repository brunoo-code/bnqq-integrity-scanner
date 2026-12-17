#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$Indicators,
    [switch]$CommunityCheatIndicators,
    [switch]$CommunityMultigameIndicators,
    [switch]$AuthorSourceIndicators,
    [switch]$Deep,
    [switch]$SkipSignatures,
    [string[]]$ScanPath = @(),
    [ValidateRange(1,2000)][int]$MaxFiles = 300,
    [ValidateRange(5,600)][int]$FileBudgetSeconds = 90,
    [ValidateRange(1,120)][int]$CimTimeoutSeconds = 12,
    [ValidateRange(1,1000)][int]$MaxEvents = 100,
    [ValidateRange(1,1000)][int]$MaxModules = 300
)

# BNQQ Trace: collect observable evidence, preserve collection failures, and explain limits.
$ErrorActionPreference = 'Stop'
if (-not $OutputPath) { $OutputPath=Join-Path $PSScriptRoot 'reports' }
if (-not $Indicators) { $Indicators=Join-Path $PSScriptRoot 'config\indicators.json' }
$artifacts = [Collections.Generic.List[object]]::new()
$coverage = [Collections.Generic.List[object]]::new()
$paths = @{}
$platform = [ordered]@{}
$feedSelection = [Collections.Generic.List[object]]::new()
$indicatorRows = [Collections.Generic.List[object]]::new()

function Add-Coverage([string]$Name,[string]$Status,[string]$Message='') {
    $coverage.Add([pscustomobject]@{collector=$Name; status=$Status; error=$Message})
}
function Resolve-BnqqImagePath([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $s = [Environment]::ExpandEnvironmentVariables($Value.Trim())
    if ($s.StartsWith('"')) {
        $end = $s.IndexOf('"',1)
        if ($end -lt 0) { return $null }
        $s = $s.Substring(1,$end-1)
    } elseif ($s -match '^(.*?\.(?:exe|sys|dll|com|scr|cpl))(?=\s|$)') {
        $s = $Matches[1]
    }
    if ($s.StartsWith('\??\')) { $s=$s.Substring(4) }
    if ($s.StartsWith('\\?\')) { $s=$s.Substring(4) }
    if ($s -match '^\\SystemRoot\\') { $s=Join-Path $env:SystemRoot $s.Substring(12) }
    if ($s -match '^System32\\') { $s=Join-Path $env:SystemRoot $s }
    if ($s -match '^[a-zA-Z]:\\') {
        try { return [IO.Path]::GetFullPath($s) } catch { return $null }
    }
    # Bare filenames and device paths are ambiguous: retain the raw artifact, do not guess.
    return $null
}
function Add-Artifact([string]$Kind,[string]$Name,[string]$RawPath,$ProcessId=$null,[string]$State='',[string]$Source='') {
    $normalized = Resolve-BnqqImagePath $RawPath
    $artifacts.Add([pscustomobject]@{kind=$Kind;name=$Name;path=$normalized;raw_path=$RawPath;pid=$ProcessId;state=$State;source=$Source})
    if ($normalized) { $paths[$normalized]=$normalized }
}
function Invoke-BnqqCollector([string]$Name,[scriptblock]$Collect) {
    Write-Host ("[BNQQ] Collecting {0}..." -f $Name)
    try { & $Collect; Add-Coverage $Name 'complete' }
    catch { Add-Coverage $Name 'failed' $_.Exception.Message }
}

$feedPaths=@(
    [pscustomobject]@{kind='custom';path=$Indicators},
    [pscustomobject]@{kind='known_vulnerable_drivers';path=(Join-Path $PSScriptRoot 'config\driver-indicators.json')}
)
if($CommunityCheatIndicators){
    $feedPaths += [pscustomobject]@{kind='publisher_reported_fivem';path=(Join-Path $PSScriptRoot 'config\community-cheat-indicators.json')}
}
if($CommunityMultigameIndicators){
    $feedPaths += [pscustomobject]@{kind='publisher_reported_multigame';path=(Join-Path $PSScriptRoot 'config\community-multigame-indicators.json')}
}
if($AuthorSourceIndicators){
    $feedPaths += [pscustomobject]@{kind='author_published_historical_valorant_source';path=(Join-Path $PSScriptRoot 'config\author-source-indicators.json')}
    $fivemSourceFeed=Join-Path $PSScriptRoot 'config\fivem-author-source-indicators.json'
    if(Test-Path -LiteralPath $fivemSourceFeed){
        $feedPaths += [pscustomobject]@{kind='author_published_historical_fivem_source';path=$fivemSourceFeed}
    } else { Add-Coverage 'author_published_historical_fivem_source' 'skipped' 'No authorized FiveM source feed is bundled' }
}
foreach($feed in $feedPaths){
    Write-Host ("[BNQQ] Loading indicator feed: {0}" -f $feed.kind)
    try{
        $content=Get-Content -Raw -LiteralPath $feed.path -ErrorAction Stop | ConvertFrom-Json
        if($null -eq $content.indicators){throw 'Feed must contain an indicators array'}
        # Reject an invalid feed atomically; it must not disable the other feeds.
        Import-Module (Join-Path $PSScriptRoot 'Bnqq.Analysis.psm1') -Force
        $null=Get-BnqqFindings -Files @() -Indicators $content
        $feedHash=(Get-FileHash -LiteralPath $feed.path -Algorithm SHA256).Hash
        foreach($row in @($content.indicators)){if($null -ne $row){$indicatorRows.Add($row)}}
        $feedSelection.Add([pscustomobject]@{kind=$feed.kind;path=$feed.path;status='loaded';count=@($content.indicators).Count;sha256=$feedHash})
        Add-Coverage ("indicator_feed:{0}" -f $feed.kind) 'complete'
    }catch{
        $feedSelection.Add([pscustomobject]@{kind=$feed.kind;path=$feed.path;status='failed';count=0;sha256=$null})
        Add-Coverage ("indicator_feed:{0}" -f $feed.kind) 'failed' $_.Exception.Message
    }
}
if(-not $CommunityCheatIndicators){Add-Coverage 'publisher_reported_fivem' 'skipped' 'Use -CommunityCheatIndicators to enable the separately attributed publisher-reported feed'}
if(-not $CommunityMultigameIndicators){Add-Coverage 'publisher_reported_multigame' 'skipped' 'Use -CommunityMultigameIndicators to enable publisher-reported multigame attribution; Valorant functionality remains unverified'}
if(-not $AuthorSourceIndicators){Add-Coverage 'author_published_historical_valorant_source' 'skipped' 'Use -AuthorSourceIndicators to identify exact historical source artifacts; current Valorant functionality remains unverified'}

Invoke-BnqqCollector 'processes' {
    foreach ($p in Get-CimInstance Win32_Process -OperationTimeoutSec $CimTimeoutSeconds) {
        Add-Artifact 'process' $p.Name $p.ExecutablePath $p.ProcessId 'running' ("parent_pid={0}" -f $p.ParentProcessId)
    }
}
Invoke-BnqqCollector 'drivers' {
    foreach ($d in Get-CimInstance Win32_SystemDriver -OperationTimeoutSec $CimTimeoutSeconds) {
        Add-Artifact 'driver' $d.Name $d.PathName $null $d.State ("start_mode={0}" -f $d.StartMode)
    }
}
Invoke-BnqqCollector 'services' {
    foreach ($s in Get-CimInstance Win32_Service -OperationTimeoutSec $CimTimeoutSeconds) {
        Add-Artifact 'service' $s.Name $s.PathName $s.ProcessId $s.State ("start_mode={0};account={1}" -f $s.StartMode,$s.StartName)
    }
}
Invoke-BnqqCollector 'registry_autoruns' {
    foreach ($k in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
        if (Test-Path -LiteralPath $k) {
            $item=Get-ItemProperty -LiteralPath $k
            foreach ($p in $item.PSObject.Properties | Where-Object {$_.Name -notmatch '^PS'}) {
                Add-Artifact 'autorun' $p.Name ([string]$p.Value) $null '' $k
            }
        }
    }
}
Invoke-BnqqCollector 'startup_folders' {
    foreach ($dir in @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))) {
        if ($dir -and (Test-Path -LiteralPath $dir)) {
            foreach ($f in Get-ChildItem -LiteralPath $dir -File) {
                Add-Artifact 'startup' $f.Name $f.FullName $null '' $dir
            }
        }
    }
}
Invoke-BnqqCollector 'scheduled_tasks' {
    # Use CIM directly to apply an operation timeout; inspect each action separately.
    foreach ($t in Get-CimInstance -Namespace root\Microsoft\Windows\TaskScheduler -ClassName MSFT_ScheduledTask -OperationTimeoutSec $CimTimeoutSeconds) {
        foreach ($a in $t.Actions) {
            if ($a.Execute) { Add-Artifact 'task' $t.TaskName $a.Execute $null ([string]$t.State) $t.TaskPath }
        }
    }
}
Invoke-BnqqCollector 'secure_boot' { $platform.secure_boot=[bool](Confirm-SecureBootUEFI) }
Invoke-BnqqCollector 'device_guard' {
    $dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -OperationTimeoutSec $CimTimeoutSeconds
    $platform.device_guard=[ordered]@{vbs_status=$dg.VirtualizationBasedSecurityStatus;configured=$dg.SecurityServicesConfigured;running=$dg.SecurityServicesRunning}
}
Invoke-BnqqCollector 'tpm' {
    $tpm=Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm -OperationTimeoutSec $CimTimeoutSeconds
    if ($tpm) { $platform.tpm=[ordered]@{present=$true;enabled=$tpm.IsEnabled_InitialValue;activated=$tpm.IsActivated_InitialValue;spec_version=$tpm.SpecVersion} }
    else { $platform.tpm=[ordered]@{present=$false} }
}
$events=@()
if ($Deep) {
    Invoke-BnqqCollector 'code_integrity_events' {
        $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';StartTime=(Get-Date).AddDays(-7)} -MaxEvents $MaxEvents | ForEach-Object {
            [pscustomobject]@{id=$_.Id;record_id=$_.RecordId;time_utc=$_.TimeCreated.ToUniversalTime().ToString('o');provider=$_.ProviderName;xml=$_.ToXml()}
        })
        $script:events=$events
    }
    Invoke-BnqqCollector 'game_modules' {
        $count=0; $failed=0
        foreach ($p in Get-Process | Where-Object {$_.ProcessName -match '^(VALORANT|FiveM|GTA5)'}) {
            try {
                foreach ($m in $p.Modules) {
                    if ($count -ge $MaxModules) { break }
                    Add-Artifact 'module' $m.ModuleName $m.FileName $p.Id 'loaded' $p.ProcessName
                    $count++
                }
            } catch { $failed++ }
        }
        if ($failed) { Add-Coverage 'game_module_access' 'partial' ("{0} processes denied module access" -f $failed) }
        if ($count -ge $MaxModules) { Add-Coverage 'game_module_limit' 'partial' 'Module limit reached' }
    }
} else {
    Add-Coverage 'code_integrity_events' 'skipped' 'Use -Deep to collect recent events'
    Add-Coverage 'game_modules' 'skipped' 'Use -Deep to enumerate accessible game modules'
}

foreach ($requestedPath in $ScanPath) {
    Invoke-BnqqCollector ("scan_path:{0}" -f $requestedPath) {
        $root=Get-Item -LiteralPath $requestedPath
        if (($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Scan root is a junction or symbolic link; choose its real directory' }
        if ($root.PSIsContainer) {
            # Do not traverse junctions or symbolic links. The caller chooses the root.
            $queue=[Collections.Generic.Queue[string]]::new()
            $queue.Enqueue($root.FullName)
            $added=0
            $visited=0
            $timer=[Diagnostics.Stopwatch]::StartNew()
            while ($queue.Count -and $added -lt $MaxFiles -and $visited -lt 1000 -and $timer.Elapsed.TotalSeconds -lt 10) {
                $dir=$queue.Dequeue()
                $visited++
                foreach ($child in Get-ChildItem -LiteralPath $dir -Force) {
                    if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) }
                    else {
                        Add-Artifact 'scanned_file' $child.Name $child.FullName $null '' $root.FullName
                        $added++
                        if ($added -ge $MaxFiles) { break }
                    }
                }
            }
            if ($added -ge $MaxFiles) { Add-Coverage 'scan_path_limit' 'partial' 'File enumeration limit reached' }
            if ($queue.Count) { Add-Coverage 'scan_path_budget' 'partial' 'Directory or time budget reached; scan is incomplete' }
        } else { Add-Artifact 'scanned_file' $root.Name $root.FullName $null '' 'explicit path' }
    }
}

# A worker bounds slow signature verification. Partial results survive its timeout.
$priorityPaths=@($artifacts.ToArray() | Where-Object {$_.kind -eq 'scanned_file'} | Select-Object -ExpandProperty path)
$driverPaths=@($artifacts.ToArray() | Where-Object {$_.kind -eq 'driver' -and $_.state -eq 'Running' -and $_.path} | Select-Object -ExpandProperty path)
$modulePaths=@($artifacts.ToArray() | Where-Object {$_.kind -eq 'module' -and $_.path} | Select-Object -ExpandProperty path)
$remainingPaths=@($paths.Values | Sort-Object)
$selected=@(@($priorityPaths + $driverPaths + $modulePaths + $remainingPaths) | Select-Object -Unique | Select-Object -First $MaxFiles)
if ($paths.Count -gt $MaxFiles) { Add-Coverage 'file_limit' 'partial' ("Selected {0} of {1} observed paths" -f $MaxFiles,$paths.Count) }
Write-Host ("[BNQQ] Inspecting {0} files (budget {1}s)..." -f $selected.Count,$FileBudgetSeconds)
$files=@()
$worker=$null
try {
    $worker=Start-Job -ArgumentList @($selected,[bool]$SkipSignatures) -ScriptBlock {
        param([string[]]$Selected,[bool]$Skip)
        $ErrorActionPreference='Stop'
        foreach ($path in $Selected) {
            $r=[ordered]@{path=$path;exists=$false;extension=[IO.Path]::GetExtension($path).ToLowerInvariant();sha256=$null;signature_status='Unavailable';signer=$null;company=$null;original_filename=$null;pe_image=$null;size=$null;created_utc=$null;modified_utc=$null;inspection_started_utc=[DateTime]::UtcNow.ToString('o');inspection_completed_utc=$null;stable_snapshot=$false;errors=@()}
            try {
                $f=Get-Item -LiteralPath $path -ErrorAction Stop
                if ($f.PSIsContainer) { throw 'Path is a directory' }
                $r.exists=$true; $r.size=$f.Length
                $beforeWrite=$f.LastWriteTimeUtc
                $beforeCreation=$f.CreationTimeUtc
                $r.created_utc=$beforeCreation.ToString('o')
                $r.modified_utc=$beforeWrite.ToString('o')
                $r.company=$f.VersionInfo.CompanyName; $r.original_filename=$f.VersionInfo.OriginalFilename
                $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                try {
                    $reader=New-Object IO.BinaryReader($stream)
                    $r.pe_image=$false
                    if ($stream.Length -ge 64 -and $reader.ReadUInt16() -eq 0x5a4d) {
                        $stream.Position=60; $offset=$reader.ReadUInt32()
                        if ($offset -le $stream.Length-4) { $stream.Position=$offset; $r.pe_image=($reader.ReadUInt32() -eq 0x4550) }
                    }
                } finally { $stream.Dispose() }
                if ($f.Length -le 268435456) { $r.sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
                else { $r.errors+= 'Hash skipped: file exceeds 256 MiB budget' }
                if ($Skip) { $r.signature_status='Skipped' }
                else {
                    $s=Get-AuthenticodeSignature -LiteralPath $path
                    $r.signature_status=[string]$s.Status
                    if ($s.SignerCertificate) { $r.signer=$s.SignerCertificate.Subject }
                }
                $after=Get-Item -LiteralPath $path
                if ($after.Length -ne $r.size -or $after.LastWriteTimeUtc -ne $beforeWrite -or $after.CreationTimeUtc -ne $beforeCreation) {
                    $r.errors+='File changed during inspection; evidence is not a stable snapshot'
                    $r.sha256=$null
                    $r.signature_status='Unavailable';$r.signer=$null;$r.pe_image=$null;$r.company=$null;$r.original_filename=$null
                } else {$r.stable_snapshot=$true}
            } catch {
                $r.errors+=$_.Exception.Message
                # Failed inspection cannot leave a partially trusted hash or signature.
                $r.sha256=$null;$r.signature_status='Unavailable';$r.signer=$null;$r.pe_image=$null
            }
            $r.inspection_completed_utc=[DateTime]::UtcNow.ToString('o')
            [pscustomobject]$r
        }
    }
    $received=[Collections.Generic.List[object]]::new()
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while($worker.State -in @('NotStarted','Running') -and $timer.Elapsed.TotalSeconds -lt $FileBudgetSeconds){
        $null=Wait-Job -Job $worker -Timeout 1
        foreach($record in @(Receive-Job -Job $worker -ErrorAction Continue)){
            $received.Add($record)
            Write-Host ("[BNQQ] File {0}/{1}: {2}" -f $received.Count,$selected.Count,$record.path)
        }
    }
    $finished=$worker.State -eq 'Completed'
    if ($worker.State -eq 'Failed') { Add-Coverage 'files' 'failed' ([string]$worker.ChildJobs[0].JobStateInfo.Reason) }
    elseif (-not $finished) { Stop-Job -Job $worker; Add-Coverage 'files' 'partial' 'Inspection budget exceeded; unchecked files are not cleared' }
    else { Add-Coverage 'files' 'complete' }
    foreach($record in @(Receive-Job -Job $worker -ErrorAction Continue)){$received.Add($record)}
    $files=@($received.ToArray() | Select-Object path,exists,extension,sha256,signature_status,signer,company,original_filename,pe_image,size,created_utc,modified_utc,inspection_started_utc,inspection_completed_utc,stable_snapshot,errors)
    $fileErrors=@($files | Where-Object {@($_.errors).Count -gt 0})
    if($fileErrors.Count){Add-Coverage 'file_inspection_errors' 'partial' ("{0} files could not be fully inspected; review per-file errors" -f $fileErrors.Count)}
} catch { Add-Coverage 'files' 'failed' $_.Exception.Message }
finally { if ($worker) { Remove-Job -Job $worker -Force -ErrorAction SilentlyContinue } }

$findings=@()
$analysis=Join-Path $PSScriptRoot 'Bnqq.Analysis.psm1'
if (Test-Path -LiteralPath $analysis) {
    Invoke-BnqqCollector 'analysis' {
        Import-Module $analysis -Force
        $indicatorData=[pscustomobject]@{indicators=$indicatorRows.ToArray()}
        $script:findings=@(Get-BnqqFindings -Files $files -Artifacts $artifacts.ToArray() -Indicators $indicatorData)
    }
} else { Add-Coverage 'analysis' 'skipped' 'Analysis module unavailable' }

New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
$report=[ordered]@{
    schema='bnqq.integrity.v3';generated_utc=[DateTime]::UtcNow.ToString('o')
    elevated=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    platform=$platform;coverage=$coverage.ToArray();files=$files;artifacts=$artifacts.ToArray();indicator_feeds=$feedSelection.ToArray()
    events=$events;findings=$findings
    summary=[ordered]@{observed_paths=$paths.Count;inspected_files=$files.Count;artifacts=$artifacts.Count;findings=$findings.Count}
    limitations=@('A local snapshot cannot establish absence of cheats.','DMA activity, protected process memory and malicious kernel concealment are outside this collector.','Signature status is file evidence, not a verdict. Catalog trust may require additional verification.')
}
$reportFile=Join-Path $OutputPath ('bnqq-integrity-{0}.json' -f [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff'))
$report | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $reportFile -Encoding UTF8
Write-Host ("[BNQQ] Report saved: {0}" -f $reportFile)
Write-Host ("[BNQQ] {0} artifacts, {1} inspected files, {2} findings." -f $artifacts.Count,$files.Count,$findings.Count)
$renderer=Join-Path $PSScriptRoot 'Render-BnqqReport.ps1'
if (Test-Path -LiteralPath $renderer) {
    try {
        $html=& $renderer -InputPath $reportFile
        Write-Host ("[BNQQ] HTML report: {0}" -f $html)
    } catch {
        Add-Coverage 'html_report' 'failed' $_.Exception.Message
        $report.coverage=$coverage.ToArray()
        $report | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $reportFile -Encoding UTF8
        Write-Warning ("HTML report failed; JSON is available: {0}" -f $_.Exception.Message)
    }
}
$reportFile
Write-Host ("[BNQQ] Coverage gaps: {0}" -f @($coverage.ToArray() | Where-Object {$_.status -in @('failed','partial')}).Count)
$analysisStatus=if(@($coverage.ToArray() | Where-Object {$_.collector -eq 'analysis' -and $_.status -eq 'complete'}).Count -eq 1){'complete'}else{'incomplete'}
Write-Host ("[BNQQ] Analysis status: {0}" -f $analysisStatus)
