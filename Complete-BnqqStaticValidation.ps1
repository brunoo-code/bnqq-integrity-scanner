#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory=$true)][Guid]$ExpectedVmId)
$ErrorActionPreference='Stop'
Import-Module Hyper-V -ErrorAction Stop
$vmName='BNQQ-Trace-Isolated-01'
$root=Join-Path $env:LOCALAPPDATA 'BNQQ\Isolation'
$private=Join-Path $root 'private'
$log=Join-Path $root 'static-validation.log'
$reportPath=Join-Path $root 'static-validation-status.json'
$job=$null
$result=$null
$failure=$null
$sources=[Collections.Generic.List[object]]::new()
function Log([string]$Message){
    $line=('{0} [BNQQ] {1}' -f [DateTime]::UtcNow.ToString('o'),$Message)
    $line|Add-Content -LiteralPath $log -Encoding UTF8
    Write-Host $line
}
try {
    $vm=Get-VM -Name $vmName -ErrorAction Stop
    if($vm.Id -ne $ExpectedVmId -or $vm.State -ne 'Running'){throw 'The reviewed isolated VM must be running.'}
    if(@(Get-VMNetworkAdapter -VMName $vmName).Count){throw 'A VM network adapter is present.'}
    if(@(Get-VMIntegrationService -VMName $vmName|Where-Object {$_.Enabled}).Count){throw 'An integration service is enabled.'}
    $credentialPath=Join-Path $private 'guest-credential.clixml'
    $credential=Import-Clixml -LiteralPath $credentialPath
    if($credential -isnot [Management.Automation.PSCredential] -or $credential.UserName -ne 'BNQQAnalyst'){throw 'Unexpected protected guest credential.'}
    $feedNames=@('author-source-indicators.json')
    if(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'config\fivem-author-source-indicators.json')){$feedNames+='fivem-author-source-indicators.json'}
    $entries=@(foreach($feedName in $feedNames){
        $feed=Get-Content -Raw -LiteralPath (Join-Path (Join-Path $PSScriptRoot 'config') $feedName)|ConvertFrom-Json
        foreach($entry in @($feed.indicators)){if($entry){$entry}}
    })
    if($entries.Count -lt 2 -or $entries.Count -gt 10){throw 'Unexpected author-source feed size.'}
    Import-Module (Join-Path $PSScriptRoot 'Bnqq.Analysis.psm1') -Force
    $null=Get-BnqqFindings -Files @() -Indicators ([pscustomobject]@{indicators=$entries})
    Log 'Retrieving reviewed licensed source text into memory only.'
    $seen=@{}
    foreach($entry in $entries){
        if($entry.type -notmatch '^author_published_(historical_)?(valorant|fivem)_source$' -or $entry.sample_form -notin @('python_source','cpp_source','c_source') -or $entry.license -notin @('MIT','Unlicense','Apache-2.0','GPL-3.0','GPL-3.0-only','BSD-2-Clause','BSD-3-Clause') -or $entry.sha256 -notmatch '^[a-f0-9]{64}$'){
            throw 'Source metadata is outside the reviewed static-text scope.'
        }
        $uri=[Uri]$entry.raw_url
        if($uri.Scheme -ne 'https' -or $uri.DnsSafeHost -ne 'raw.githubusercontent.com' -or $entry.source_commit -notmatch '^[a-f0-9]{40}$' -or $uri.AbsolutePath -notmatch ('/'+[regex]::Escape($entry.source_commit)+'/') -or [IO.Path]::GetExtension($uri.AbsolutePath) -notin @('.py','.cpp','.c','.h','.hpp') -or $uri.Query){
            throw 'Source URL is not a pinned reviewed author publication.'
        }
        $parts=@($uri.AbsolutePath.Split('/')|Where-Object {$_})
        if($parts.Count -lt 4 -or $parts[2] -ne $entry.source_commit){throw 'Raw source repository identity is malformed.'}
        $expectedSource='https://github.com/'+$parts[0]+'/'+$parts[1]+'/blob/'+$parts[2]+'/'+(($parts|Select-Object -Skip 3)-join '/')
        if([string]$entry.source -ne $expectedSource){throw 'Raw source and cited author publication refer to different identities.'}
        $licenseUri=[Uri]$entry.license_source
        if($licenseUri.Scheme -ne 'https' -or $licenseUri.DnsSafeHost -ne 'github.com' -or -not $licenseUri.AbsolutePath.StartsWith(('/'+$parts[0]+'/'+$parts[1]+'/blob/'+$parts[2]+'/'),[StringComparison]::OrdinalIgnoreCase)){
            throw 'License provenance is not pinned to the same source repository revision.'
        }
        if($seen.ContainsKey([string]$entry.sha256)){throw 'Duplicate source identity would inflate validation counts.'}
        $seen[[string]$entry.sha256]=$true
        if([long]$entry.size_bytes -lt 1 -or [long]$entry.size_bytes -gt 262144){throw 'Source exceeds the reviewed size budget.'}
        $request=[Net.HttpWebRequest]::Create([string]$entry.raw_url)
        $request.Method='GET';$request.Timeout=20000;$request.ReadWriteTimeout=20000;$request.AllowAutoRedirect=$false
        $response=$request.GetResponse()
        try {
            if([int]$response.StatusCode -ne 200){throw 'Pinned source did not return HTTP 200.'}
            if($response.ContentLength -gt 262144){throw 'Pinned source response exceeds its byte budget.'}
            $sourceStream=$response.GetResponseStream()
            $memory=New-Object IO.MemoryStream
            try{
                $buffer=New-Object byte[] 4096
                while(($n=$sourceStream.Read($buffer,0,$buffer.Length)) -gt 0){
                    if($memory.Length+$n -gt 262144){throw 'Source stream exceeds its byte budget.'}
                    $memory.Write($buffer,0,$n)
                }
                [byte[]]$bytes=$memory.ToArray()
            }finally{$memory.Dispose();$sourceStream.Dispose()}
        }finally{$response.Dispose()}
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$actual=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
        if($actual -ne $entry.sha256 -or $bytes.Length -ne [long]$entry.size_bytes){throw 'Pinned author-source bytes differ from reviewed hash or size.'}
        $sources.Add([pscustomobject]@{sha256=$actual;bytes=$bytes;size_bytes=$bytes.Length;source=$entry.source;label=$entry.label})
        $bytes=$null
    }
    $safeNames=@('Scan-BnqqIntegrity.ps1','Bnqq.Analysis.psm1','Render-BnqqReport.ps1')
    $safeConfig=@('indicators.json','driver-indicators.json','community-cheat-indicators.json','community-multigame-indicators.json')+$feedNames
    $work=[pscustomobject]@{vm_id=$ExpectedVmId;credential=$credential;source_root=$PSScriptRoot;files=$safeNames;configs=$safeConfig;sources=$sources.ToArray();host_private=$private;source_directory=('C:\BNQQ\Validation\Sources\'+[Guid]::NewGuid().ToString('N'))}
    $workScript={
        param($Work)
        $ErrorActionPreference='Stop'
        $session=$null
        try {
            $session=New-PSSession -VMId ([Guid]$Work.vm_id) -Credential $Work.credential -ErrorAction Stop
            [pscustomobject]@{kind='session_ready'}
            $guest=Invoke-Command -Session $session -ArgumentList $Work.source_directory -ScriptBlock {
                param([string]$SourceDirectory)
                $ErrorActionPreference='Stop'
                if($SourceDirectory -notmatch '^C:\\BNQQ\\Validation\\Sources\\[a-f0-9]{32}$'){throw 'Unexpected source staging directory.'}
                if($env:COMPUTERNAME -ne 'BNQQ-ISOLATED'){throw 'Guest identity is not the expected clean installation.'}
                $setup=Get-ItemProperty 'HKLM:\SYSTEM\Setup'
                $image=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
                if($setup.SystemSetupInProgress -ne 0 -or $setup.OOBEInProgress -ne 0 -or $image -ne 'IMAGE_STATE_COMPLETE'){
                    throw 'Guest OOBE has not completed; retry after setup finishes.'
                }
                Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Type DWord -Value 1
                $policy='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
                New-Item -Path $policy -Force|Out-Null
                Set-ItemProperty $policy -Name fDisableClip -Type DWord -Value 1
                Set-ItemProperty $policy -Name fDisableCdm -Type DWord -Value 1
                Stop-Service TermService -Force -ErrorAction SilentlyContinue
                Set-Service TermService -StartupType Disabled
                Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
                if((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -ne 1){throw 'Guest RDP policy did not persist.'}
                if((Get-ItemProperty $policy).fDisableClip -ne 1 -or (Get-ItemProperty $policy).fDisableCdm -ne 1){throw 'Guest resource-redirection policy did not persist.'}
                if(@(Get-NetFirewallProfile|Where-Object {$_.Enabled -ne $true}).Count){throw 'A guest firewall profile is not enabled.'}
                $secretFiles=@('C:\Windows\Panther\unattend.xml','C:\Windows\Panther\UnattendGC\unattend.xml','C:\Windows\Panther\Unattend\unattend.xml')
                foreach($fixedFile in $secretFiles){if(Test-Path -LiteralPath $fixedFile){Remove-Item -LiteralPath $fixedFile -Force}}
                if(@($secretFiles|Where-Object {Test-Path -LiteralPath $_}).Count){throw 'Temporary answer-file credential cleanup failed.'}
                foreach($dir in @($SourceDirectory,'C:\BNQQ\Validation\Scanner\config','C:\BNQQ\Validation\Reports')){
                    New-Item -ItemType Directory -Force -Path $dir|Out-Null
                }
                [pscustomobject]@{computer=$env:COMPUTERNAME;image_state=$image;rdp_disabled=$true;redirection_disabled=$true;firewall_enabled=$true;temporary_answer_secrets_removed=$true;patch_status='not_verified_offline'}
            }
            foreach($name in $Work.files){
                Copy-Item -LiteralPath (Join-Path $Work.source_root $name) -Destination ('C:\BNQQ\Validation\Scanner\'+$name) -ToSession $session -Force
            }
            foreach($name in $Work.configs){
                Copy-Item -LiteralPath (Join-Path (Join-Path $Work.source_root 'config') $name) -Destination ('C:\BNQQ\Validation\Scanner\config\'+$name) -ToSession $session -Force
            }
            $proof=[Collections.Generic.List[object]]::new()
            foreach($entry in $Work.sources){
                $transfer=[pscustomobject]@{sha256=$entry.sha256;bytes=$entry.bytes;size_bytes=$entry.size_bytes;source=$entry.source;label=$entry.label;directory=$Work.source_directory}
                $verified=Invoke-Command -Session $session -ArgumentList $transfer -ScriptBlock {
                    param($Entry)
                    $ErrorActionPreference='Stop'
                    if($Entry.sha256 -notmatch '^[a-f0-9]{64}$'){throw 'Invalid source identity.'}
                    if($Entry.directory -notmatch '^C:\\BNQQ\\Validation\\Sources\\[a-f0-9]{32}$'){throw 'Unexpected source staging directory.'}
                    $path=Join-Path $Entry.directory ($Entry.sha256+'.source.txt')
                    [IO.File]::WriteAllBytes($path,[byte[]]$Entry.bytes)
                    $actual=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
                    if($actual -ne $Entry.sha256 -or (Get-Item -LiteralPath $path).Length -ne $Entry.size_bytes){throw 'Guest source identity verification failed.'}
                    [pscustomobject]@{path=$path;sha256=$actual;size_bytes=$Entry.size_bytes;source=$Entry.source;label=$Entry.label;executed=$false}
                }
                $proof.Add($verified)
            }
            $requirements=[pscustomobject]@{hashes=@($Work.sources|ForEach-Object {$_.sha256});count=@($Work.sources).Count;directory=$Work.source_directory}
            $scan=Invoke-Command -Session $session -ArgumentList $requirements -ScriptBlock {
                param($Requirements)
                $ErrorActionPreference='Stop'
                # Scope is this management process only; the copied source data is never invoked.
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop
                $dir=[string]$Requirements.directory
                if($dir -notmatch '^C:\\BNQQ\\Validation\\Sources\\[a-f0-9]{32}$'){throw 'Unexpected source staging directory.'}
                'BNQQ benign plain-text negative control.'|Set-Content -LiteralPath (Join-Path $dir 'negative.txt') -Encoding ASCII
                Copy-Item -LiteralPath 'C:\Windows\System32\cmd.exe' -Destination (Join-Path $dir 'benign-renamed.dat') -Force
                $null=& 'C:\BNQQ\Validation\Scanner\Scan-BnqqIntegrity.ps1' -AuthorSourceIndicators -ScanPath $dir -MaxFiles ([int]$Requirements.count+2) -SkipSignatures -FileBudgetSeconds 30 -CimTimeoutSeconds 5 -OutputPath 'C:\BNQQ\Validation\Reports' 6>$null
                $json=Get-ChildItem -LiteralPath 'C:\BNQQ\Validation\Reports' -Filter 'bnqq-integrity-*.json' -File|Sort-Object LastWriteTimeUtc -Descending|Select-Object -First 1
                if(-not $json){throw 'Guest scanner did not write a report.'}
                $r=Get-Content -LiteralPath $json.FullName -Raw|ConvertFrom-Json
                if(@($r.coverage|Where-Object {$_.collector -eq 'analysis' -and $_.status -eq 'complete'}).Count -ne 1){throw 'Guest analysis did not complete.'}
                $author=@($r.findings|Where-Object {$_.rule_id -like 'ARTIFACT.AUTHOR_PUBLISHED_*_SOURCE'})
                if($author.Count -ne $Requirements.count){throw 'Historical author-source match count differs from the actual transferred corpus.'}
                foreach($expected in $Requirements.hashes){
                    $file=@($r.files|Where-Object {$_.sha256 -eq $expected -and $_.stable_snapshot})
                    if($file.Count -ne 1 -or @($author|Where-Object {$_.path -eq $file[0].path}).Count -ne 1){throw 'Source hash and finding are not linked to one stable inspected guest file.'}
                }
                foreach($control in @('negative.txt','benign-renamed.dat')){
                    $path=Join-Path $dir $control
                    $controlHash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                    $inspected=@($r.files|Where-Object {$_.path -eq $path -and $_.stable_snapshot -and $_.sha256 -eq $controlHash})
                    if($inspected.Count -ne 1){throw 'A negative control was not inspected as a stable matching identity.'}
                    $bad=@($r.findings|Where-Object {$_.path -eq $path -and ($_.rule_id -like 'CHEAT.*' -or $_.rule_id -like 'ARTIFACT.AUTHOR_PUBLISHED_*')})
                    if($bad.Count){throw 'A benign control incorrectly matched a cheat or author-source identity.'}
                }
                if(@($r.findings|Where-Object {$_.rule_id -like 'CHEAT.*'}).Count){throw 'Historical source validation must not produce a functioning-cheat verdict.'}
                $html=[IO.Path]::ChangeExtension($json.FullName,'.html')
                if(-not (Test-Path -LiteralPath $html)){throw 'Guest HTML report is missing.'}
                [pscustomobject]@{json=$json.FullName;html=$html;source_identity_hits=$author.Count;benign_control_cheat_hits=0;benign_controls=2;observed_artifacts=$r.summary.artifacts;inspected_files=$r.summary.inspected_files}
            }
            $out=Join-Path $Work.host_private ('static-validation-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))
            New-Item -ItemType Directory -Force -Path $out|Out-Null
            # Only our generated JSON/HTML reports leave the guest. Source files stay there.
            foreach($path in @($scan.json,$scan.html)){
                Copy-Item -LiteralPath $path -Destination $out -FromSession $session -Force
            }
            [pscustomobject]@{kind='validation_result';guest=$guest;source_files=$proof.ToArray();scan=$scan;private_reports=$out;sample_import_allowed=$false;source_execution_performed=$false}
        } finally {if($session){Remove-PSSession -Session $session -ErrorAction SilentlyContinue}}
    }
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while($timer.Elapsed.TotalSeconds -lt 600 -and -not $result){
        $vm=Get-VM -Name $vmName -ErrorAction Stop
        if($vm.Id -ne $ExpectedVmId -or $vm.State -ne 'Running' -or @(Get-VMNetworkAdapter -VMName $vmName).Count){throw 'Live VM boundary changed.'}
        Log 'Waiting for clean guest OOBE and a bounded PowerShell Direct session.'
        $job=Start-Job -ScriptBlock $workScript -ArgumentList $work
        $attempt=[Diagnostics.Stopwatch]::StartNew()
        $ready=$false
        while($job.State -in @('Running','NotStarted') -and $timer.Elapsed.TotalSeconds -lt 600){
            $null=Wait-Job -Job $job -Timeout 1
            foreach($message in @(Receive-Job -Job $job -ErrorAction Continue)){
                if($message.kind -eq 'session_ready'){$ready=$true;Log 'Guest management session connected.'}
                if($message.kind -eq 'validation_result'){$result=$message}
            }
            if(-not $ready -and $attempt.Elapsed.TotalSeconds -ge 30){break}
        }
        foreach($message in @(Receive-Job -Job $job -ErrorAction Continue)){if($message.kind -eq 'validation_result'){$result=$message}}
        if($job.State -in @('Running','NotStarted')){Stop-Job -Job $job}
        if($job.State -eq 'Failed'){Log ('Guest attempt not ready: '+[string]$job.ChildJobs[0].JobStateInfo.Reason)}
        Remove-Job -Job $job -Force
        $job=$null
        if(-not $result -and $timer.Elapsed.TotalSeconds -lt 600){Start-Sleep -Seconds 5}
    }
    if(-not $result){throw 'Guest validation did not complete within the ten-minute readiness budget.'}
    Log 'Guest static-source identity validation completed; no source program was executed.'
} catch {$failure=$_.Exception.Message;Log ('FAILED: '+$failure)}
finally {
    if($job){if($job.State -in @('Running','NotStarted')){Stop-Job -Job $job};Remove-Job -Job $job -Force -ErrorAction SilentlyContinue}
    $credential=$null;$work=$null;$sources=$null
}
$output=[ordered]@{
    schema='bnqq.static-guest-validation.v1';generated_utc=[DateTime]::UtcNow.ToString('o')
    vm_id=[string]$ExpectedVmId;result=$result;error=$failure;sample_import_allowed=$false
    limitations=@('This validates exact historical source-file identity on an offline guest, not a working current cheat.','Only licensed source text is transferred and it is never executed.','Guest patch state remains unverified offline; suspicious binary sample admission remains blocked.','Private report paths may identify the local operator and must not be committed.')
}
$output|ConvertTo-Json -Depth 16|Set-Content -LiteralPath $reportPath -Encoding UTF8
$reportPath
if($failure){throw $failure}
