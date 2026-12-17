#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [Parameter(Mandatory=$true)][string]$OutputPath,
    [string]$ScanReport,
    [string]$Indicators,
    [switch]$CommunityCheatIndicators,
    [switch]$CommunityMultigameIndicators,
    [switch]$AuthorSourceIndicators
)
$ErrorActionPreference='Stop'
$manifest=Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
if($null -eq $manifest.samples){throw 'Manifest must contain samples'}
if(@($manifest.samples).Count -gt 2000){throw 'Corpus exceeds 2000 sample budget'}
$results=[Collections.Generic.List[object]]::new()
$labels=@{}
foreach($sample in @($manifest.samples)){
    $row=[ordered]@{path=[string]$sample.path;game=[string]$sample.game;label=[string]$sample.label;source=[string]$sample.source;status='invalid';sha256=[string]$sample.sha256;expected_rule_ids=@($sample.expected_rule_ids);observed_rule_ids=@();heuristic_rule_ids=@();outcome=$null;reason=$null}
    if($row.label -notin @('benign','cheat') -or $row.game -notin @('FiveM','Valorant','none') -or $row.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or [string]::IsNullOrWhiteSpace($row.source)){
        $row.reason='Invalid label, game, SHA256 or source';$results.Add([pscustomobject]$row);continue
    }
    if($row.label -eq 'cheat' -and ($row.game -eq 'none' -or $row.expected_rule_ids.Count -eq 0)){
        $row.reason='Cheat references require a game and explicit expected CHEAT rule IDs';$results.Add([pscustomobject]$row);continue
    }
    if(@($row.expected_rule_ids | Where-Object {$_ -notmatch '^CHEAT\.[A-Z0-9_.]+$'}).Count){
        $row.reason='Only explicit CHEAT rules may establish a cheat detection outcome';$results.Add([pscustomobject]$row);continue
    }
    if($row.label -eq 'cheat' -and $row.game -eq 'Valorant' -and
       @($row.expected_rule_ids | Where-Object {$_ -in @('CHEAT.PUBLISHER_REPORTED_FIVEM_HASH','CHEAT.PUBLISHER_REPORTED_MULTIGAME_HASH')}).Count){
        $row.reason='The shipped publisher-reported FiveM and multigame rules do not validate Valorant functionality'
        $results.Add([pscustomobject]$row);continue
    }
    $key=$row.sha256.ToLowerInvariant()
    if($labels.ContainsKey($key)){
        if($labels[$key] -ne ($row.label+'|'+$row.game)){throw 'Conflicting labels or games for the same SHA256'}
        $row.status='duplicate';$row.reason='Repeated file identity excluded from metrics';$results.Add([pscustomobject]$row);continue
    }
    $labels[$key]=$row.label+'|'+$row.game
    if($row.path -notmatch '^[a-zA-Z]:\\' -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($row.path)){
        $row.reason='Provide a literal local absolute Windows file path';$results.Add([pscustomobject]$row);continue
    }
    try {
        $file=Get-Item -LiteralPath $row.path -ErrorAction Stop
        if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Directories and reparse-point samples are not accepted'}
        $row.path=$file.FullName
        $actual=(Get-FileHash -LiteralPath $row.path -Algorithm SHA256).Hash
        if($actual -ne $row.sha256){$row.status='hash_mismatch';$row.reason='Sample bytes do not match manifest';$results.Add([pscustomobject]$row);continue}
        $row.status='identity_verified'
    } catch {$row.status='unavailable';$row.reason=$_.Exception.Message}
    $results.Add([pscustomobject]$row)
}
$eligible=@($results.ToArray() | Where-Object {$_.status -eq 'identity_verified'})
if(-not $ScanReport -and $eligible.Count){
    $scanDir=Join-Path (Split-Path ([IO.Path]::GetFullPath($OutputPath)) -Parent) ('corpus-scan-'+[Guid]::NewGuid().ToString('N'))
    $arguments=@{ScanPath=@($eligible.path);MaxFiles=[Math]::Min(2000,[Math]::Max(1,$eligible.Count));OutputPath=$scanDir;FileBudgetSeconds=120}
    if($Indicators){$arguments.Indicators=$Indicators}
    if($CommunityCheatIndicators){$arguments.CommunityCheatIndicators=$true}
    if($CommunityMultigameIndicators){$arguments.CommunityMultigameIndicators=$true}
    if($AuthorSourceIndicators){$arguments.AuthorSourceIndicators=$true}
    $null=& (Join-Path $PSScriptRoot 'Scan-BnqqIntegrity.ps1') @arguments
    $ScanReport=(Get-ChildItem -LiteralPath $scanDir -Filter '*.json' -File | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).FullName
}
$scan=$null
if($ScanReport){
    $scan=Get-Content -LiteralPath $ScanReport -Raw | ConvertFrom-Json
    if($scan.schema -ne 'bnqq.integrity.v3'){throw 'Expected BNQQ integrity v3 scan report'}
}
$analysisComplete=$scan -and @($scan.coverage | Where-Object {$_.collector -eq 'analysis' -and $_.status -eq 'complete'}).Count -eq 1
foreach($row in $eligible){
    if(-not $analysisComplete){$row.status='not_evaluated';$row.reason='Analysis did not complete';continue}
    $record=@($scan.files | Where-Object {[string]::Equals($_.path,$row.path,[StringComparison]::OrdinalIgnoreCase)})
    if($record.Count -ne 1 -or -not $record[0].exists -or -not $record[0].stable_snapshot -or $record[0].sha256 -ne $row.sha256){
        $row.status='not_evaluated';$row.reason='Scan did not inspect a matching stable sample identity';continue
    }
    try {$after=(Get-FileHash -LiteralPath $row.path -Algorithm SHA256).Hash}catch{$after=$null}
    if($after -ne $row.sha256){$row.status='hash_mismatch';$row.reason='Sample changed or became unavailable during evaluation';continue}
    $observed=@($scan.findings | Where-Object {[string]::Equals($_.path,$row.path,[StringComparison]::OrdinalIgnoreCase)})
    $row.observed_rule_ids=@($observed | Where-Object {$_.rule_id -like 'CHEAT.*'} | ForEach-Object {$_.rule_id} | Sort-Object -Unique)
    $row.heuristic_rule_ids=@($observed | Where-Object {$_.rule_id -notlike 'CHEAT.*'} | ForEach-Object {$_.rule_id} | Sort-Object -Unique)
    if($row.label -eq 'benign'){$row.outcome=if($row.observed_rule_ids.Count){'false_positive'}else{'true_negative'}}
    else {$row.outcome=if(@($row.expected_rule_ids | Where-Object {$_ -notin $row.observed_rule_ids}).Count){'false_negative'}else{'true_positive'}}
    $row.status='evaluated'
}
$metrics=foreach($game in @('FiveM','Valorant','none')){
    $group=@($results.ToArray() | Where-Object {$_.game -eq $game -and $_.status -eq 'evaluated'})
    [pscustomobject]@{game=$game;status=if($group.Count){'evaluated_against_manifest_labels'}else{'not_evaluated'};evaluated=$group.Count;true_positive=@($group|Where-Object {$_.outcome -eq 'true_positive'}).Count;false_positive=@($group|Where-Object {$_.outcome -eq 'false_positive'}).Count;false_negative=@($group|Where-Object {$_.outcome -eq 'false_negative'}).Count;true_negative=@($group|Where-Object {$_.outcome -eq 'true_negative'}).Count}
}
$summary=[ordered]@{
    manifest_samples=$results.Count
    verified_identity=@($results.ToArray()|Where-Object {$_.status -in @('identity_verified','evaluated','not_evaluated')}).Count
    unavailable=@($results.ToArray()|Where-Object {$_.status -eq 'unavailable'}).Count
    hash_mismatch=@($results.ToArray()|Where-Object {$_.status -eq 'hash_mismatch'}).Count
    invalid=@($results.ToArray()|Where-Object {$_.status -eq 'invalid'}).Count
    duplicate=@($results.ToArray()|Where-Object {$_.status -eq 'duplicate'}).Count
    evaluated=@($results.ToArray()|Where-Object {$_.status -eq 'evaluated'}).Count
}
$output=[ordered]@{schema='bnqq.corpus.v1';generated_utc=[DateTime]::UtcNow.ToString('o');manifest_sha256=(Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash;scan_report_sha256=if($ScanReport){(Get-FileHash -LiteralPath $ScanReport -Algorithm SHA256).Hash}else{$null};summary=$summary;samples=$results.ToArray();metrics=@($metrics);limitations=@('Manifest labels and provenance are operator assertions, not independently certified ground truth.','A supplied ScanReport is trusted evaluation input; its digest is recorded, not cryptographically authenticated.','Only explicit CHEAT rules count as cheat positives; generic heuristics and vulnerable drivers are reported separately.','No samples, missing coverage and identity mismatches are not successful validation.','No sample is executed. Collection may store private file paths locally.')}
$parent=Split-Path ([IO.Path]::GetFullPath($OutputPath)) -Parent
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$output | ConvertTo-Json -Depth 14 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Output $OutputPath
