#Requires -Version 5.1
$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-corpus-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$checks=0
function Assert($ok,$message){if(-not $ok){throw $message};$script:checks++}
try {
    $file=Join-Path $scratch 'benign.txt';'benign fixture; never a cheat sample'|Set-Content -LiteralPath $file -Encoding ASCII
    $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $manifest=Join-Path $scratch 'manifest.json';$scan=Join-Path $scratch 'scan.json';$out=Join-Path $scratch 'evaluation.json'
    $entry=@{path=$file;sha256=$hash;label='benign';game='FiveM';source='synthetic test fixture';expected_rule_ids=@()}
    @{samples=@($entry,@{path=(Join-Path $scratch 'missing.exe');sha256=('b'*64);label='cheat';game='Valorant';source='synthetic missing-file fixture';expected_rule_ids=@('CHEAT.FIXTURE')})}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $manifest -Encoding UTF8
    $report=@{schema='bnqq.integrity.v3';coverage=@(@{collector='analysis';status='complete'});files=@(@{path=$file;sha256=$hash;exists=$true;stable_snapshot=$true});findings=@(@{path=$file;rule_id='FILE.PE_DISGUISED_EXTENSION'})}
    $report|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $scan -Encoding UTF8
    $tool=Join-Path $PSScriptRoot '..\Test-BnqqCorpus.ps1'
    $null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out
    $r=Get-Content -Raw $out|ConvertFrom-Json
    $five=$r.metrics|Where-Object {$_.game -eq 'FiveM'}
    Assert ($five.true_negative -eq 1 -and $five.false_positive -eq 0) 'Generic heuristics must not count as cheat positives'
    Assert (($r.metrics|Where-Object {$_.game -eq 'Valorant'}).status -eq 'not_evaluated') 'Missing Valorant sample must not produce validation'
    Assert (($r.samples|Where-Object {$_.game -eq 'Valorant'}).status -eq 'unavailable') 'Missing sample must be explicit'
    Assert ($r.scan_report_sha256 -eq (Get-FileHash $scan -Algorithm SHA256).Hash) 'Evaluation must bind its report digest'
    $report.findings=@(@{path=$file;rule_id='CHEAT.FIXTURE'})
    $report|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $scan -Encoding UTF8
    $null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out
    $r=Get-Content -Raw $out|ConvertFrom-Json
    Assert (($r.metrics|Where-Object {$_.game -eq 'FiveM'}).false_positive -eq 1) 'Explicit cheat rule on benign identity must count as a false positive'
    $report.files[0].stable_snapshot=$false
    $report|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $scan -Encoding UTF8
    $null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out
    $r=Get-Content -Raw $out|ConvertFrom-Json
    Assert (($r.metrics|Where-Object {$_.game -eq 'FiveM'}).evaluated -eq 0) 'Unstable scan identity must be excluded'
    $entry.sha256='a'*64
    @{samples=@($entry)}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $manifest -Encoding UTF8
    $null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out
    $r=Get-Content -Raw $out|ConvertFrom-Json
    Assert ($r.samples[0].status -eq 'hash_mismatch') 'Mismatched actual bytes must not be validated'
    $entry.sha256=$hash
    @{samples=@($entry,@{path=$file;sha256=$hash;label='cheat';game='FiveM';source='conflicting fixture';expected_rule_ids=@('CHEAT.FIXTURE')})}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $manifest -Encoding UTF8
    $rejected=$false
    try{$null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out}catch{$rejected=$_.Exception.Message -match 'Conflicting'}
    Assert $rejected 'Conflicting labels for identical bytes must be rejected'
    @{samples=@()}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $manifest -Encoding UTF8
    $null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out
    $r=Get-Content -Raw $out|ConvertFrom-Json
    Assert (@($r.metrics|Where-Object {$_.status -ne 'not_evaluated'}).Count -eq 0) 'Empty corpus must not imply validation'
    foreach($unsupported in @('CHEAT.PUBLISHER_REPORTED_FIVEM_HASH','CHEAT.PUBLISHER_REPORTED_MULTIGAME_HASH')){
        @{samples=@(@{path=$file;sha256=$hash;label='cheat';game='Valorant';source='synthetic incompatible-game fixture';expected_rule_ids=@($unsupported)})} |
            ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifest -Encoding UTF8
        $report.files[0].stable_snapshot=$true
        $report.findings=@(@{path=$file;rule_id=$unsupported})
        $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $scan -Encoding UTF8
        $null=& $tool -ManifestPath $manifest -ScanReport $scan -OutputPath $out
        $r=Get-Content -Raw $out|ConvertFrom-Json
        Assert ($r.samples[0].status -eq 'invalid') 'FiveM-only or unverified multigame attribution cannot validate a Valorant sample'
        Assert (($r.metrics|Where-Object {$_.game -eq 'Valorant'}).status -eq 'not_evaluated') 'Unsupported Valorant attribution must not enter the metric denominator'
    }
    "BNQQ corpus: $checks checks passed. Synthetic evaluation fixtures; no cheat samples validated."
} finally {
    $full=[IO.Path]::GetFullPath($scratch)
    if($full.StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($full) -match '^bnqq-corpus-test-[a-f0-9]{32}$'){
        Remove-Item -LiteralPath $full -Recurse -Force
    } else {throw 'Refusing cleanup outside test root'}
}
