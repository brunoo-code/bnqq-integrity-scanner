$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-report-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $inputFile=Join-Path $scratch 'fixture.json'
    $outputFile=Join-Path $scratch 'fixture.html'
    $fixture=[ordered]@{
        generated_utc='2026-12-17T00:00:00Z'
        findings=@([ordered]@{
            rule_id='TEST';severity='medium';title='<script>alert(1)</script>';confidence='publisher_reported'
            path='C:\Fixture\<tag>.dat';evidence=@('<img src=x onerror=alert(1)>')
            limitations='Fixture only'
        })
        coverage=@([ordered]@{collector='fixture';status='failed';error='<script>bad</script>'})
        summary=@{artifacts=42;observed_paths=21;inspected_files=1;findings=1}
        indicator_feeds=@(@{kind='community<script>';status='loaded';count=2;path='C:\<feed>.json';sha256='hash<unsafe>'})
        files=@(@{path='C:\<file>.dat';inspection_started_utc='2026-12-17T00:00:01Z';inspection_completed_utc='2026-12-17T00:00:02Z';stable_snapshot=$true;signature_status='NotSigned'})
    }
    $fixture | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $inputFile -Encoding UTF8
    & (Join-Path $PSScriptRoot '..\Render-BnqqReport.ps1') -InputPath $inputFile -OutputPath $outputFile | Out-Null
    $html=Get-Content -Raw -LiteralPath $outputFile
    if($html -match '<script>'){throw 'Report failed HTML escaping'}
    if($html -notmatch '&lt;script&gt;'){throw 'Report lost escaped evidence'}
    if($html -notmatch 'Content-Security-Policy'){throw 'Report missing CSP'}
    if($html -notmatch 'publisher_reported'){throw 'Attribution confidence was omitted'}
    if($html -notmatch 'community&lt;script&gt;' -or $html -notmatch 'hash&lt;unsafe&gt;'){throw 'Feed metadata was lost or not escaped'}
    if($html -notmatch 'Artifacts: 42' -or $html -notmatch 'Inspected files: 1'){throw 'Summary counts missing'}
    if($html -notmatch 'Coverage is limited'){throw 'Failed collector did not produce coverage warning'}
    if($html -notmatch '&lt;file&gt;.dat' -or $html -notmatch '2026-12-17T00:00:02(?:\.\d+)?Z'){throw 'Inspection timeline missing'}
    if($html -notmatch 'not independent binary sample verification'){throw 'Publisher attribution caveat missing'}
    $fixture.findings=@()
    $fixture | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $inputFile -Encoding UTF8
    & (Join-Path $PSScriptRoot '..\Render-BnqqReport.ps1') -InputPath $inputFile -OutputPath $outputFile | Out-Null
    $html=Get-Content -Raw -LiteralPath $outputFile
    if($html -notmatch 'No findings from the rules that ran' -or $html -notmatch 'Coverage is limited'){throw 'No-findings result hid limited coverage'}
    Write-Host 'BNQQ report: 10 checks passed for escaping, attribution, feeds, coverage, timeline and CSP.'
} finally {
    # Only the uniquely generated test directory is removed.
    if((Split-Path -Parent $scratch) -eq ([IO.Path]::GetTempPath()).TrimEnd('\')){
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}
