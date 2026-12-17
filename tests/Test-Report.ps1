$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-report-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $inputFile=Join-Path $scratch 'fixture.json'
    $outputFile=Join-Path $scratch 'fixture.html'
    $fixture=[ordered]@{
        generated_utc='2026-12-17T00:00:00Z'
        findings=@([ordered]@{
            rule_id='TEST';severity='medium';title='<script>alert(1)</script>'
            path='C:\Fixture\<tag>.dat';evidence=@('<img src=x onerror=alert(1)>')
            limitations='Fixture only'
        })
        coverage=@([ordered]@{collector='fixture';status='failed';error='<script>bad</script>'})
    }
    $fixture | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $inputFile -Encoding UTF8
    & (Join-Path $PSScriptRoot '..\Render-BnqqReport.ps1') -InputPath $inputFile -OutputPath $outputFile | Out-Null
    $html=Get-Content -Raw -LiteralPath $outputFile
    if($html -match '<script>'){throw 'Report failed HTML escaping'}
    if($html -notmatch '&lt;script&gt;'){throw 'Report lost escaped evidence'}
    if($html -notmatch 'Content-Security-Policy'){throw 'Report missing CSP'}
    Write-Host 'BNQQ report: HTML escaping, evidence preservation and CSP checks passed.'
} finally {
    # Only the uniquely generated test directory is removed.
    if((Split-Path -Parent $scratch) -eq ([IO.Path]::GetTempPath()).TrimEnd('\')){
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}
