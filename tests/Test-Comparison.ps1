$ErrorActionPreference='Stop'
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('bnqq-comparison-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $a=Join-Path $scratch 'a.json';$b=Join-Path $scratch 'b.json';$out=Join-Path $scratch 'diff.json'
    @{schema='bnqq.integrity.v3';files=@(@{path='C:\one.exe';sha256=('a'*64)},@{path='C:\gone.exe';sha256=('b'*64)})} |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $a -Encoding UTF8
    @{schema='bnqq.integrity.v3';files=@(@{path='C:\ONE.exe';sha256=('c'*64)},@{path='C:\new.exe';sha256=('d'*64)})} |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $b -Encoding UTF8
    & (Join-Path $PSScriptRoot '..\Compare-BnqqReports.ps1') -Before $a -After $b -OutputPath $out | Out-Null
    $r=Get-Content -Raw -LiteralPath $out | ConvertFrom-Json
    if(@($r.changes).Count -ne 3){throw 'Expected exactly three changes with case-insensitive path identity'}
    foreach($kind in @('newly_observed','not_observed_again','content_hash_changed')){
        if(@($r.changes|Where-Object {$_.change -eq $kind}).Count -ne 1){throw "Missing $kind"}
    }
    if($r.before_report_sha256 -ne (Get-FileHash $a -Algorithm SHA256).Hash){throw 'Input digest mismatch'}
    'BNQQ comparison: 5 checks passed.'
} finally {
    if([IO.Path]::GetFullPath($scratch).StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase)){
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}
