[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputPath,[string]$OutputPath)
$ErrorActionPreference='Stop'
$r=Get-Content -Raw -LiteralPath $InputPath | ConvertFrom-Json
if (-not $OutputPath) { $OutputPath=[IO.Path]::ChangeExtension($InputPath,'.html') }
function E($x) { [Net.WebUtility]::HtmlEncode([string]$x) }
$cards=foreach($f in @($r.findings)){
    '<article><small>{0} / {1}</small><h2>{2}</h2><p>{3}</p><pre>{4}</pre><p>{5}</p></article>' -f (E $f.severity),(E $f.rule_id),(E $f.title),(E $f.path),(E ($f.evidence|ConvertTo-Json -Depth 12)),(E ($f.limitations -join ' '))
}
$rows=foreach($c in @($r.coverage)){ '<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (E $c.collector),(E $c.status),(E $c.error) }
$html=@'
<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BNQQ Trace</title>
<style>body{background:#0b1018;color:#e3eaf5;font:16px system-ui;margin:auto;padding:40px 24px;max-width:1080px}header{border-bottom:1px solid #2c394c;padding-bottom:24px}h1{font-size:38px}b,small{color:#67e8d0}article{background:#121c29;border:1px solid #2c394c;padding:24px;margin:20px 0;border-radius:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;background:#0b1018;padding:18px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px;border-bottom:1px solid #2c394c}</style>
<header><b>BNQQ / TRACE</b><h1>Evidence, with context.</h1><p>Local integrity triage. Findings describe observations; they do not establish cheating.</p><small>{{time}}</small></header>
<h2>Findings</h2>{{cards}}<h2>Collection coverage</h2><p>Failed or skipped collectors represent visibility gaps.</p>
<table><tr><th>Collector</th><th>Status</th><th>Detail</th></tr>{{rows}}</table>
<footer><p>BNQQ Trace / Reports may contain private paths. Review before sharing.</p></footer></html>
'@
$cardText=if($cards){$cards -join [Environment]::NewLine}else{'<p>No findings from the rules that ran. This does not establish a cheat-free machine.</p>'}
$html.Replace('{{time}}',(E $r.generated_utc)).Replace('{{cards}}',$cardText).Replace('{{rows}}',($rows -join [Environment]::NewLine)) | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Output $OutputPath
