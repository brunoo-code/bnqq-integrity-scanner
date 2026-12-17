[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputPath,[string]$OutputPath)
$ErrorActionPreference='Stop'
$r=Get-Content -Raw -LiteralPath $InputPath | ConvertFrom-Json
if (-not $OutputPath) { $OutputPath=[IO.Path]::ChangeExtension($InputPath,'.html') }
function E($x) {
    if($x -is [DateTime]) { return [Net.WebUtility]::HtmlEncode($x.ToUniversalTime().ToString('o')) }
    [Net.WebUtility]::HtmlEncode([string]$x)
}
$cards=foreach($f in @($r.findings | Where-Object {$null -ne $_})){
    '<article><small>{0} / {1} / attribution: {6}</small><h2>{2}</h2><p>{3}</p><pre>{4}</pre><p>{5}</p></article>' -f (E $f.severity),(E $f.rule_id),(E $f.title),(E $f.path),(E ($f.evidence|ConvertTo-Json -Depth 12)),(E ($f.limitations -join ' ')),(E $f.confidence)
}
$rows=foreach($c in @($r.coverage | Where-Object {$null -ne $_})){ '<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (E $c.collector),(E $c.status),(E $c.error) }
$feeds=foreach($feed in @($r.indicator_feeds)){
    if($null -ne $feed){ '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td><code>{4}</code></td></tr>' -f (E $feed.kind),(E $feed.status),(E $feed.count),(E $feed.path),(E $feed.sha256) }
}
$fileRows=foreach($file in @($r.files | Where-Object {$null -ne $_} | Select-Object -First 100)){
    '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>' -f (E $file.path),(E $file.inspection_started_utc),(E $file.inspection_completed_utc),(E $file.stable_snapshot),(E $file.signature_status)
}
$gaps=@($r.coverage | Where-Object {$null -ne $_ -and $_.status -ne 'complete'}).Count
$summary='<p class="summary">Artifacts: {0} &middot; Observed paths: {1} &middot; Inspected files: {2} &middot; Findings: {3} &middot; Coverage notices: {4}</p>' -f (E $r.summary.artifacts),(E $r.summary.observed_paths),(E $r.summary.inspected_files),(E (@($r.findings | Where-Object {$null -ne $_}).Count)),(E $gaps)
$coverageNotice=if($gaps -gt 0){'<p class="notice">Coverage is limited. Read the failed, partial and skipped collectors below before drawing conclusions.</p>'}else{'<p>Review collector coverage and file limits before interpreting an absence of findings.</p>'}
$html=@'
<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BNQQ Trace</title>
<style>body{background:#0b1018;color:#e3eaf5;font:16px system-ui;margin:auto;padding:40px 24px;max-width:1080px}header{border-bottom:1px solid #2c394c;padding-bottom:24px}h1{font-size:38px}b,small{color:#67e8d0}article{background:#121c29;border:1px solid #2c394c;padding:24px;margin:20px 0;border-radius:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;background:#0b1018;padding:18px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px;border-bottom:1px solid #2c394c;overflow-wrap:anywhere;max-width:340px;vertical-align:top}.table{overflow-x:auto}.notice{border-left:4px solid #f6c76b;background:#252216;padding:16px}.summary{color:#a7bed7}code{font-size:12px}</style>
<header><b>BNQQ / TRACE</b><h1>Evidence, with context.</h1><p>Local integrity triage. Findings describe observations; they do not establish cheating.</p><small>{{time}}</small></header>
{{summary}}{{notice}}<h2>Findings</h2>{{cards}}
<h2>Indicator provenance</h2><p>These are the feed snapshots selected for this scan. Publisher-reported cheat attribution is not independent binary sample verification. Hash matches establish identity, not execution or cheating.</p>
<div class="table"><table><tr><th>Feed</th><th>Status</th><th>Indicators</th><th>Snapshot path</th><th>Snapshot SHA-256</th></tr>{{feeds}}</table></div>
<h2>Collection coverage</h2><p>Failed or skipped collectors represent visibility gaps.</p>
<div class="table"><table><tr><th>Collector</th><th>Status</th><th>Detail</th></tr>{{rows}}</table></div>
<h2>File inspection timeline</h2><p>First 100 inspected files, in collection order. These timestamps describe this scan, not application execution. The JSON contains the full file evidence.</p>
<div class="table"><table><tr><th>File</th><th>Inspection started UTC</th><th>Inspection completed UTC</th><th>Stable snapshot</th><th>Signature status</th></tr>{{files}}</table></div>
<footer><p>BNQQ Trace / Reports may contain private paths. Review before sharing.</p></footer></html>
'@
$cardText=if($cards){$cards -join [Environment]::NewLine}else{'<p>No findings from the rules that ran. This does not establish a cheat-free machine.</p>'}
$html.Replace('{{time}}',(E $r.generated_utc)).Replace('{{cards}}',$cardText).Replace('{{rows}}',($rows -join [Environment]::NewLine)).Replace('{{summary}}',$summary).Replace('{{notice}}',$coverageNotice).Replace('{{feeds}}',($feeds -join [Environment]::NewLine)).Replace('{{files}}',($fileRows -join [Environment]::NewLine)) | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Output $OutputPath
