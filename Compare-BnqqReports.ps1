[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Before,
    [Parameter(Mandatory=$true)][string]$After,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
$ErrorActionPreference='Stop'
$a=Get-Content -Raw -LiteralPath $Before | ConvertFrom-Json
$b=Get-Content -Raw -LiteralPath $After | ConvertFrom-Json
if($a.schema -ne 'bnqq.integrity.v3' -or $b.schema -ne 'bnqq.integrity.v3'){throw 'Expected two BNQQ integrity v3 reports'}
$old=@{}; $new=@{}
foreach($f in @($a.files)){if($f.path){$old[[string]$f.path]=$f}}
foreach($f in @($b.files)){if($f.path){$new[[string]$f.path]=$f}}
$changes=foreach($path in @($old.Keys+$new.Keys | Sort-Object -Unique)){
    if(-not $old.ContainsKey($path)){
        [pscustomobject]@{path=$path;change='newly_observed';before_sha256=$null;after_sha256=$new[$path].sha256}
    } elseif(-not $new.ContainsKey($path)){
        [pscustomobject]@{path=$path;change='not_observed_again';before_sha256=$old[$path].sha256;after_sha256=$null}
    } elseif($old[$path].sha256 -and $new[$path].sha256 -and $old[$path].sha256 -ne $new[$path].sha256){
        [pscustomobject]@{path=$path;change='content_hash_changed';before_sha256=$old[$path].sha256;after_sha256=$new[$path].sha256}
    }
}
[ordered]@{
    schema='bnqq.comparison.v1';generated_utc=[DateTime]::UtcNow.ToString('o')
    before_report_sha256=(Get-FileHash -LiteralPath $Before -Algorithm SHA256).Hash
    after_report_sha256=(Get-FileHash -LiteralPath $After -Algorithm SHA256).Hash
    changes=@($changes)
    limitations=@('Different collection coverage or budgets can explain observation changes.','Not observed again does not establish deletion.','Hash change can be a legitimate update.','Report hashes detect later changes only when preserved in a separately trusted channel.')
} | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
$OutputPath
