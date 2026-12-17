# BNQQ evidence rules. A finding names an observation, never a verdict on a player.
function New-BnqqFinding {
    param($Rule,$Severity,$Confidence,$Title,$Path,$Evidence,$Limitations)
    [pscustomobject][ordered]@{
        rule_id=$Rule; severity=$Severity; confidence=$Confidence
        title=$Title; path=$Path; evidence=@($Evidence); limitations=$Limitations
    }
}

function Get-BnqqFindings {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Files=@(),
        [AllowEmptyCollection()][object[]]$Artifacts=@(),
        [object]$Indicators
    )
    $rules=@()
    $seen=@{}
    if ($null -ne $Indicators) {
        foreach($indicator in @($Indicators.indicators)) {
            if ($null -eq $indicator) { continue }
            if ([string]$indicator.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or
                [string]::IsNullOrWhiteSpace([string]$indicator.source) -or
                [string]::IsNullOrWhiteSpace([string]$indicator.label) -or
                [string]::IsNullOrWhiteSpace([string]$indicator.type)) {
                throw 'Invalid indicator: sha256, source, label and type are required.'
            }
            if ($indicator.type -in @('known_vulnerable_driver','publisher_reported_fivem_cheat_loader','publisher_reported_multigame_loader','author_published_historical_valorant_source','author_published_historical_fivem_source')) {
                $sourceUri=$null
                if (-not [Uri]::TryCreate([string]$indicator.source,[UriKind]::Absolute,[ref]$sourceUri) -or
                    $sourceUri.Scheme -ne 'https' -or [string]::IsNullOrWhiteSpace($sourceUri.Host)) {
                    throw 'Sourced driver and cheat indicators require an absolute HTTPS provenance URL.'
                }
            }
            if ($indicator.type -in @('author_published_historical_valorant_source','author_published_historical_fivem_source')) {
                $expectedGame=if($indicator.type -eq 'author_published_historical_fivem_source'){'FiveM'}else{'Valorant'}
                $allowedForms=if($expectedGame -eq 'FiveM'){@('cpp_source','python_source')}else{@('python_source')}
                if ([string]$indicator.source_commit -notmatch '^[a-fA-F0-9]{40}$' -or
                    [string]::IsNullOrWhiteSpace([string]$indicator.license) -or
                    [string]$indicator.sample_form -notin $allowedForms -or
                    [string]$indicator.game -ne $expectedGame) {
                    throw 'Author-source indicators require a pinned commit, license, matching game attribution and supported source form.'
                }
                $rawUri=$null
                $licenseUri=$null
                $pin='/'+[regex]::Escape([string]$indicator.source_commit)+'/'
                if (-not [Uri]::TryCreate([string]$indicator.raw_url,[UriKind]::Absolute,[ref]$rawUri) -or
                    $rawUri.Scheme -ne 'https' -or $rawUri.Host -ne 'raw.githubusercontent.com' -or
                    $rawUri.AbsolutePath -notmatch $pin -or $sourceUri.Host -ne 'github.com' -or
                    $sourceUri.AbsolutePath -notmatch ('/blob'+$pin) -or
                    -not [Uri]::TryCreate([string]$indicator.license_source,[UriKind]::Absolute,[ref]$licenseUri) -or
                    $licenseUri.Scheme -ne 'https' -or $licenseUri.Host -ne 'github.com' -or
                    $licenseUri.AbsolutePath -notmatch ('/blob'+$pin)) {
                    throw 'Author-source provenance must use HTTPS GitHub URLs pinned to the recorded commit.'
                }
            }
            $key=(([string]$indicator.sha256).ToLowerInvariant()+'|'+([string]$indicator.source).ToLowerInvariant())
            if (-not $seen.ContainsKey($key)) { $rules+= $indicator; $seen[$key]=$true }
        }
    }
    foreach($file in $Files) {
        if ($null -eq $file -or -not $file.exists) { continue }
        $path=[string]$file.path
        $signature=[string]$file.signature_status
        $links=@($Artifacts | Where-Object { [string]::Equals([string]$_.path,$path,[StringComparison]::OrdinalIgnoreCase) })
        foreach($rule in $rules) {
            if ([string]::Equals([string]$file.sha256,[string]$rule.sha256,[StringComparison]::OrdinalIgnoreCase)) {
                $ruleId='IOC.SHA256'
                $confidence='high'
                $severity='high'
                $title='Exact file hash matches a supplied indicator'
                $limit='The match establishes file identity. The source and context determine whether it indicates cheating; it does not establish execution.'
                if ($rule.type -eq 'known_vulnerable_driver') {
                    $ruleId='DRIVER.KNOWN_VULNERABLE_HASH'
                    $confidence='catalogue_reported'
                    $title='File hash matches a catalogued vulnerable driver version'
                    $limit='The catalogue attributes this file version as vulnerable. Presence does not establish driver loading, exploitation or cheating. On-disk bytes do not establish the bytes currently in kernel memory.'
                } elseif ($rule.type -eq 'publisher_reported_fivem_cheat_loader') {
                    $ruleId='CHEAT.PUBLISHER_REPORTED_FIVEM_HASH'
                    $confidence='publisher_reported'
                    $title='File hash matches a publisher-reported FiveM cheat loader'
                    $limit='Publisher-reported attribution; BNQQ has not independently analyzed this binary sample. Identity does not establish execution, game interaction or cheating during a match.'
                } elseif ($rule.type -eq 'publisher_reported_multigame_loader') {
                    $ruleId='CHEAT.PUBLISHER_REPORTED_MULTIGAME_HASH'
                    $confidence='publisher_reported'
                    $title='File hash matches a publisher-reported multigame loader'
                    $limit='Single-source publisher attribution. Only a FiveM-specific payload was reported recovered; Valorant functionality is unverified. BNQQ has not independently analyzed this binary sample. File identity does not establish execution, game interaction or cheating during a match.'
                } elseif ($rule.type -eq 'author_published_historical_valorant_source') {
                    $ruleId='ARTIFACT.AUTHOR_PUBLISHED_VALORANT_SOURCE'
                    $severity='medium'
                    $confidence='author_source_identity'
                    $title='Exact bytes match author-published historical Valorant source'
                    $limit='Static identity of a historical source artifact, not a functioning current cheat verdict. The source was not executed, and current game efficacy, anti-cheat evasion and use during a match are not established. Presence may reflect research or development.'
                } elseif ($rule.type -eq 'author_published_historical_fivem_source') {
                    $ruleId='ARTIFACT.AUTHOR_PUBLISHED_FIVEM_SOURCE'
                    $severity='medium'
                    $confidence='author_source_identity'
                    $title='Exact bytes match author-published historical FiveM source'
                    $limit='Static identity of a historical source artifact. It does not establish a working binary, current game efficacy, evasion or execution. Presence may reflect research or development.'
                }
                $extraLimit=@([string]$rule.limitations,[string]$rule.limitation) | Where-Object {$_}
                if ($extraLimit) { $limit+=' '+($extraLimit -join ' ') }
                $observed=@($links | ForEach-Object {
                    "Artifact=$($_.kind);name=$($_.name);state=$($_.state);pid=$($_.pid)"
                })
                $provenance=@()
                if ($rule.type -in @('author_published_historical_valorant_source','author_published_historical_fivem_source')) {
                    $provenance+= "RawSource=$($rule.raw_url)","SourceCommit=$($rule.source_commit)",
                        "SourceCommitDate=$($rule.source_commit_date)","License=$($rule.license)",
                        "LicenseSource=$($rule.license_source)","SampleForm=$($rule.sample_form)",
                        "Validation=$($rule.validation)","GuestValidation=$($rule.guest_validation)"
                }
                if ($rule.type -in @('publisher_reported_fivem_cheat_loader','publisher_reported_multigame_loader')) {
                    $acquired=if($null -ne $rule.sample_acquired){[string]$rule.sample_acquired}else{'not_recorded'}
                    $validation=if($rule.validation){[string]$rule.validation}else{'publisher_reported_only'}
                    $provenance+= "Validation=$validation","SampleAcquired=$acquired"
                    if($rule.games_claimed){$provenance+=("GamesClaimed="+(@($rule.games_claimed) -join ', '))}
                    if($rule.payload_games_recovered){$provenance+=("PayloadGamesRecovered="+(@($rule.payload_games_recovered) -join ', '))}
                    if($rule.independent_corroboration){$provenance+=("IndependentCorroboration="+$rule.independent_corroboration)}
                }
                New-BnqqFinding $ruleId $severity $confidence $title $path @(
                    "SHA256=$($file.sha256)","Label=$($rule.label)","Type=$($rule.type)","Source=$($rule.source)"
                    $provenance
                    $observed
                ) $limit
            }
        }
        if ($signature -eq 'HashMismatch') {
            New-BnqqFinding 'FILE.SIGNATURE_HASH_MISMATCH' 'high' 'high' 'Authenticode reports a file digest mismatch' $path @(
                'Source=Get-AuthenticodeSignature','Status=HashMismatch',"SHA256=$($file.sha256)"
            ) 'Corruption, incomplete updates and post-signing changes can produce this result. It is not proof of cheating.'
        }
        $extension=[IO.Path]::GetExtension($path).ToLowerInvariant()
        if ($file.pe_image -and $extension -in @('.jpg','.jpeg','.png','.gif','.txt','.dat','.log','.pdf','.mp3','.mp4')) {
            New-BnqqFinding 'FILE.PE_DISGUISED_EXTENSION' 'medium' 'high' 'PE image uses a non-executable extension' $path @(
                "Extension=$extension",'Header=MZ with valid PE signature',"SHA256=$($file.sha256)"
            ) 'Installers and embedded resources may store legitimate PE images this way. Review the loading context and publisher.'
        }
        $runningDriver=@($links | Where-Object { $_.kind -eq 'driver' -and $_.state -eq 'Running' })
        if ($runningDriver.Count -gt 0 -and $signature -in @('HashMismatch','NotTrusted','UnknownError')) {
            New-BnqqFinding 'DRIVER.SIGNATURE_REVIEW' 'high' 'medium' 'Running driver has a signature validation failure' $path @(
                "Status=$signature",("Services="+(($runningDriver | ForEach-Object {$_.name}) -join ', ')),
                'Source=Win32_SystemDriver and Get-AuthenticodeSignature'
            ) 'Current on-disk validation does not establish what bytes were loaded. Network trust failures and catalog validation limitations require review.'
        }
        # A conventional profile path is context, not an ACL measurement.
        $profilePath=$path -match '(?i)^[a-z]:\\Users\\[^\\]+\\'
        $persistence=@($links | Where-Object { $_.kind -in @('service','autorun','task','startup') })
        if ($profilePath -and $signature -eq 'NotSigned' -and $persistence.Count -gt 0) {
            New-BnqqFinding 'PERSISTENCE.UNSIGNED_PROFILE_IMAGE' 'medium' 'medium' 'Unsigned profile-resident image has a persistence entry' $path @(
                'Signature=NotSigned','Location=Windows user-profile path',
                ("Persistence="+(($persistence | ForEach-Object {"$($_.kind):$($_.name)"}) -join ', '))
            ) 'Many legitimate per-user applications use this pattern. This rule does not measure file ACLs, establish malicious behavior or prove execution.'
        }
    }
}

Export-ModuleMember -Function Get-BnqqFindings
