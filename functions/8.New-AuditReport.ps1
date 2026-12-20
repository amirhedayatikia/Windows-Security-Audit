function Get-AuditData {
    <#
    .SYNOPSIS
        Collects all assessment data for the audit report.

    .DESCRIPTION
        Runs all collectors (build info, security features, inventory, KEV,
        winget updates, pending Windows Updates) and returns a single data
        object with the results plus audit metadata.

    .PARAMETER LookbackMonths
        KEV lookback window in months, anchored at the audit start date (default: 12; 0 = all historical).

    .OUTPUTS
        PSCustomObject with AuditDate, WindowStart, Build, Features, Apps,
        Coverage, Wu, KevStatus, KevError, AuditComplete, WingetError, WuError,
        Updates, CollectionFailures, ModuleVersion
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(0, 120)]
        [int]$LookbackMonths = 12,
        [object]$NvdApiKey,
        [ValidateRange(0, 100)]
        [int]$MaxNvdLookups = 5,
        [ValidateRange(0, 365)]
        [int]$NotApplicableMinAgeDays = 45,
        [switch]$SkipKev
    )

    $auditDate = Get-Date
    $windowStart = $auditDate.AddMonths(-1 * [Math]::Abs($LookbackMonths))

    # --- Collect all assessment data ---
    $collectionFailures = @()

    # Detect execution context & process bitness (RA-02)
    $execCtx = if (Get-Command Get-AuditExecutionContext -ErrorAction SilentlyContinue) {
        Get-AuditExecutionContext
    } else {
        $null
    }
    if ($execCtx -and $execCtx.Is64BitOS -and -not $execCtx.Is64BitProcess) {
        $collectionFailures += '32-bit PowerShell on 64-bit Windows: TPM/BitLocker/Defender checks unreliable'
    }

    $build = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
    if (-not $build) {
        $collectionFailures += 'Build info unavailable'
    }

    $features = Test-SecurityFeature -ErrorAction SilentlyContinue
    if (-not $features -or $features.Count -eq 0) {
        $collectionFailures += 'Security features unavailable'
    }

    $inv = Get-LocalSoftwareInventory -ErrorAction SilentlyContinue
    $apps = if ($inv) {
        $inv.Inventory | Sort-Object Name, Version, Source, Id, Scope, Architecture
    } else {
        @()
    }
    $coverage = if ($inv) { $inv.Coverage } else { $null }
    if (-not $apps) {
        $collectionFailures += 'Application inventory unavailable'
    }

    $wu = Get-PendingWindowsUpdate -ErrorAction SilentlyContinue
    if (-not $wu) {
        $collectionFailures += 'Windows Update unavailable'
    }

    $updates = Get-WingetUpdate -ErrorAction SilentlyContinue
    if (-not $updates) {
        $collectionFailures += 'Winget updates unavailable'
    }

    # KEV collection - deferred in -Mode Collect (-SkipKev); skipped with incomplete when build/UBR missing.
    $kevStatus = @()
    $kevError = $null
    $auditComplete = $true
    if ($SkipKev) {
        $kevStatus = @()
    } elseif (-not $build -or [string]::IsNullOrWhiteSpace([string]$build.BuildNumber) -or $null -eq $build.UBR) {
        $kevError = 'KEV skipped: Windows build number or UBR unavailable'
        $collectionFailures += $kevError
        $auditComplete = $false
    } else {
        try {
            $isServer = [bool]($build.OSCaption -match 'Server')
            $kevParams = @{
                BuildInfo               = $build
                LookbackMonths          = $LookbackMonths
                AuditDate               = $auditDate
                MaxNvdLookups           = $MaxNvdLookups
                NotApplicableMinAgeDays = $NotApplicableMinAgeDays
                ErrorAction             = 'Stop'
            }
            if ($null -ne $NvdApiKey) { $kevParams.Add('NvdApiKey', $NvdApiKey) }
            if ($isServer) { $kevParams.IsServer = $true }
            $kevStatus = Get-KevVulnerabilityStatus @kevParams
            $kevStatus = @($kevStatus)
        } catch {
            $kevError = $_.Exception.Message
            $kevStatus = @()
            $collectionFailures += "KEV catalog check failed: $kevError"
            $auditComplete = $false
        }
    }

    # Track winget errors for audit completeness
    $wingetError = $null
    if ($updates -and $updates.Status -in @('ExecutionFailed','SourceError','ParseError','Unavailable','Unknown')) {
        $wingetError = $updates.Reason
        $collectionFailures += "Winget update check failed: $wingetError"
        $auditComplete = $false
    }

    # Track security checks skipped due to missing Administrator privileges (R10-01)
    if ($features -and $features.Count -gt 0) {
        $elevControls = @($features | Where-Object { $_.CheckId -ne 'SEC-ELEV-001' -and $_.Status -eq 'REQUIRES ELEVATION' })
        if ($elevControls.Count -gt 0) {
            $elevNames = @($elevControls | ForEach-Object { $_.Name })
            $collectionFailures += "$($elevControls.Count) security check(s) require Administrator privileges: $($elevNames -join ', ')"
            $auditComplete = $false
        }
    }

    # Track Windows Update errors or elevation requirements for audit completeness
    $wuError = $null
    if ($wu -and $wu.Status -eq 'ERROR') {
        $wuError = $wu.Error
        $collectionFailures += "Windows Update check failed: $wuError"
        $auditComplete = $false
    } elseif ($wu -and $wu.Status -eq 'REQUIRES ELEVATION') {
        $collectionFailures += "Windows Update check requires Administrator privileges: $($wu.Reason)"
        $auditComplete = $false
    }

    # Track MSRC per-CVE API lookup failures: if any KEV rows failed due to MSRC API error, mark incomplete
    if ($kevStatus -and $kevStatus.Count -gt 0) {
        $msrcApiErrors = @($kevStatus | Where-Object { $_.Status -eq 'UNKNOWN' -and $_.VulnerabilitySourceError -match 'MSRC SUG API lookup error' })
        if ($msrcApiErrors.Count -gt 0) {
            $collectionFailures += "MSRC SUG API lookup failed for $($msrcApiErrors.Count) of $($kevStatus.Count) KEV entries"
            $auditComplete = $false
        }
    }

    # Any collection failure (null build, null/empty features, unavailable inventory, null WU/winget, etc.)
    # means the audit is incomplete and must never be reported as "No critical findings".
    if ($collectionFailures.Count -gt 0) {
        $auditComplete = $false
    }

    # Get module version dynamically from manifest (R6-06)
    $moduleVersion = if (Get-Command Get-AuditModuleVersion -ErrorAction SilentlyContinue) {
        Get-AuditModuleVersion
    } else {
        try { (Get-Module win11-cve-audit -ListAvailable | Select-Object -First 1).Version.ToString() } catch { '0.0.0' }
    }

    return [PSCustomObject]@{
        AuditDate            = $auditDate
        WindowStart          = $windowStart
        Build                = $build
        Features             = $features
        Apps                 = $apps
        Coverage             = $coverage
        Wu                   = $wu
        KevStatus            = $kevStatus
        KevError             = $kevError
        AuditComplete        = $auditComplete
        WingetError          = $wingetError
        WuError              = $wuError
        Updates              = $updates
        CollectionFailures   = $collectionFailures
        ModuleVersion        = $moduleVersion
        ExecutionContext     = $execCtx
        KevSkipped           = [bool]$SkipKev
    }
}

function Get-AuditCount {
    <#
    .SYNOPSIS
        Computes outcome counts from collected audit data.

    .DESCRIPTION
        Counts occurrences of each status across security features, KEV
        entries, Windows Updates, and winget updates. Also derives the
        critical issues count.

    .PARAMETER Data
        Data object from Get-AuditData.

    .OUTPUTS
        PSCustomObject with Counts (hashtable) and CriticalIssues (int).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [pscustomobject]$Data
    )

    $counts = @{
        PASS                    = 0
        FAIL                    = 0
        ERROR                   = 0
        UNKNOWN                 = 0
        'NOT APPLICABLE'        = 0
        'REQUIRES ELEVATION'    = 0
        'NOT ASSESSED'          = 0
        PATCHED                 = 0
        VULNERABLE              = 0
        'NOT AFFECTED'          = 0
        KEV_PATCHED             = 0
        KEV_VULNERABLE          = 0
        KEV_NOT_AFFECTED        = 0
        KEV_NOT_APPLICABLE      = 0
        KEV_UNKNOWN             = 0
        PendingWindowsUpdates   = 0
        PendingDriverUpdates    = 0
        AvailableWingetUpdates  = 0
        KEVError                = 0
    }

    if ($Data.Features) {
        foreach ($f in $Data.Features) {
            if ($counts.ContainsKey($f.Status)) { $counts[$f.Status]++ }
        }
    }
    if ($Data.KevStatus) {
        foreach ($k in $Data.KevStatus) {
            if ($k.Status -like 'PATCHED*') { $counts.KEV_PATCHED++; $counts.PATCHED++ }
            elseif ($k.Status -like 'VULNERABLE*') { $counts.KEV_VULNERABLE++; $counts.VULNERABLE++ }
            elseif ($k.Status -eq 'NOT AFFECTED') { $counts.KEV_NOT_AFFECTED++; $counts['NOT AFFECTED']++ }
            elseif ($k.Status -eq 'NOT APPLICABLE') { $counts.KEV_NOT_APPLICABLE++ }
            elseif ($k.Status -eq 'UNKNOWN') { $counts.KEV_UNKNOWN++ }
        }
    }
    if ($Data.Wu) {
        if ($Data.Wu.Status -eq 'AFFECTED') {
            $wuItems = @()
            if ($Data.Wu.Items) {
                $wuItems = @($Data.Wu.Items)
            }
            if ($wuItems.Count -gt 0) {
                # Separate pure Driver updates (informational) from security/quality updates (R8-03)
                foreach ($wuItem in $wuItems) {
                    $isDriverOnly = ([string]$wuItem.Category -match '(?i)^Drivers$') -and (
                        [string]::IsNullOrWhiteSpace([string]$wuItem.KB) -or [string]$wuItem.KB -eq 'N/A'
                    )
                    if ($isDriverOnly) {
                        $counts['PendingDriverUpdates'] = [int]$counts['PendingDriverUpdates'] + 1
                    } else {
                        $counts['PendingWindowsUpdates'] = [int]$counts['PendingWindowsUpdates'] + 1
                    }
                }
            } elseif ($Data.Wu.PendingReboot) {
                $counts['PendingWindowsUpdates'] = [int]$counts['PendingWindowsUpdates'] + 1
            }
        }
        elseif ($Data.Wu.Status -eq 'ERROR') { $counts.ERROR++ }
        elseif ($Data.Wu.Status -eq 'REQUIRES ELEVATION') { $counts['REQUIRES ELEVATION']++ }
    }
    # If KEV check failed, zero out KEV-specific counters only
    if ($Data.KevError) {
        $counts.KEV_PATCHED = 0
        $counts.KEV_VULNERABLE = 0
        $counts.KEV_NOT_AFFECTED = 0
        $counts.KEV_NOT_APPLICABLE = 0
        $counts.KEV_UNKNOWN = 0
        $counts.PATCHED = 0
        $counts.VULNERABLE = 0
        $counts['NOT AFFECTED'] = 0
    }
    if ($Data.Updates) {
        if ($Data.Updates.Status -eq 'UpdatesAvailable') { $counts.AvailableWingetUpdates += $Data.Updates.Items.Count }
        elseif ($Data.Updates.Status -in @('ExecutionFailed','SourceError','ParseError','Unavailable','Unknown')) { $counts.ERROR++ }
    }

    # R8-02 / R8-03: REQUIRES ELEVATION notices and pure Driver updates are incomplete/informational, not critical failures
    $criticalIssues = $counts.FAIL + $counts.KEV_VULNERABLE + $counts.PendingWindowsUpdates + $counts.AvailableWingetUpdates + $counts.ERROR

    return [PSCustomObject]@{
        Counts         = $counts
        CriticalIssues = $criticalIssues
    }
}

function Write-AuditReportMarkdown {
    <#
    .SYNOPSIS
        Renders the audit report as Markdown text.

    .DESCRIPTION
        Takes collected audit data and counts and renders the full Markdown
        report with all sections: title, executive summary, posture score,
        system info, security features, inventory, KEV, winget, pending
        Windows Updates, coverage/limitations, data sources, and remediation.

    .PARAMETER Data
        Data object from Get-AuditData.

    .PARAMETER Counts
        Counts hashtable from Get-AuditCount.

    .PARAMETER CriticalIssues
        Integer critical issues count from Get-AuditCount.

    .PARAMETER LookbackMonths
        KEV lookback window in months.

    .OUTPUTS
        String containing the Markdown report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][pscustomobject]$Data,
        [Parameter(Mandatory=$true)][hashtable]$Counts,
        [Parameter(Mandatory=$true)][int]$CriticalIssues,
        [Parameter(Mandatory=$true)][int]$LookbackMonths
    )

    $auditDate = $Data.AuditDate
    $windowStart = $Data.WindowStart

    $report = New-Object System.Text.StringBuilder

    function AddSection($h) { $null = $report.AppendLine("## $h") }
    function AddLine($l) { $null = $report.AppendLine($l) }
    function AddBlank { $null = $report.AppendLine("") }
    function AddTable($hdrs,$rows) {
        $null = $report.AppendLine("| " + ($hdrs -join " | ") + " |")
        $null = $report.AppendLine("| " + (($hdrs | ForEach-Object { "---" }) -join " | ") + " |")
        if ($null -eq $rows) { return }
        # If PowerShell unwrapped a single-row table into a flat array of strings, render it as one row
        if ($rows -is [array] -and $rows.Count -gt 0 -and ($rows[0] -isnot [array])) {
            $null = $report.AppendLine("| " + ($rows -join " | ") + " |")
            return
        }
        foreach ($row in $rows) {
            $null = $report.AppendLine("| " + ($row -join " | ") + " |")
        }
    }
    function Clean($s) { ([string]$s) -replace '\|', ' ' -replace '\r?\n', ' ' }

    # --- Title ---
    AddSection "Windows 11 CVE Security Audit"
    AddLine "*Audit date: $($auditDate.ToString('yyyy-MM-dd HH:mm')) (all KEV windows and patch comparisons are relative to this date)*"
    AddBlank

    # --- Executive Summary ---
    AddSection "Executive Summary"
    AddLine "| Metric | Count |"
    AddLine "| ------ | ----- |"
    AddLine "| Checks Passed | $($Counts.PASS) |"
    AddLine "| Checks Failed | $($Counts.FAIL) |"
    AddLine "| Errors | $($Counts.ERROR) |"
    AddLine "| Unknown / Incomplete | $($Counts.UNKNOWN) |"
    AddLine "| Not Applicable | $($Counts['NOT APPLICABLE']) |"
    AddLine "| Requires Elevation | $($Counts['REQUIRES ELEVATION']) |"
    AddLine "| Not Assessed | $($Counts['NOT ASSESSED']) |"
    AddLine "| KEV Vulnerabilities (Patched) | $($Counts.KEV_PATCHED) |"
    AddLine "| KEV Vulnerabilities (Vulnerable) | $($Counts.KEV_VULNERABLE) |"
    AddLine "| KEV Vulnerabilities (Not Affected) | $($Counts.KEV_NOT_AFFECTED) |"
    AddLine "| KEV Vulnerabilities (Not Applicable) | $($Counts.KEV_NOT_APPLICABLE) |"
    AddLine "| KEV Vulnerabilities (Unknown) | $($Counts.KEV_UNKNOWN) |"
    AddLine "| Pending Windows Updates (Security/Quality) | $($Counts.PendingWindowsUpdates) |"
    AddLine "| Pending Driver Updates (Informational) | $($Counts.PendingDriverUpdates) |"
    AddLine "| Available Winget Updates | $($Counts.AvailableWingetUpdates) |"
    AddBlank

    # High-level assessment: incomplete audits always take precedence over clean verdicts
    $unknownKevNote = if ($Counts.KEV_UNKNOWN -gt 0) {
        " ($($Counts.KEV_UNKNOWN) UNKNOWN KEV entry(ies) require manual verification)"
    } else {
        ""
    }
    if (-not $Data.AuditComplete) {
        AddLine "**Overall: Audit incomplete** - one or more required checks failed or were skipped.$unknownKevNote"
        if ($Data.CollectionFailures -and $Data.CollectionFailures.Count -gt 0) {
            foreach ($failure in $Data.CollectionFailures) {
                AddLine "  - $failure"
            }
        } else {
            if ($Data.KevError) { AddLine "  - KEV catalog check failed: $($Data.KevError)" }
            if ($Data.WuError) { AddLine "  - Windows Update check failed: $($Data.WuError)" }
            if ($Data.WingetError) { AddLine "  - winget update check failed: $($Data.WingetError)" }
        }
    } elseif ($CriticalIssues -gt 0) {
        AddLine "**Overall: $CriticalIssues critical finding(s) require attention** (Failed checks, vulnerable KEV entries, pending security/quality updates, or unresolved errors)$unknownKevNote"
    } elseif ($Counts.KEV_UNKNOWN -gt 0) {
        AddLine "**Overall: No critical findings, but $($Counts.KEV_UNKNOWN) UNKNOWN KEV entry(ies) require manual verification**"
    } else {
        AddLine "**Overall: No critical findings**"
    }
    AddBlank

    # --- Security Posture Scoring ---
    AddSection "Security Posture Score"
    AddLine "*Methodology: Transparent, evidence-based scoring. Unknown/incomplete checks reduce coverage and never increase score. Not a certified compliance result.*"
    AddBlank

    # Calculate coverage excluding the SEC-ELEV-001 Administrator Privileges context row (R8-02)
    $controlChecks = if ($Data.Features) { @($Data.Features | Where-Object { $_.CheckId -ne 'SEC-ELEV-001' }) } else { @() }
    $totalChecks = $controlChecks.Count
    $completedChecks = @($controlChecks | Where-Object { $_.Status -notin @('ERROR','UNKNOWN','REQUIRES ELEVATION') }).Count
    $coveragePct = if ($totalChecks -gt 0) { [math]::Round(($completedChecks / $totalChecks) * 100) } else { 0 }

    # Base score starts at 100, deductions for findings
    $baseScore = 100
    $deductions = [ordered]@{}

    # Critical deductions
    if ($Counts.FAIL -gt 0) { $deductions['Failed security checks'] = $Counts.FAIL * 15; $baseScore -= $Counts.FAIL * 15 }
    if ($Counts.VULNERABLE -gt 0) { $deductions['Vulnerable KEV entries'] = $Counts.VULNERABLE * 20; $baseScore -= $Counts.VULNERABLE * 20 }
    if ($Counts.PendingWindowsUpdates -gt 0) { $deductions['Pending Windows Updates (Security/Quality)'] = [math]::Min($Counts.PendingWindowsUpdates * 5, 30); $baseScore -= [math]::Min($Counts.PendingWindowsUpdates * 5, 30) }
    if ($Counts.AvailableWingetUpdates -gt 0) { $deductions['Available winget updates'] = [math]::Min($Counts.AvailableWingetUpdates * 3, 20); $baseScore -= [math]::Min($Counts.AvailableWingetUpdates * 3, 20) }

    # High/Medium deductions
    if ($Counts.ERROR -gt 0) { $deductions['Assessment errors'] = $Counts.ERROR * 10; $baseScore -= $Counts.ERROR * 10 }
    if ($Counts.UNKNOWN -gt 0) { $deductions['Unknown/Incomplete security checks'] = $Counts.UNKNOWN * 5; $baseScore -= $Counts.UNKNOWN * 5 }
    if ($Counts.KEV_UNKNOWN -gt 0) {
        $kevUnkDed = [math]::Min($Counts.KEV_UNKNOWN * 2, 10)
        $deductions['Unverified (UNKNOWN) KEV entries'] = $kevUnkDed
        $baseScore -= $kevUnkDed
    }

    $finalScore = [math]::Max(0, $baseScore)

    # Determine rating: when coverage < 100%, report Incomplete instead of a misleading numeric F (R8-02)
    $scoreDisplay = if ($coveragePct -lt 100) {
        "**Incomplete (not meaningful at $coveragePct% coverage)**"
    } else {
        "**$finalScore / 100**"
    }
    $rating = if ($coveragePct -lt 100) {
        "Incomplete - Run PowerShell as Administrator for full posture score"
    } elseif ($finalScore -ge 90) { 'A - Strong' } elseif ($finalScore -ge 75) { 'B - Good' } elseif ($finalScore -ge 60) { 'C - Fair' } elseif ($finalScore -ge 40) { 'D - Weak' } else { 'F - Critical' }

    AddLine "| Metric | Value |"
    AddLine "| ------ | ----- |"
    AddLine "| **Security Posture Score** | $scoreDisplay |"
    AddLine "| Rating | $rating |"
    AddLine "| Assessment Coverage | $coveragePct% ($completedChecks/$totalChecks security controls completed) |"
    AddBlank

    if ($deductions.Count -gt 0) {
        AddLine "**Deductions:**"
        AddLine "| Reason | Points |"
        AddLine "| ------ | ----- |"
        foreach ($reason in $deductions.Keys) {
            AddLine "| $reason | -$($deductions[$reason]) |"
        }
        AddBlank
    }

    AddLine "**Methodology Notes:**"
    AddLine "- Score starts at 100; deductions for findings (never increased by unknowns)"
    AddLine "- Critical: Failed checks (-15), Vulnerable KEV (-20 each), Pending updates (-5 each, max -30)"
    AddLine "- High/Medium: Errors (-10), Unknown checks (-5), Unverified KEV entries (-2 each, max -10)"
    AddLine "- Incomplete coverage (< 100% security controls completed) suppresses the numeric score and marks the audit incomplete"
    AddLine "- Score floor: 0; ceiling: 100 (only with zero findings + full coverage)"
    AddLine "- **Not a certified compliance result** - for prioritization guidance only"
    AddLine "- Unknown/incomplete checks reduce coverage but never increase score"
    AddLine "- A machine cannot receive a perfect score when critical checks could not be performed"
    AddBlank

    # --- 1. System Information ---
    AddSection "1. System Information"
    if ($Data.Build) {
        $installDate = try { (Get-Date $Data.Build.InstallDate -Format 'yyyy-MM-dd HH:mm') } catch { "N/A" }
        $lastBoot = try { (Get-Date $Data.Build.LastBoot -Format 'yyyy-MM-dd HH:mm') } catch { "N/A" }
        $channelVal = if ($Data.Build.Channel) { Clean $Data.Build.Channel } else { "Unknown" }
        $channelLine = '| Channel | {0} |' -f $channelVal
        $osLine = '| OS | {0} |' -f (Clean $Data.Build.OSCaption)
        $buildLine = '| Build | {0} |' -f $Data.Build.BuildNumber
        $ubrLine = '| UBR | {0} |' -f $Data.Build.UBR
        $fullLine = '| Full Version | {0} |' -f $Data.Build.FullVersion
        $installLine = '| Install Date | {0} |' -f $installDate
        $bootLine = '| Last Boot | {0} |' -f $lastBoot
        $archLine = '| Architecture | {0} |' -f $Data.Build.Architecture
        $editionLine = '| Edition | {0} |' -f $Data.Build.Edition
        AddLine '| Property | Value |'
        AddLine '| -------- | ----- |'
        AddLine $osLine
        AddLine $buildLine
        AddLine $ubrLine
        AddLine $fullLine
        AddLine $channelLine
        AddLine $installLine
        AddLine $bootLine
        AddLine $archLine
        AddLine $editionLine
    } else {
        AddLine "*Unable to retrieve system information*"
    }
    AddBlank

    # --- 2. Security Features ---
    AddSection "2. Security Features"
    if ($Data.Features -and $Data.Features.Count -gt 0) {
        $pass   = @($Data.Features | Where-Object Status -eq 'PASS').Count
        $fail   = @($Data.Features | Where-Object Status -eq 'FAIL').Count
        $errCnt = @($Data.Features | Where-Object Status -eq 'ERROR').Count
        $unknown= @($Data.Features | Where-Object Status -eq 'UNKNOWN').Count
        $na     = @($Data.Features | Where-Object Status -eq 'NOT APPLICABLE').Count
        $relev  = @($Data.Features | Where-Object Status -eq 'REQUIRES ELEVATION').Count
        AddLine "*Security checks: $pass PASS / $fail FAIL / $errCnt ERROR / $unknown UNKNOWN / $na NOT APPLICABLE / $relev REQUIRES ELEVATION*"
        AddBlank
        $featureRows = foreach ($f in $Data.Features) {
            $statusCell = if ($f.Status -eq 'FAIL') { "**$($f.Status)**" } elseif ($f.Status -eq 'ERROR') { "**$($f.Status)**" } elseif ($f.Status -eq 'UNKNOWN') { "**$($f.Status)**" } else { $f.Status }
            ,@((Clean $f.Name), $statusCell, (Clean $f.Summary), (Clean $f.Reason))
        }
        AddTable @("Check","Status","Summary","Reason") $featureRows
        AddBlank
        AddLine "**Evidence details:**"
        foreach ($f in $Data.Features) {
            AddLine "- **$($f.Name)** [$($f.Status)]: $($f.Reason)"
            if ($f.Evidence -and $f.Evidence.Count -gt 0) {
                foreach ($e in $f.Evidence) { AddLine "  - $e" }
            }
            if ($f.Error) { AddLine "  - *Error: $($f.Error)*" }
        }
    } else {
        AddLine "*Unable to retrieve security features information*"
    }
    AddBlank

    # --- 3. Installed Applications ---
    AddSection "3. Installed Applications"
    if ($Data.Apps -and @($Data.Apps).Count -gt 0) {
        $uniqueText = if ($null -ne $Data.Coverage.UniqueAppCount) {
            " ($($Data.Coverage.UniqueAppCount) unique apps, $($Data.Coverage.CrossSourceDuplicateCount) cross-source duplicates)"
        } else {
            ""
        }
        $covLine = "*Inventory coverage: $($Data.Coverage.TotalCount) records$uniqueText from $($Data.Coverage.SuccessfulSources -join ', ') (Registry: $($Data.Coverage.RegistryCount), winget: $($Data.Coverage.WingetCount), MSIX/AppX: $($Data.Coverage.MSIXCount))*"
        $noteLine = "*Note: Current-user registry (HKCU) and current-user MSIX/AppX only; other user profiles not assessed. Per-source dedupe by (Id, Scope, Architecture); cross-source duplicates tagged via NormalizedKey/DuplicateOf. Attempted sources: $($Data.Coverage.AttemptedSources -join ', ').*"
        AddLine $covLine
        AddLine $noteLine
        AddBlank
        $appRows = foreach ($a in $Data.Apps) {
            $pubRaw = [string]$a.Publisher
            # Shorten verbose X.509 certificate subjects (e.g. MSIX publishers) to O= or CN= for readability (R8-06)
            $pubDisplay = if ($pubRaw -match '(?:^|,\s*)O=("[^"]+"|[^,]+)') {
                $Matches[1].Trim('"')
            } elseif ($pubRaw -match '(?:^|,\s*)CN=("[^"]+"|[^,]+)') {
                $Matches[1].Trim('"')
            } else {
                $pubRaw
            }
            ,@((Clean $a.Name), ($(if ([string]::IsNullOrWhiteSpace([string]$a.Version)) { "N/A" } else { Clean $a.Version })), (Clean $pubDisplay), (Clean $a.Source), (Clean $a.Scope), (Clean $a.Architecture))
        }
        AddTable @("Application","Installed Version","Publisher","Source","Scope","Architecture") $appRows
    } else {
        AddLine "*Unable to retrieve installed application inventory*"
    }
    AddBlank

    # --- 4. CISA KEV Coverage ---
    AddSection "4. CISA KEV Coverage"
    if ($Data.Build -and -not [string]::IsNullOrWhiteSpace([string]$Data.Build.BuildNumber) -and $null -ne $Data.Build.UBR) {
        if ($Data.KevError) {
            AddLine "*KEV assessment: ERROR*"
            AddLine "Could not retrieve or process the CISA KEV catalog: $($Data.KevError)"
            AddLine "KEV results are incomplete - this check could not be completed."
            AddBlank
        } elseif ($Data.KevStatus.Count -gt 0) {
            $kevWindowDesc = if ($LookbackMonths -gt 0) {
                "Microsoft Windows entries added in the $($LookbackMonths) months before the audit date"
            } else {
                "All Microsoft Windows entries in CISA KEV catalog"
            }
            $kevWindowHeader = if ($LookbackMonths -gt 0) {
                "KEV window: $($windowStart.ToString('yyyy-MM-dd')) to $($auditDate.ToString('yyyy-MM-dd')) ($kevWindowDesc)"
            } else {
                "KEV window: $kevWindowDesc"
            }
            AddLine "*$kevWindowHeader*"
            $patched   = @($Data.KevStatus | Where-Object Status -like 'PATCHED*').Count
            $vulnerable= @($Data.KevStatus | Where-Object Status -like 'VULNERABLE*').Count
            $notAffect = @($Data.KevStatus | Where-Object Status -eq 'NOT AFFECTED').Count
            $notApplic = @($Data.KevStatus | Where-Object Status -eq 'NOT APPLICABLE').Count
            $unknown   = @($Data.KevStatus | Where-Object Status -eq 'UNKNOWN').Count
            AddLine "*Found $($Data.KevStatus.Count) KEV entries: $patched PATCHED / $vulnerable VULNERABLE / $notAffect NOT AFFECTED / $notApplic NOT APPLICABLE / $unknown UNKNOWN*"
            AddBlank

            $kevRows = foreach ($k in $Data.KevStatus) {
                $statusCell = if ($k.Status -like 'VULNERABLE*') { "**$($k.Status)**" } else { $k.Status }
                $confCell = if ($k.Status -like 'VULNERABLE*' -or $k.Status -like 'UNKNOWN*') { "**$($k.Confidence)**" } else { $k.Confidence }
                $dateAddedStr = if ($k.DateAdded -is [datetime]) { $k.DateAdded.ToString('yyyy-MM-dd') } else { Clean $k.DateAdded }
                ,@(
                    (Clean $k.CVE),
                    (Clean $k.Title),
                    $dateAddedStr,
                    (Clean $k.CVSS),
                    (Clean $k.Severity),
                    (Clean $k.Ransomware),
                    $statusCell,
                    $confCell,
                    (Clean $k.FixedBuild),
                    (Clean $k.KB)
                )
            }
            AddTable @("CVE","Title","Date Added","CVSS","Severity","Ransomware","Status","Confidence","Fixed Build","KB") $kevRows
            AddBlank
            $notApplicKevs = @($Data.KevStatus | Where-Object { $_.Status -eq 'NOT APPLICABLE' })
            if ($notApplicKevs.Count -gt 0) {
                AddLine "**Not Applicable KEV notes:**"
                foreach ($naKev in $notApplicKevs) {
                    $naReason = if ($naKev.ConfidenceReason) { Clean $naKev.ConfidenceReason } else { 'Other Windows OS or older build line only' }
                    AddLine "- **$($naKev.CVE)**: $naReason"
                }
                AddBlank
            }
            $unknownKevs = @($Data.KevStatus | Where-Object { $_.Status -eq 'UNKNOWN' })
            if ($unknownKevs.Count -gt 0) {
                AddLine "**Unknown KEV reasons (manual verification recommended):**"
                foreach ($uk in $unknownKevs) {
                    $ukReason = if ($uk.VulnerabilitySourceError) { Clean $uk.VulnerabilitySourceError } elseif ($uk.ConfidenceReason) { Clean $uk.ConfidenceReason } else { 'MSRC data unavailable or inconclusive' }
                    AddLine "- **$($uk.CVE)**: $ukReason"
                }
                AddBlank
            }
            AddLine "**Status legend:**"
            AddLine "- PATCHED - a fix exists for this build line and the installed build is greater than or equal to the MSRC FixedBuild."
            AddLine "- VULNERABLE - the installed build is below the MSRC FixedBuild, or listed as Known Affected without a parsed FixedBuild."
            AddLine "- NOT AFFECTED - MSRC explicitly lists this Windows product as Known Not Affected."
            AddLine "- NOT APPLICABLE - MSRC SUG lists only other Windows OS families or strictly older versioned build lines, or NVD API v2.0 analyzed CPEs confirm only legacy/other Windows OSes (when absent from MSRC)."
            AddLine "- UNKNOWN - evidence insufficient to determine patch status (API error, unanalyzed CVE, or inconclusive build metadata)."
            AddLine "- Confidence: High = direct MSRC fix metadata for this build line; Medium = UBR comparison via Microsoft enablement-package shared servicing branch (e.g. 26H2/25H2 -> 24H2); Low = limited or no MSRC metadata."
        } else {
            AddLine "No Microsoft Windows KEV entries were added in the lookback window."
        }
    } else {
        AddLine "*Unable to check KEV coverage: valid Windows build number and UBR were not retrieved.*"
    }
    AddBlank

    # --- 5. Available Updates (winget) ---
    AddSection "5. Available Updates (winget)"
    try {
        if ($Data.Updates.Status -eq 'UpdatesAvailable') {
            $updateCount = $Data.Updates.Items.Count
            AddLine "*Packages with available updates: $updateCount*"
            AddBlank
            $updateRows = foreach ($u in $Data.Updates.Items) {
                ,@((Clean $u.Name), (Clean $u.InstalledVersion), (Clean $u.AvailableVersion))
            }
            AddTable @("Package","Installed","Available") $updateRows
        } elseif ($Data.Updates.Status -eq 'NoUpdates') {
            AddLine "*WinGet completed successfully; all packages are up to date.*"
        } else {
            AddLine "*WinGet assessment incomplete: $(Clean $Data.Updates.Status). $(Clean $Data.Updates.Reason)*"
            if ($Data.Updates.Error) { AddLine "*Details: $(Clean $Data.Updates.Error)*" }
        }
    } catch {
        AddLine "*Could not check for winget updates: $(Clean $_.Exception.Message)*"
    }
    AddBlank

    # --- 6. Pending Windows Updates ---
    AddSection "6. Pending Windows Updates"
    try {
        if ($Data.Wu.Status -eq 'AFFECTED') {
            AddLine "*$($Data.Wu.Items.Count) applicable update(s) pending installation*"
            AddBlank
            $wuRows = foreach ($u in $Data.Wu.Items) {
                $kb = if ($u.KB -and $u.KB -ne 'N/A') { $u.KB } else { 'N/A' }
                $size = if ($u.SizeMB -and $u.SizeMB -gt 0) { "$($u.SizeMB) MB" } else { 'N/A' }
                ,@((Clean $u.Title), $kb, (Clean $u.Category), (Clean $u.Severity), $size)
            }
            AddTable @("Title","KB","Category","Severity","Download Size") $wuRows
            AddBlank
        } elseif ($Data.Wu.Status -eq 'NOT AFFECTED') {
            AddLine "*No applicable Windows Updates pending installation*"
            AddBlank
        } else {
            AddLine "*Windows Update assessment incomplete: $($Data.Wu.Status). $($Data.Wu.Reason)*"
            if ($Data.Wu.Error) { AddLine "*Details: $(Clean $Data.Wu.Error)*" }
            AddBlank
        }
        if ($Data.Wu.PendingReboot) {
            AddLine "**Pending reboot required** - Windows Update Agent reports a reboot is needed to complete installation."
            AddBlank
        }
    } catch {
        AddLine "*Could not check for pending Windows Updates: $(Clean $_.Exception.Message)*"
    }
    AddBlank

    # --- Coverage and Limitations ---
    AddSection "Assessment Coverage and Limitations"
    AddLine "| Area | Coverage | Limitations |"
    AddLine "| ---- | -------- | ----------- |"
    $kevCoverageDesc = if ($LookbackMonths -gt 0) {
        "Microsoft Windows entries from last $LookbackMonths months"
    } else {
        "All Microsoft Windows entries in CISA KEV catalog"
    }
    AddLine ("| CISA KEV | $kevCoverageDesc | Prioritization window, not comprehensive vulnerability assessment. Legacy CVEs (pre-2009) often absent from MSRC catalog. |")
    AddLine "| Windows Updates | Applicable updates via Windows Update Agent (read-only scan) | Does not install updates. Requires admin for complete results on some systems. Policy-restricted sources may limit visibility. |"
    AddLine "| winget Updates | winget repository source only | Does not include Microsoft Store, third-party sources, or non-winget package managers. |"
    AddLine "| Application Inventory | Registry (HKLM x64/x86, HKCU), winget, MSIX/AppX (current user) | Other user profiles not assessed. winget/app inventory results can vary with elevation. Framework packages filtered. Per-source dedupe by (Id, Scope, Architecture); cross-source duplicates tagged via NormalizedKey/DuplicateOf. |"
    AddLine "| Security Features | BitLocker, Device Encryption (Home), Secure Boot, TPM, Defender, Firewall | BitLocker management requires Pro/Enterprise; Home uses Device Encryption. TPM/Secure Boot/encryption checks require admin for accurate query. Firewall shows profile state, not per-connection effective policy. |"
    AddLine "| Application CVEs | NOT ASSESSED | Requires CPE mapping, version normalization, authoritative feeds (NVD, vendor advisories). Not implemented to avoid false precision. |"
    AddBlank

    # --- Data Sources and Timestamps ---
    AddSection "Data Sources and Timestamps"
    AddLine "| Source | Purpose | Retrieved |"
    AddLine "| ------ | ------- | --------- |"
    AddLine ("| CISA KEV Catalog | Known Exploited Vulnerabilities | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    AddLine ("| MSRC SUG API v2.0 | Vulnerability details, affected products, fixed builds | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    $wuTime = if ($Data.Wu -and $Data.Wu.Timestamp -and $Data.Wu.Timestamp -ne '') {
        try { (Get-Date $Data.Wu.Timestamp).ToString('yyyy-MM-dd HH:mm') } catch { $auditDate.ToString('yyyy-MM-dd HH:mm') }
    } else {
        $auditDate.ToString('yyyy-MM-dd HH:mm')
    }
    $upTime = if ($Data.Updates -and $Data.Updates.Timestamp -and $Data.Updates.Timestamp -ne '') {
        try { (Get-Date $Data.Updates.Timestamp).ToString('yyyy-MM-dd HH:mm') } catch { $auditDate.ToString('yyyy-MM-dd HH:mm') }
    } else {
        $auditDate.ToString('yyyy-MM-dd HH:mm')
    }
    AddLine ("| Windows Update Agent (COM) | Pending Windows Updates | {0} |" -f $wuTime)
    AddLine ("| winget | Package updates | {0} |" -f $upTime)
    AddLine ("| Local WMI/CIM | System info, security features | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    AddLine ("| Registry | Installed applications | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    AddBlank

    # --- Remediation Guidance (R8-04, R8-05) ---
    AddSection "Recommended Actions"
    $remediationByCheckId = @{
        'SEC-DE-001' = 'Enable Device Encryption in Settings > Privacy & security > Device encryption (back up your recovery key to your Microsoft account). If the option is missing, this device does not meet Microsoft hardware prerequisites for Device Encryption (TPM 2.0 / Modern Standby).'
        'SEC-BL-001' = 'Enable BitLocker in Settings > Privacy & security > Device encryption / Manage BitLocker and back up your recovery key.'
        'SEC-SB-001' = 'Enable UEFI Secure Boot in system firmware (UEFI/BIOS settings).'
        'SEC-TPM-001' = 'Enable TPM 2.0 (fTPM/PTT) in system firmware (UEFI/BIOS settings).'
        'SEC-WD-001' = 'Enable Windows Defender Real-time protection and update definitions in Windows Security > Virus & threat protection.'
        'SEC-FW-001' = 'Enable Windows Defender Firewall for all network profiles in Windows Security > Firewall & network protection.'
    }
    $hasActions = $false
    if ($Data.Features) {
        foreach ($f in $Data.Features) {
            if ($f.Status -eq 'FAIL') {
                if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from failed security checks:**"; AddBlank }
                $guidance = if ($f.CheckId -and $remediationByCheckId.ContainsKey($f.CheckId)) { $remediationByCheckId[$f.CheckId] } else { 'Review evidence and remediate per Microsoft guidance.' }
                AddLine "- **$($f.Name)**: $($f.Reason) - $guidance"
            }
        }
    }
    if ($Data.KevStatus) {
        foreach ($k in $Data.KevStatus) {
            if ($k.Status -like 'VULNERABLE*') {
                if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from vulnerable KEV entries:**"; AddBlank }
                AddLine "- **$($k.CVE)**: Install KB $($k.KB) (fixed build $($k.FixedBuild)) via Settings > Windows Update."
            }
        }
    }
    if ($Data.Wu -and $Data.Wu.Status -eq 'AFFECTED') {
        if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from pending Windows Updates:**"; AddBlank }
        if ($Counts.PendingWindowsUpdates -gt 0) {
            AddLine "- Install pending Windows security/quality updates via Settings > Windows Update (requires admin)."
        } elseif ($Counts.PendingDriverUpdates -gt 0) {
            AddLine "- Review optional pending driver updates ($($Counts.PendingDriverUpdates)) via Settings > Windows Update > Advanced options > Optional updates."
        }
    }
    if ($Data.Updates -and $Data.Updates.Status -eq 'UpdatesAvailable') {
        if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from winget updates:**"; AddBlank }
        foreach ($u in $Data.Updates.Items) {
            AddLine "- **$($u.Name)**: Update from $($u.InstalledVersion) to $($u.AvailableVersion) via 'winget upgrade $($u.Id)'"
        }
    }
    if ($Data.Wu -and $Data.Wu.PendingReboot) {
        AddLine "- **Reboot required** to complete Windows Update installation."
    }
    if (-not $hasActions) {
        AddLine "*No critical remediation actions identified.*"
    }
    AddBlank

    # --- Footer ---
    AddLine "---"
    AddLine ("*Report generated by win11-cve-audit PowerShell module v{0}. Read-only audit; no system changes were made.*" -f $Data.ModuleVersion)
    AddLine "*All assessments are evidence-based. UNKNOWN/ERROR/NOT ASSESSED results are never presented as clean verdicts.*"

    return $report.ToString()
}

function Write-AuditReportJson {
    <#
    .SYNOPSIS
        Renders the audit report as JSON text.

    .DESCRIPTION
        Takes collected audit data and counts and renders the full JSON
        report following schema win11-cve-audit-report-v1.

    .PARAMETER Data
        Data object from Get-AuditData.

    .PARAMETER Counts
        Counts hashtable from Get-AuditCount.

    .PARAMETER CriticalIssues
        Integer critical issues count from Get-AuditCount.

    .PARAMETER LookbackMonths
        KEV lookback window in months.

    .OUTPUTS
        String containing the JSON report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][pscustomobject]$Data,
        [Parameter(Mandatory=$true)][hashtable]$Counts,
        [Parameter(Mandatory=$true)][int]$CriticalIssues,
        [Parameter(Mandatory=$true)][int]$LookbackMonths
    )

    $auditDate = $Data.AuditDate
    $windowStart = $Data.WindowStart

    $kevCoverageDesc = if ($LookbackMonths -gt 0) {
        "Microsoft Windows entries from last $LookbackMonths months"
    } else {
        "All Microsoft Windows entries in CISA KEV catalog"
    }

    # Build JSON report object
    $jsonReport = [PSCustomObject]@{
        schemaVersion       = 'win11-cve-audit-report-v1'
        toolVersion         = $Data.ModuleVersion
        toolName            = 'win11-cve-audit'
        auditMetadata       = [PSCustomObject]@{
            auditDate           = $auditDate.ToString("o")
            auditDurationMs     = 0
            auditComplete       = $Data.AuditComplete
            auditErrors         = if ($Data.CollectionFailures) { @($Data.CollectionFailures) } else { @() }
        }
        machineMetadata     = if ($Data.Build) { [PSCustomObject]@{
            osCaption       = $Data.Build.OSCaption
            buildNumber     = $Data.Build.BuildNumber
            ubr             = $Data.Build.UBR
            fullVersion     = $Data.Build.FullVersion
            edition         = $Data.Build.Edition
            architecture    = $Data.Build.Architecture
            installDate     = if ($Data.Build.InstallDate) { (Get-Date $Data.Build.InstallDate).ToString("o") } else { $null }
            lastBoot        = if ($Data.Build.LastBoot) { (Get-Date $Data.Build.LastBoot).ToString("o") } else { $null }
        } } else { $null }
        assessments         = [PSCustomObject]@{
            securityFeatures    = if ($Data.Features) { $Data.Features | ForEach-Object {
                [PSCustomObject]@{
                    checkId    = $_.CheckId
                    name       = $_.Name
                    status     = $_.Status
                    severity   = $_.Severity
                    confidence = $_.Confidence
                    summary    = $_.Summary
                    reason     = $_.Reason
                    evidence   = $_.Evidence
                    source     = $_.Source
                    timestamp  = $_.Timestamp
                    error      = $_.Error
                    items      = $_.Items
                }
            } } else { @() }
            installedApplications = if ($Data.Apps) { [PSCustomObject]@{
                inventory = $Data.Apps | ForEach-Object { [PSCustomObject]@{
                    name            = $_.Name
                    version         = $_.Version
                    publisher       = $_.Publisher
                    source          = $_.Source
                    scope           = $_.Scope
                    architecture    = $_.Architecture
                    id              = $_.Id
                    installLocation = $_.InstallLocation
                    installDate     = $_.InstallDate
                } }
                coverage = [PSCustomObject]@{
                    totalCount    = $Data.Coverage.TotalCount
                    sources       = $Data.Coverage.SuccessfulSources
                    registryCount = $Data.Coverage.RegistryCount
                    wingetCount   = $Data.Coverage.WingetCount
                    msixCount     = $Data.Coverage.MSIXCount
                }
            } } else { $null }
            kevCoverage = [PSCustomObject]@{
                windowStart    = $windowStart.ToString("o")
                windowEnd      = $auditDate.ToString("o")
                lookbackMonths = $LookbackMonths
                error          = $Data.KevError
                summary        = [PSCustomObject]@{
                    total       = $Data.KevStatus.Count
                    patched       = @($Data.KevStatus | Where-Object Status -like 'PATCHED*').Count
                    vulnerable    = @($Data.KevStatus | Where-Object Status -like 'VULNERABLE*').Count
                    notAffected   = @($Data.KevStatus | Where-Object Status -eq 'NOT AFFECTED').Count
                    notApplicable = @($Data.KevStatus | Where-Object Status -eq 'NOT APPLICABLE').Count
                    unknown       = @($Data.KevStatus | Where-Object Status -eq 'UNKNOWN').Count
                }
                entries = if ($Data.KevStatus) { $Data.KevStatus | ForEach-Object {
                    [PSCustomObject]@{
                        cve                   = $_.CVE
                        title                 = $_.Title
                        dateAdded             = $_.DateAdded
                        cvss                  = $_.CVSS
                        severity              = $_.Severity
                        vector                = $_.Vector
                        ransomware            = $_.Ransomware
                        dueDate               = $_.DueDate
                        status                = $_.Status
                        confidence            = $_.Confidence
                        confidenceReason      = $_.ConfidenceReason
                        fixedBuild            = $_.FixedBuild
                        kb                    = $_.KB
                        rebootRequired        = $_.RebootRequired
                        installedUbr          = $_.InstalledUBR
                        affectedProduct       = $_.AffectedProduct
                        allAffectedProducts   = $_.AllAffectedProducts
                        vulnerabilitySourceError = $_.VulnerabilitySourceError
                        productsError            = $_.ProductsError
                        auditDate              = $_.AuditDate
                    }
                } } else { @() }
            }
            wingetUpdates = if ($Data.Updates) { [PSCustomObject]@{
                status     = $Data.Updates.Status
                items      = if ($Data.Updates.Items) { $Data.Updates.Items | ForEach-Object { [PSCustomObject]@{
                    name              = $_.Name
                    id                = $_.Id
                    installedVersion  = $_.InstalledVersion
                    availableVersion  = $_.AvailableVersion
                    source            = $_.Source
                } } } else { @() }
                reason     = $Data.Updates.Reason
                error      = $Data.Updates.Error
                timestamp  = $Data.Updates.Timestamp
                confidence = $Data.Updates.Confidence
                source     = $Data.Updates.Source
            } } else { $null }
            pendingWindowsUpdates = if ($Data.Wu) { [PSCustomObject]@{
                status         = $Data.Wu.Status
                items          = if ($Data.Wu.Items) { $Data.Wu.Items | ForEach-Object { [PSCustomObject]@{
                    title                  = $_.Title
                    kb                     = $_.KB
                    category               = $_.Category
                    severity               = $_.Severity
                    sizeMB                 = $_.SizeMB
                    isHidden               = $_.IsHidden
                    isMandatory            = $_.IsMandatory
                    isUninstallable        = $_.IsUninstallable
                    updateId               = $_.UpdateID
                    lastDeploymentChangeTime = $_.LastDeploymentChangeTime
                } } } else { @() }
                reason         = $Data.Wu.Reason
                error          = $Data.Wu.Error
                timestamp      = $Data.Wu.Timestamp
                confidence     = $Data.Wu.Confidence
                source         = $Data.Wu.Source
                pendingReboot  = $Data.Wu.PendingReboot
                searchCriteria = $Data.Wu.SearchCriteria
                searchResultCode = $Data.Wu.SearchResultCode
            } } else { $null }
        }
        executiveSummary    = [PSCustomObject]@{
            counts = [PSCustomObject]@{
                PASS                    = $Counts.PASS
                FAIL                    = $Counts.FAIL
                ERROR                   = $Counts.ERROR
                UNKNOWN                 = $Counts.UNKNOWN
                NOT_APPLICABLE          = $Counts['NOT APPLICABLE']
                REQUIRES_ELEVATION      = $Counts['REQUIRES ELEVATION']
                NOT_ASSESSED            = $Counts['NOT ASSESSED']
                PATCHED                 = $Counts.PATCHED
                VULNERABLE              = $Counts.VULNERABLE
                NOT_AFFECTED            = $Counts['NOT AFFECTED']
                KEV_NOT_APPLICABLE      = $Counts.KEV_NOT_APPLICABLE
                KEV_UNKNOWN             = $Counts.KEV_UNKNOWN
                PENDING_WINDOWS_UPDATES = $Counts.PendingWindowsUpdates
                AVAILABLE_WINGET_UPDATES = $Counts.AvailableWingetUpdates
                KEV_ERROR               = $Counts.KEVError
            }
            auditComplete = $Data.AuditComplete
            criticalIssues = $CriticalIssues
            overallStatus = if (-not $Data.AuditComplete) { 'AUDIT_INCOMPLETE' } elseif ($CriticalIssues -gt 0) { 'CRITICAL_FINDINGS' } else { 'NO_CRITICAL_FINDINGS' }
            details = @()
        }
        dataSources = @(
            [PSCustomObject]@{ source = 'CISA KEV Catalog'; purpose = 'Known Exploited Vulnerabilities'; retrieved = $auditDate.ToString("o") }
            [PSCustomObject]@{ source = 'MSRC SUG API v2.0'; purpose = 'Vulnerability details, affected products, fixed builds'; retrieved = $auditDate.ToString("o") }
            [PSCustomObject]@{ source = 'Windows Update Agent (COM)'; purpose = 'Pending Windows Updates'; retrieved = if ($Data.Wu -and $Data.Wu.Timestamp) { $Data.Wu.Timestamp } else { $auditDate.ToString("o") } }
            [PSCustomObject]@{ source = 'winget'; purpose = 'Package updates'; retrieved = if ($Data.Updates -and $Data.Updates.Timestamp) { $Data.Updates.Timestamp } else { $auditDate.ToString("o") } }
            [PSCustomObject]@{ source = 'Local WMI/CIM'; purpose = 'System info, security features'; retrieved = $auditDate.ToString("o") }
            [PSCustomObject]@{ source = 'Registry'; purpose = 'Installed applications'; retrieved = $auditDate.ToString("o") }
        )
        limitations = @(
            [PSCustomObject]@{ area = 'CISA KEV'; coverage = $kevCoverageDesc; limitations = "Prioritization window, not comprehensive vulnerability assessment. Legacy CVEs (pre-2009) often absent from MSRC catalog." }
            [PSCustomObject]@{ area = 'Windows Updates'; coverage = 'Applicable updates via Windows Update Agent (read-only scan)'; limitations = 'Does not install updates. Requires admin for complete results on some systems. Policy-restricted sources may limit visibility.' }
            [PSCustomObject]@{ area = 'winget Updates'; coverage = 'winget repository source only'; limitations = 'Does not include Microsoft Store, third-party sources, or non-winget package managers.' }
            [PSCustomObject]@{ area = 'Application Inventory'; coverage = 'Registry (HKLM x64/x86, HKCU), winget, MSIX/AppX (current user)'; limitations = "Other user profiles not assessed. Framework packages filtered. Deduplication by (Id, Scope, Architecture)." }
            [PSCustomObject]@{ area = 'Security Features'; coverage = 'BitLocker, Secure Boot, TPM, Defender, Firewall'; limitations = 'BitLocker requires Pro/Enterprise. TPM/Secure Boot require admin for accurate query. Firewall shows profile state, not per-connection effective policy.' }
            [PSCustomObject]@{ area = 'Application CVEs'; coverage = 'NOT ASSESSED'; limitations = "Requires CPE mapping, version normalization, authoritative feeds (NVD, vendor advisories). Not implemented to avoid false precision." }
        )
        recommendedActions = @()
    }

    # Add remediation actions to JSON
    $jsonActions = @()
    if ($Data.Features) {
        foreach ($f in $Data.Features) {
            if ($f.Status -eq 'FAIL') {
                $jsonActions += [PSCustomObject]@{
                    priority   = 'High'
                    category   = 'FAILED_CHECK'
                    title      = $f.Name
                    description = "$($f.Reason) - Review evidence and remediate per Microsoft guidance."
                    reference  = $null
                }
            }
        }
    }
    if ($Data.KevStatus) {
        foreach ($k in $Data.KevStatus) {
            if ($k.Status -like 'VULNERABLE*') {
                $jsonActions += [PSCustomObject]@{
                    priority   = 'Critical'
                    category   = 'VULNERABLE_KEV'
                    title      = $k.CVE
                    description = "Install KB $($k.KB) (fixed build $($k.FixedBuild)) - Cumulative updates include this fix."
                    reference  = $k.KB
                }
            }
        }
    }
    if ($Data.Wu -and $Data.Wu.Status -eq 'AFFECTED') {
        $wuDesc = if ($Counts.PendingWindowsUpdates -gt 0) {
            'Install pending Windows security/quality updates via Settings > Windows Update (requires admin).'
        } else {
            'Review optional pending driver updates via Settings > Windows Update > Advanced options > Optional updates.'
        }
        $jsonActions += [PSCustomObject]@{
            priority   = if ($Counts.PendingWindowsUpdates -gt 0) { 'High' } else { 'Low' }
            category   = 'PENDING_WU'
            title      = 'Pending Windows Updates'
            description = $wuDesc
            reference  = $null
        }
    }
    if ($Data.Updates -and $Data.Updates.Status -eq 'UpdatesAvailable') {
        foreach ($u in $Data.Updates.Items) {
            $jsonActions += [PSCustomObject]@{
                priority   = 'Medium'
                category   = 'WINGET_UPDATE'
                title      = $u.Name
                description = "Update from $($u.InstalledVersion) to $($u.AvailableVersion) via 'winget upgrade $($u.Id)'"
                reference  = $u.Id
            }
        }
    }
    if ($Data.Wu -and $Data.Wu.PendingReboot) {
        $jsonActions += [PSCustomObject]@{
            priority   = 'High'
            category   = 'REBOOT'
            title      = 'Reboot Required'
            description = "Reboot required to complete Windows Update installation."
            reference  = $null
        }
    }
    $jsonReport.executiveSummary.details = $jsonActions
    $jsonReport.recommendedActions = $jsonActions

    $jsonText = $jsonReport | ConvertTo-Json -Depth 10 -Compress
    return $jsonText
}

function New-AuditReport {
    <#
    .SYNOPSIS
        Generates a comprehensive security audit report.

    .DESCRIPTION
        Orchestrates the audit report generation: collects assessment data,
        computes outcome counts, renders the report in the requested format,
        writes it to disk, and returns the report text.

    .PARAMETER OutputPath
        Path to save the report (default: security-audit-report.md in current directory)

    .PARAMETER LookbackMonths
        KEV lookback window in months, anchored at the audit start date (default: 12).

    .PARAMETER Format
        Output format: 'Markdown' (default) or 'JSON'. JSON follows schema win11-cve-audit-report-v1.

    .OUTPUTS
        String containing the report in the requested format
    #>
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [string]$OutputPath = (Join-Path $PWD "security-audit-report.md"),
        [ValidateRange(0, 120)]
        [int]$LookbackMonths = 12,
        [ValidateSet('Markdown','JSON')]
        [string]$Format = 'Markdown',
        [object]$NvdApiKey,
        [ValidateRange(0, 100)]
        [int]$MaxNvdLookups = 5,
        [ValidateRange(0, 365)]
        [int]$NotApplicableMinAgeDays = 45
    )

    # Collect -> count -> render -> write -> return
    $dataParams = @{
        LookbackMonths          = $LookbackMonths
        MaxNvdLookups           = $MaxNvdLookups
        NotApplicableMinAgeDays = $NotApplicableMinAgeDays
    }
    if ($null -ne $NvdApiKey) { $dataParams.Add('NvdApiKey', $NvdApiKey) }
    $Data = Get-AuditData @dataParams
    $CountResult = Get-AuditCount -Data $Data
    $Counts = $CountResult.Counts
    $CriticalIssues = $CountResult.CriticalIssues

    if ($Format -eq 'JSON') {
        $reportText = Write-AuditReportJson -Data $Data -Counts $Counts -CriticalIssues $CriticalIssues -LookbackMonths $LookbackMonths
    } else {
        $reportText = Write-AuditReportMarkdown -Data $Data -Counts $Counts -CriticalIssues $CriticalIssues -LookbackMonths $LookbackMonths
    }

    # Expose a script-scoped summary so callers (e.g. the entry script) can
    # derive an exit code without parsing the report text. The public return
    # remains the report string, preserving the existing contract.
    $script:LastAuditResult = [PSCustomObject]@{
        AuditComplete       = $Data.AuditComplete
        CriticalIssues      = $CriticalIssues
        ErrorCount          = $Counts.ERROR
        HasCriticalFindings = ($CriticalIssues -gt 0 -or -not $Data.AuditComplete)
    }

    if ($OutputPath -ne '-' -and $OutputPath -ine 'stdout') {
        $reportText | Out-File -FilePath $OutputPath -Encoding UTF8
    }
    return $reportText
}

function Get-LastAuditResult {
    <#
    .SYNOPSIS
        Returns metadata from the most recent New-AuditReport invocation.
    #>
    [CmdletBinding()]
    param()
    return $script:LastAuditResult
}
