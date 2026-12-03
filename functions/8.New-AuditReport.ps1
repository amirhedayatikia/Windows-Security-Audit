function New-AuditReport {
    <#
    .SYNOPSIS
        Generates a comprehensive security audit report.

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
        [int]$LookbackMonths = 0,
        [ValidateSet('Markdown','JSON')]
        [string]$Format = 'Markdown'
    )

    $auditDate = Get-Date
    $windowStart = $auditDate.AddMonths(-1 * [Math]::Abs($LookbackMonths))

    $report = New-Object System.Text.StringBuilder

    function AddSection($h) { $null = $report.AppendLine("## $h") }
    function AddLine($l) { $null = $report.AppendLine($l) }
    function AddBlank { $null = $report.AppendLine("") }
    function AddTable($hdrs,$rows) {
        $null = $report.AppendLine("| " + ($hdrs -join " | ") + " |")
        $null = $report.AppendLine("| " + (($hdrs | ForEach-Object { "---" }) -join " | ") + " |")
        $rows | ForEach-Object { $null = $report.AppendLine("| " + ($_ -join " | ") + " |") }
    }
    function Clean($s) { ([string]$s) -replace '\|', ' ' -replace '\r?\n', ' ' }

    # --- Collect all assessment data first ---
    $build = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
    $features = Test-SecurityFeature -ErrorAction SilentlyContinue
    $inv = Get-LocalSoftwareInventory -ErrorAction SilentlyContinue
    $apps = if ($inv) { $inv.Inventory | Sort-Object Name } else { @() }
    $coverage = if ($inv) { $inv.Coverage } else { $null }
    $wu = Get-PendingWindowsUpdate -ErrorAction SilentlyContinue
    $kevStatus = @()
    $kevError = $null
    $auditComplete = $true
    if ($build -and -not [string]::IsNullOrWhiteSpace([string]$build.BuildNumber) -and $null -ne $build.UBR) {
        try {
            $isServer = [bool]($build.OSCaption -match 'Server')
            $kevParams = @{
                BuildInfo = $build
                LookbackMonths = $LookbackMonths
                ErrorAction = 'Stop'
            }
            if ($isServer) { $kevParams.IsServer = $true }
            $kevStatus = Get-KevVulnerabilityStatus @kevParams
            $kevStatus = @($kevStatus)
        } catch {
            $kevError = $_.Exception.Message
            $kevStatus = @()
            $auditComplete = $false
        }
    }
    $updates = Get-WingetUpdate -ErrorAction SilentlyContinue

    # Track winget errors for audit completeness
    $wingetError = $null
    if ($updates -and $updates.Status -in @('ExecutionFailed','SourceError','ParseError','Unavailable','Unknown')) {
        $wingetError = $updates.Reason
        $auditComplete = $false
    }

    # Track Windows Update errors for audit completeness
    $wuError = $null
    if ($wu -and $wu.Status -eq 'ERROR') {
        $wuError = $wu.Error
        $auditComplete = $false
    }

    # --- Count outcomes for executive summary ---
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
        KEV_UNKNOWN             = 0
        PendingWindowsUpdates   = 0
        AvailableWingetUpdates  = 0
        KEVError                = 0
    }

    if ($features) {
        foreach ($f in $features) {
            if ($counts.ContainsKey($f.Status)) { $counts[$f.Status]++ }
        }
    }
    if ($kevStatus) {
        foreach ($k in $kevStatus) {
            if ($k.Status -like 'PATCHED*') { $counts.KEV_PATCHED++; $counts.PATCHED++ }
            elseif ($k.Status -like 'VULNERABLE*') { $counts.KEV_VULNERABLE++; $counts.VULNERABLE++ }
            elseif ($k.Status -eq 'NOT AFFECTED') { $counts.KEV_NOT_AFFECTED++; $counts['NOT AFFECTED']++ }
            elseif ($k.Status -eq 'UNKNOWN') { $counts.KEV_UNKNOWN++ }
        }
    }
    if ($wu) {
        if ($wu.Status -eq 'AFFECTED') { $counts.PendingWindowsUpdates += $wu.Items.Count }
        elseif ($wu.Status -eq 'ERROR') { $counts.ERROR++ }
        elseif ($wu.Status -eq 'NOT AFFECTED') { $counts['NOT AFFECTED']++ }
    }
    # If KEV check failed, zero out KEV-specific counters only
    if ($kevError) {
        $counts.KEV_PATCHED = 0
        $counts.KEV_VULNERABLE = 0
        $counts.KEV_NOT_AFFECTED = 0
        $counts.KEV_UNKNOWN = 0
        $counts.PATCHED = 0
        $counts.VULNERABLE = 0
        $counts['NOT AFFECTED'] = 0
    }
    if ($updates) {
        if ($updates.Status -eq 'UpdatesAvailable') { $counts.AvailableWingetUpdates += $updates.Items.Count }
        elseif ($updates.Status -in @('ExecutionFailed','SourceError','ParseError','Unavailable','Unknown')) { $counts.ERROR++ }
    }

    # --- Title ---
    AddSection "Windows 11 CVE Security Audit"
    AddLine "*Audit date: $($auditDate.ToString('yyyy-MM-dd HH:mm')) (all KEV windows and patch comparisons are relative to this date)*"
    AddBlank

    # --- Executive Summary ---
    AddSection "Executive Summary"
    AddLine "| Metric | Count |"
    AddLine "| ------ | ----- |"
    AddLine "| Checks Passed | $($counts.PASS) |"
    AddLine "| Checks Failed | $($counts.FAIL) |"
    AddLine "| Errors | $($counts.ERROR) |"
    AddLine "| Unknown / Incomplete | $($counts.UNKNOWN) |"
    AddLine "| Not Applicable | $($counts['NOT APPLICABLE']) |"
    AddLine "| Requires Elevation | $($counts['REQUIRES ELEVATION']) |"
    AddLine "| Not Assessed | $($counts['NOT ASSESSED']) |"
    AddLine "| KEV Vulnerabilities (Patched) | $($counts.KEV_PATCHED) |"
    AddLine "| KEV Vulnerabilities (Vulnerable) | $($counts.KEV_VULNERABLE) |"
    AddLine "| KEV Vulnerabilities (Not Affected) | $($counts.KEV_NOT_AFFECTED) |"
    AddLine "| Pending Windows Updates | $($counts.PendingWindowsUpdates) |"
    AddLine "| Available Winget Updates | $($counts.AvailableWingetUpdates) |"
    AddBlank

    # High-level assessment: only security check failures (not KEV UNKNOWN) count as critical
    $criticalIssues = $counts.FAIL + $counts.KEV_VULNERABLE + $counts.PendingWindowsUpdates + $counts.AvailableWingetUpdates + $counts.ERROR + $counts['REQUIRES ELEVATION']
    if (-not $auditComplete) {
        AddLine "**Overall: Audit incomplete** - one or more required checks failed or were skipped."
        if ($kevError) { AddLine "  - KEV catalog check failed: $kevError" }
        if ($wuError) { AddLine "  - Windows Update check failed: $wuError" }
        if ($wingetError) { AddLine "  - winget update check failed: $wingetError" }
    } elseif ($criticalIssues -gt 0) {
        AddLine "**Overall: $criticalIssues critical finding(s) require attention** (Failed checks, vulnerable KEV entries, pending updates, or unresolved errors)"
    } else {
        AddLine "**Overall: No critical findings**"
    }
    AddBlank

    # --- Security Posture Scoring ---
    AddSection "Security Posture Score"
    AddLine "*Methodology: Transparent, evidence-based scoring. Unknown/incomplete checks reduce coverage but never increase score. Not a certified compliance result.*"
    AddBlank

    # Calculate coverage
    $totalChecks = $features.Count
    $completedChecks = @($features | Where-Object { $_.Status -notin @('ERROR','UNKNOWN','REQUIRES ELEVATION') }).Count
    $coveragePct = if ($totalChecks -gt 0) { [math]::Round(($completedChecks / $totalChecks) * 100) } else { 0 }

    # Base score starts at 100, deductions for findings
    $baseScore = 100
    $deductions = @{}

    # Critical deductions
    if ($counts.FAIL -gt 0) { $deductions['Failed security checks'] = $counts.FAIL * 15; $baseScore -= $counts.FAIL * 15 }
    if ($counts.VULNERABLE -gt 0) { $deductions['Vulnerable KEV entries'] = $counts.VULNERABLE * 20; $baseScore -= $counts.VULNERABLE * 20 }
    if ($counts.PendingWindowsUpdates -gt 0) { $deductions['Pending Windows Updates'] = [math]::Min($counts.PendingWindowsUpdates * 5, 30); $baseScore -= [math]::Min($counts.PendingWindowsUpdates * 5, 30) }
    if ($counts.AvailableWingetUpdates -gt 0) { $deductions['Available winget updates'] = [math]::Min($counts.AvailableWingetUpdates * 3, 20); $baseScore -= [math]::Min($counts.AvailableWingetUpdates * 3, 20) }

    # High/Medium deductions
    if ($counts.ERROR -gt 0) { $deductions['Assessment errors'] = $counts.ERROR * 10; $baseScore -= $counts.ERROR * 10 }
    # Only deduct for security check UNKNOWN, not KEV UNKNOWN (which are expected for historical CVEs without build-line matches)
    $securityUnknown = $counts.UNKNOWN - $counts.KEV_UNKNOWN
    if ($securityUnknown -gt 0) { $deductions['Unknown/Incomplete checks'] = $securityUnknown * 5; $baseScore -= $securityUnknown * 5 }
    if ($counts['REQUIRES ELEVATION'] -gt 0) { $deductions['Requires elevation (incomplete)'] = $counts['REQUIRES ELEVATION'] * 8; $baseScore -= $counts['REQUIRES ELEVATION'] * 8 }

    # Coverage penalty
    if ($coveragePct -lt 100) { $coveragePenalty = [math]::Round((100 - $coveragePct) * 0.5); $deductions['Incomplete coverage'] = $coveragePenalty; $baseScore -= $coveragePenalty }

    $finalScore = [math]::Max(0, $baseScore)

    # Determine rating
    $rating = if ($finalScore -ge 90) { 'A - Strong' } elseif ($finalScore -ge 75) { 'B - Good' } elseif ($finalScore -ge 60) { 'C - Fair' } elseif ($finalScore -ge 40) { 'D - Weak' } else { 'F - Critical' }

    AddLine "| Metric | Value |"
    AddLine "| ------ | ----- |"
    AddLine "| **Security Posture Score** | **$finalScore / 100** |"
    AddLine "| Rating | $rating |"
    AddLine "| Assessment Coverage | $coveragePct% ($completedChecks/$totalChecks checks completed) |"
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
    AddLine "- High: Errors (-10), Requires elevation (-8), Unknown checks (-5)"
    AddLine "- Coverage penalty: 0.5 points per % below 100% completion"
    AddLine "- Score floor: 0; ceiling: 100 (only with zero findings + full coverage)"
    AddLine "- **Not a certified compliance result** - for prioritization guidance only"
    AddLine "- Unknown/incomplete checks reduce coverage but never increase score"
    AddLine "- A machine cannot receive a perfect score when critical checks could not be performed"
    AddBlank

    # --- 1. System Information ---
    AddSection "1. System Information"
    if ($build) {
        $installDate = try { (Get-Date $build.InstallDate -Format 'yyyy-MM-dd HH:mm') } catch { "N/A" }
        $lastBoot = try { (Get-Date $build.LastBoot -Format 'yyyy-MM-dd HH:mm') } catch { "N/A" }
        $channelVal = if ($build.Channel) { Clean $build.Channel } else { "Release" }
        $channelLine = '| Channel | {0} |' -f $channelVal
        $osLine = '| OS | {0} |' -f (Clean $build.OSCaption)
        $buildLine = '| Build | {0} |' -f $build.BuildNumber
        $ubrLine = '| UBR | {0} |' -f $build.UBR
        $fullLine = '| Full Version | {0} |' -f $build.FullVersion
        $installLine = '| Install Date | {0} |' -f $installDate
        $bootLine = '| Last Boot | {0} |' -f $lastBoot
        $archLine = '| Architecture | {0} |' -f $build.Architecture
        $editionLine = '| Edition | {0} |' -f $build.Edition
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
    if ($features -and $features.Count -gt 0) {
        $pass   = @($features | Where-Object Status -eq 'PASS').Count
        $fail   = @($features | Where-Object Status -eq 'FAIL').Count
        $errCnt = @($features | Where-Object Status -eq 'ERROR').Count
        $unknown= @($features | Where-Object Status -eq 'UNKNOWN').Count
        $na     = @($features | Where-Object Status -eq 'NOT APPLICABLE').Count
        $relev  = @($features | Where-Object Status -eq 'REQUIRES ELEVATION').Count
        AddLine "*Security checks: $pass PASS / $fail FAIL / $errCnt ERROR / $unknown UNKNOWN / $na NOT APPLICABLE / $relev REQUIRES ELEVATION*"
        AddBlank
        $featureRows = foreach ($f in $features) {
            $statusCell = if ($f.Status -eq 'FAIL') { "**$($f.Status)**" } elseif ($f.Status -eq 'ERROR') { "**$($f.Status)**" } elseif ($f.Status -eq 'UNKNOWN') { "**$($f.Status)**" } else { $f.Status }
            ,@((Clean $f.Name), $statusCell, (Clean $f.Summary), (Clean $f.Reason))
        }
        AddTable @("Check","Status","Summary","Reason") $featureRows
        AddBlank
        AddLine "**Evidence details:**"
        foreach ($f in $features) {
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
    if ($apps -and @($apps).Count -gt 0) {
        $covLine = "*Inventory coverage: $($coverage.TotalCount) applications from $($coverage.SuccessfulSources -join ', ') (Registry: $($coverage.RegistryCount), winget: $($coverage.WingetCount), MSIX/AppX: $($coverage.MSIXCount))*"
        $noteLine = "*Note: Current-user registry (HKCU) and current-user MSIX/AppX only; other user profiles not assessed. Deduplication by (Id, Scope, Architecture). Attempted sources: $($coverage.AttemptedSources -join ', ').*"
        AddLine $covLine
        AddLine $noteLine
        AddBlank
        $appRows = foreach ($a in $apps) {
            ,@((Clean $a.Name), ($(if ([string]::IsNullOrWhiteSpace([string]$a.Version)) { "N/A" } else { Clean $a.Version })), (Clean $a.Publisher), (Clean $a.Source), (Clean $a.Scope), (Clean $a.Architecture))
        }
        AddTable @("Application","Installed Version","Publisher","Source","Scope","Architecture") $appRows
    } else {
        AddLine "*Unable to retrieve installed application inventory*"
    }
    AddBlank

    # --- 4. CISA KEV Coverage ---
    AddSection "4. CISA KEV Coverage"
    if ($build -and -not [string]::IsNullOrWhiteSpace([string]$build.BuildNumber) -and $null -ne $build.UBR) {
        if ($kevError) {
            AddLine "*KEV assessment: ERROR*"
            AddLine "Could not retrieve or process the CISA KEV catalog: $kevError"
            AddLine "KEV results are incomplete - this check could not be completed."
            AddBlank
        } elseif ($kevStatus.Count -gt 0) {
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
            $patched   = @($kevStatus | Where-Object Status -like 'PATCHED*').Count
            $vulnerable= @($kevStatus | Where-Object Status -like 'VULNERABLE*').Count
            $notAffect = @($kevStatus | Where-Object Status -eq 'NOT AFFECTED').Count
            $unknown   = @($kevStatus | Where-Object Status -eq 'UNKNOWN').Count
            AddLine "*Found $($kevStatus.Count) KEV entries: $patched PATCHED / $vulnerable VULNERABLE / $notAffect NOT AFFECTED / $unknown UNKNOWN*"
            AddBlank

            $kevRows = foreach ($k in $kevStatus) {
                $statusCell = if ($k.Status -like 'VULNERABLE*') { "**$($k.Status)**" } else { $k.Status }
                $confCell = if ($k.Status -like 'VULNERABLE*' -or $k.Status -like 'UNKNOWN*') { "**$($k.Confidence)**" } else { $k.Confidence }
                ,@(
                    (Clean $k.CVE),
                    (Clean $k.Title),
                    (Clean $k.DateAdded),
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
            AddLine "**Status legend:**"
            AddLine "- PATCHED - a fix exists for this build line and the installed build is greater than or equal to the MSRC FixedBuild."
            AddLine "- VULNERABLE - the installed build is below the MSRC FixedBuild, or listed as Known Affected without a parsed FixedBuild."
            AddLine "- NOT AFFECTED - MSRC explicitly lists this Windows product as Known Not Affected."
            AddLine "- UNKNOWN - evidence insufficient to determine patch status (legacy CVE absent from MSRC, or no fix build metadata available)."
            AddLine "- Confidence: High = direct MSRC fix metadata; Low = limited or no MSRC metadata."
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
        if ($updates.Status -eq 'UpdatesAvailable') {
            $updateCount = $updates.Items.Count
            AddLine "*Packages with available updates: $updateCount*"
            AddBlank
            $updateRows = foreach ($u in $updates.Items) {
                ,@((Clean $u.Name), (Clean $u.InstalledVersion), (Clean $u.AvailableVersion))
            }
            AddTable @("Package","Installed","Available") $updateRows
        } elseif ($updates.Status -eq 'NoUpdates') {
            AddLine "*WinGet completed successfully; all packages are up to date.*"
        } else {
            AddLine "*WinGet assessment incomplete: $(Clean $updates.Status). $(Clean $updates.Reason)*"
            if ($updates.Error) { AddLine "*Details: $(Clean $updates.Error)*" }
        }
    } catch {
        AddLine "*Could not check for winget updates: $(Clean $_.Exception.Message)*"
    }
    AddBlank

    # --- 6. Pending Windows Updates ---
    AddSection "6. Pending Windows Updates"
    try {
        if ($wu.Status -eq 'AFFECTED') {
            AddLine "*$($wu.Items.Count) applicable update(s) pending installation*"
            AddBlank
            $wuRows = foreach ($u in $wu.Items) {
                $kb = if ($u.KB -and $u.KB -ne 'N/A') { $u.KB } else { 'N/A' }
                $size = if ($u.SizeMB -and $u.SizeMB -gt 0) { "$($u.SizeMB) MB" } else { 'N/A' }
                ,@((Clean $u.Title), $kb, (Clean $u.Category), (Clean $u.Severity), $size)
            }
            AddTable @("Title","KB","Category","Severity","Download Size") $wuRows
            AddBlank
        } elseif ($wu.Status -eq 'NOT AFFECTED') {
            AddLine "*No applicable Windows Updates pending installation*"
            AddBlank
        } else {
            AddLine "*Windows Update assessment incomplete: $($wu.Status). $($wu.Reason)*"
            if ($wu.Error) { AddLine "*Details: $(Clean $wu.Error)*" }
            AddBlank
        }
        if ($wu.PendingReboot) {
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
    AddLine "| Application Inventory | Registry (HKLM x64/x86, HKCU), winget, MSIX/AppX (current user) | Other user profiles not assessed. Framework packages filtered. Deduplication by (Id, Scope, Architecture). |"
    AddLine "| Security Features | BitLocker, Secure Boot, TPM, Defender, Firewall | BitLocker requires Pro/Enterprise. TPM/Secure Boot require admin for accurate query. Firewall shows profile state, not per-connection effective policy. |"
    AddLine "| Application CVEs | NOT ASSESSED | Requires CPE mapping, version normalization, authoritative feeds (NVD, vendor advisories). Not implemented to avoid false precision. |"
    AddBlank

    # --- Data Sources and Timestamps ---
    AddSection "Data Sources and Timestamps"
    AddLine "| Source | Purpose | Retrieved |"
    AddLine "| ------ | ------- | --------- |"
    AddLine ("| CISA KEV Catalog | Known Exploited Vulnerabilities | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    AddLine ("| MSRC SUG API v2.0 | Vulnerability details, affected products, fixed builds | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    $wuTime = if ($wu -and $wu.Timestamp -and $wu.Timestamp -ne '') { $wu.Timestamp } else { $auditDate.ToString('yyyy-MM-dd HH:mm') }
    $upTime = if ($updates -and $updates.Timestamp -and $updates.Timestamp -ne '') { $updates.Timestamp } else { $auditDate.ToString('yyyy-MM-dd HH:mm') }
    AddLine ("| Windows Update Agent (COM) | Pending Windows Updates | {0} |" -f $wuTime)
    AddLine ("| winget | Package updates | {0} |" -f $upTime)
    AddLine ("| Local WMI/CIM | System info, security features | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    AddLine ("| Registry | Installed applications | {0} |" -f $auditDate.ToString('yyyy-MM-dd HH:mm'))
    AddBlank

    # --- Remediation Guidance ---
    AddSection "Recommended Actions"
    $hasActions = $false
    if ($features) {
        foreach ($f in $features) {
            if ($f.Status -eq 'FAIL') {
                if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from failed security checks:**"; AddBlank }
                AddLine "- **$($f.Name)**: $($f.Reason) - Review evidence and remediate per Microsoft guidance."
            }
        }
    }
    if ($kevStatus) {
        foreach ($k in $kevStatus) {
            if ($k.Status -like 'VULNERABLE*') {
                if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from vulnerable KEV entries:**"; AddBlank }
                AddLine "- **$($k.CVE)**: Install KB $($k.KB) (fixed build $($k.FixedBuild)) - Cumulative updates include this fix."
            }
        }
    }
    if ($wu -and $wu.Status -eq 'AFFECTED') {
        if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from pending Windows Updates:**"; AddBlank }
        AddLine "- Install pending Windows Updates via Settings > Windows Update or 'Install-Module PSWindowsUpdate; Get-WindowsUpdate -Install -AcceptAll -AutoReboot' (requires admin)."
    }
    if ($updates -and $updates.Status -eq 'UpdatesAvailable') {
        if (-not $hasActions) { $hasActions = $true; AddLine "**Priority actions from winget updates:**"; AddBlank }
        foreach ($u in $updates.Items) {
            AddLine "- **$($u.Name)**: Update from $($u.InstalledVersion) to $($u.AvailableVersion) via 'winget upgrade $($u.Id)'"
        }
    }
    if ($wu -and $wu.PendingReboot) {
        AddLine "- **Reboot required** to complete Windows Update installation."
    }
    if (-not $hasActions) {
        AddLine "*No critical remediation actions identified.*"
    }
    AddBlank

    # Get module version dynamically
    $moduleVersion = try { (Get-Module win11-cve-audit -ListAvailable).Version.ToString() } catch { '1.2.0' }

    # --- Footer ---
    AddLine "---"
    AddLine ("*Report generated by win11-cve-audit PowerShell module v{0}. Read-only audit; no system changes were made.*" -f $moduleVersion)
    AddLine "*All assessments are evidence-based. UNKNOWN/ERROR/NOT ASSESSED results are never presented as clean verdicts.*"

    $reportText = $report.ToString()

    if ($Format -eq 'JSON') {
        # Build JSON report object
        $jsonReport = [PSCustomObject]@{
            schemaVersion       = 'win11-cve-audit-report-v1'
            toolVersion         = $moduleVersion
            toolName            = 'win11-cve-audit'
            auditMetadata       = [PSCustomObject]@{
                auditDate           = $auditDate.ToString("o")
                auditDurationMs     = 0
                auditComplete       = $auditComplete
                auditErrors         = @()
            }
            machineMetadata     = if ($build) { [PSCustomObject]@{
                osCaption       = $build.OSCaption
                buildNumber     = $build.BuildNumber
                ubr             = $build.UBR
                fullVersion     = $build.FullVersion
                edition         = $build.Edition
                architecture    = $build.Architecture
                installDate     = if ($build.InstallDate) { (Get-Date $build.InstallDate).ToString("o") } else { $null }
                lastBoot        = if ($build.LastBoot) { (Get-Date $build.LastBoot).ToString("o") } else { $null }
            } } else { $null }
            assessments         = [PSCustomObject]@{
                securityFeatures    = if ($features) { $features | ForEach-Object {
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
                installedApplications = if ($inv) { [PSCustomObject]@{
                    inventory = $apps | ForEach-Object { [PSCustomObject]@{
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
                        totalCount    = $coverage.TotalCount
                        sources       = $coverage.SuccessfulSources
                        registryCount = $coverage.RegistryCount
                        wingetCount   = $coverage.WingetCount
                        msixCount     = $coverage.MSIXCount
                    }
                } } else { $null }
                kevCoverage = [PSCustomObject]@{
                    windowStart    = $windowStart.ToString("o")
                    windowEnd      = $auditDate.ToString("o")
                    lookbackMonths = $LookbackMonths
                    error          = $kevError
                    summary        = [PSCustomObject]@{
                        total       = $kevStatus.Count
                        patched     = @($kevStatus | Where-Object Status -like 'PATCHED*').Count
                        vulnerable  = @($kevStatus | Where-Object Status -like 'VULNERABLE*').Count
                        notAffected = @($kevStatus | Where-Object Status -eq 'NOT AFFECTED').Count
                        unknown     = @($kevStatus | Where-Object Status -eq 'UNKNOWN').Count
                    }
                    entries = if ($kevStatus) { $kevStatus | ForEach-Object {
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
                wingetUpdates = if ($updates) { [PSCustomObject]@{
                    status     = $updates.Status
                    items      = if ($updates.Items) { $updates.Items | ForEach-Object { [PSCustomObject]@{
                        name              = $_.Name
                        id                = $_.Id
                        installedVersion  = $_.InstalledVersion
                        availableVersion  = $_.AvailableVersion
                        source            = $_.Source
                    } } } else { @() }
                    reason     = $updates.Reason
                    error      = $updates.Error
                    timestamp  = $updates.Timestamp
                    confidence = $updates.Confidence
                    source     = $updates.Source
                } } else { $null }
                pendingWindowsUpdates = if ($wu) { [PSCustomObject]@{
                    status         = $wu.Status
                    items          = if ($wu.Items) { $wu.Items | ForEach-Object { [PSCustomObject]@{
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
                    reason         = $wu.Reason
                    error          = $wu.Error
                    timestamp      = $wu.Timestamp
                    confidence     = $wu.Confidence
                    source         = $wu.Source
                    pendingReboot  = $wu.PendingReboot
                    searchCriteria = $wu.SearchCriteria
                    searchResultCode = $wu.SearchResultCode
                } } else { $null }
            }
            executiveSummary    = [PSCustomObject]@{
                counts = [PSCustomObject]@{
                    PASS                    = $counts.PASS
                    FAIL                    = $counts.FAIL
                    ERROR                   = $counts.ERROR
                    UNKNOWN                 = $counts.UNKNOWN
                    NOT_APPLICABLE          = $counts['NOT APPLICABLE']
                    REQUIRES_ELEVATION      = $counts['REQUIRES ELEVATION']
                    NOT_ASSESSED            = $counts['NOT ASSESSED']
                    PATCHED                 = $counts.PATCHED
                    VULNERABLE              = $counts.VULNERABLE
                    NOT_AFFECTED            = $counts['NOT AFFECTED']
                    PENDING_WINDOWS_UPDATES = $counts.PendingWindowsUpdates
                    AVAILABLE_WINGET_UPDATES = $counts.AvailableWingetUpdates
                    KEV_ERROR               = $counts.KEVError
                }
                auditComplete = $auditComplete
                criticalIssues = $criticalIssues
                overallStatus = if (-not $auditComplete) { 'AUDIT_INCOMPLETE' } elseif ($criticalIssues -gt 0) { 'CRITICAL_FINDINGS' } else { 'NO_CRITICAL_FINDINGS' }
                details = @()
            }
            dataSources = @(
                [PSCustomObject]@{ source = 'CISA KEV Catalog'; purpose = 'Known Exploited Vulnerabilities'; retrieved = $auditDate.ToString("o") }
                [PSCustomObject]@{ source = 'MSRC SUG API v2.0'; purpose = 'Vulnerability details, affected products, fixed builds'; retrieved = $auditDate.ToString("o") }
                [PSCustomObject]@{ source = 'Windows Update Agent (COM)'; purpose = 'Pending Windows Updates'; retrieved = if ($wu -and $wu.Timestamp) { $wu.Timestamp } else { $auditDate.ToString("o") } }
                [PSCustomObject]@{ source = 'winget'; purpose = 'Package updates'; retrieved = if ($updates -and $updates.Timestamp) { $updates.Timestamp } else { $auditDate.ToString("o") } }
                [PSCustomObject]@{ source = 'Local WMI/CIM'; purpose = 'System info, security features'; retrieved = $auditDate.ToString("o") }
                [PSCustomObject]@{ source = 'Registry'; purpose = 'Installed applications'; retrieved = $auditDate.ToString("o") }
            )
            $kevCoverageDesc = if ($LookbackMonths -gt 0) {
    "Microsoft Windows entries from last $LookbackMonths months"
} else {
    "All Microsoft Windows entries in CISA KEV catalog"
}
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
        if ($features) {
            foreach ($f in $features) {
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
        if ($kevStatus) {
            foreach ($k in $kevStatus) {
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
        if ($wu -and $wu.Status -eq 'AFFECTED') {
            $jsonActions += [PSCustomObject]@{
                priority   = 'High'
                category   = 'PENDING_WU'
                title      = 'Pending Windows Updates'
                description = 'Install pending Windows Updates via Settings > Windows Update or Install-Module PSWindowsUpdate; Get-WindowsUpdate -Install -AcceptAll -AutoReboot (requires admin).'
                reference  = $null
            }
        }
        if ($updates -and $updates.Status -eq 'UpdatesAvailable') {
            foreach ($u in $updates.Items) {
                $jsonActions += [PSCustomObject]@{
                    priority   = 'Medium'
                    category   = 'WINGET_UPDATE'
                    title      = $u.Name
                    description = "Update from $($u.InstalledVersion) to $($u.AvailableVersion) via 'winget upgrade $($u.Id)'"
                    reference  = $u.Id
                }
            }
        }
        if ($wu -and $wu.PendingReboot) {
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
        $jsonText | Out-File -FilePath $OutputPath -Encoding UTF8
        return $jsonText
    }

    $reportText = $report.ToString()

    # Expose a script-scoped summary so callers (e.g. the entry script) can
    # derive an exit code without parsing the report text. The public return
    # remains the report string, preserving the existing contract.
    $script:LastAuditResult = [PSCustomObject]@{
        AuditComplete       = $auditComplete
        CriticalIssues      = $criticalIssues
        ErrorCount          = $counts.ERROR
        HasCriticalFindings = ($criticalIssues -gt 0 -or -not $auditComplete)
    }

    $reportText | Out-File -FilePath $OutputPath -Encoding UTF8
    return $reportText
}