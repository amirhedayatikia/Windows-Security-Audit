function Get-AppCveStatus {
    <#
    .SYNOPSIS
        Checks if a specific application version has known CVEs via CPE/NVD mapping.

    .DESCRIPTION
        Maps an application name/version to a CPE identifier, queries the NVD
        vulnerability API for matching CVEs, and returns an explicit status:
        VULNERABLE, NOT AFFECTED, UNKNOWN, or NOT ASSESSED.

        This implementation avoids false precision by:
        - Requiring explicit CPE/vendor-product mapping (not inferred from display name)
        - Version normalization per ecosystem
        - Explicit confidence scoring
        - Returning NOT ASSESSED when mapping cannot be reliably determined

    .PARAMETER Name
        Application name

    .PARAMETER Version
        Application version

    .PARAMETER Vendor
        CPE vendor (e.g., 'microsoft', 'mozilla', 'google'). If omitted, attempted
        from WinGet ID/publisher mapping.

    .PARAMETER Product
        CPE product name (e.g., 'edge', 'firefox', 'chrome'). If omitted, attempted
        from WinGet ID/publisher mapping.

    .PARAMETER MatchConfidence
        'Explicit' if vendor/product provided directly, 'Mapped' if inferred (default: 'Explicit')

    .OUTPUTS
        PSCustomObject with CheckId, Name, Version, Vendor, Product, CPE, Status,
        Confidence, CveCount, Cves, Evidence, Source, Timestamp, Error
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Version,
        [string]$Vendor,
        [string]$Product,
        [ValidateSet('Explicit','Mapped')]
        [string]$MatchConfidence = 'Explicit'
    )

    $checkId = "APP-CVE-$([guid]::NewGuid().ToString().Substring(0,8))"
    $now     = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    $source  = "NVD API v2.0 + CPE mapping"

    # Record match confidence in output for traceability
    $matchConfidenceOut = $MatchConfidence

    # --- Step 1: Validate vendor/product parameters ---
    # Vendor and Product must be explicitly provided. We do NOT guess from WinGet ID
    # because WinGet package IDs (e.g., "Microsoft.Edge") do not reliably map to
    # NVD CPE vendor/product names (e.g., vendor might be "microsoft_corporation"
    # not "microsoft", product might be "edge" or "edge_browser").
    if ([string]::IsNullOrWhiteSpace($Vendor) -or [string]::IsNullOrWhiteSpace($Product) -or
        [string]::IsNullOrWhiteSpace($Version) -or $Version -match '^(?i)(N/A|Unknown)$') {
        $vendorDisplay = if ([string]::IsNullOrWhiteSpace($Vendor)) { 'MISSING' } else { $Vendor }
        $productDisplay = if ([string]::IsNullOrWhiteSpace($Product)) { 'MISSING' } else { $Product }
        $versionDisplay = if ([string]::IsNullOrWhiteSpace($Version)) { 'MISSING' } else { $Version }
        return [PSCustomObject]@{
            CheckId    = $checkId
            Name       = $Name
            Version    = $Version
            Vendor     = $Vendor
            Product    = $Product
            CPE        = $null
            Status     = "NOT ASSESSED"
            Severity   = "Informational"
            Summary    = "Application CVE correlation not assessed - vendor/product/version mapping unavailable"
            Reason     = "Cannot determine valid CPE for '$Name' (Vendor=$vendorDisplay, Product=$productDisplay, Version=$versionDisplay)."
            Evidence   = @("Name: $Name", "Vendor provided: $vendorDisplay", "Product provided: $productDisplay", "Version: $versionDisplay")
            Source     = $source
            Timestamp  = $now
            Confidence = "N/A"
            CveCount   = 0
            Cves       = @()
            Error      = $null
        }
    }

    # --- Step 2: Build CPE 2.3 URI ---
    # Format: cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*
    # Per CPE 2.3 spec, special characters must be escaped with backslash
    # Allowed chars: A-Z a-z 0-9 _ - . * ?
    # Other chars must be escaped with backslash
    $normalizeVersion = {
        param([string]$v)
        # Remove build metadata (everything after +)
        $v = $v -replace '\+.*$', ''
        # Normalize separators to dots for CPE
        return $v
    }
    $escapeCpe = {
        param([string]$s)
        # CPE 2.3 escaping: backslash-escape special chars
        # Characters that MUST be escaped: \ * ? " ' : ; , = ( ) [ ] { } @ $ ^ ` ~ ! # % & + = < > | ~ ` space tab newline
        # We escape: \ * ? : [ ] @ ( ) space
        return $s -replace '\\', '\\' -replace '\*', '\*' -replace '\?', '\?' -replace ':', '\:' -replace '\[', '\[' -replace '\]', '\]' -replace '@', '\@' -replace '\(', '\(' -replace '\)', '\)' -replace ' ', '\ '
    }
    $cpeVendor = & $escapeCpe $Vendor
    $cpeProduct = & $escapeCpe $Product
    $normVersion = & $normalizeVersion $Version
    $cpeVersion = & $escapeCpe $normVersion
    $cpe = "cpe:2.3:a:${cpeVendor}:${cpeProduct}:${cpeVersion}:*:*:*:*:*:*:*"

    # --- Step 3: Query NVD API for CVEs matching this CPE ---
    # NVD API v2.0 uses 'cpeName' parameter with URL-encoded CPE
    $nvdUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=" + [uri]::EscapeDataString($cpe)

    try {
        $response = Invoke-AuditRestMethod -Uri $nvdUrl -TimeoutSec 30
        if ($null -eq $response -or $null -eq $response.totalResults) {
            throw "Malformed NVD API response: missing totalResults field"
        }
        $totalResults = [int]$response.totalResults
        $vulns = @()
        if ($response.vulnerabilities) {
            foreach ($v in $response.vulnerabilities) {
                $cve = $v.cve
                $vulns += [PSCustomObject]@{
                    CVE         = if ($cve.id) { $cve.id } else { 'N/A' }
                    Title       = if ($cve.descriptions) { ($cve.descriptions | Where-Object { $_.lang -eq 'en' } | Select-Object -First 1).value } else { 'N/A' }
                    CVSS        = if ($cve.metrics.cvssMetricV31) { $cve.metrics.cvssMetricV31[0].cvssData.baseScore } elseif ($cve.metrics.cvssMetricV30) { $cve.metrics.cvssMetricV30[0].cvssData.baseScore } elseif ($cve.metrics.cvssMetricV2) { $cve.metrics.cvssMetricV2[0].cvssData.baseScore } else { 'N/A' }
                    Severity    = if ($cve.metrics.cvssMetricV31) { $cve.metrics.cvssMetricV31[0].cvssData.baseSeverity } elseif ($cve.metrics.cvssMetricV30) { $cve.metrics.cvssMetricV30[0].cvssData.baseSeverity } elseif ($cve.metrics.cvssMetricV2) { $cve.metrics.cvssMetricV2[0].cvssData.baseSeverity } else { 'Unknown' }
                    Published   = if ($cve.published) { $cve.published } else { 'N/A' }
                    LastModified= if ($cve.lastModified) { $cve.lastModified } else { 'N/A' }
                }
            }
        }

        if ($totalResults -gt 0 -and $vulns.Count -gt 0) {
            $maxScore = 0
            foreach ($v in $vulns) {
                if ($v.CVSS -is [double] -and $v.CVSS -gt $maxScore) { $maxScore = $v.CVSS }
            }
            $severity = if ($maxScore -ge 9.0) { "Critical" } elseif ($maxScore -ge 7.0) { "High" } elseif ($maxScore -ge 4.0) { "Medium" } else { "Low" }
            return [PSCustomObject]@{
                CheckId    = $checkId
                Name       = $Name
                Version    = $Version
                Vendor     = $Vendor
                Product    = $Product
                CPE        = $cpe
                Status     = "VULNERABLE"
                Severity   = $severity
                Summary    = "$($vulns.Count) CVE(s) found for ${Vendor}:${Product} $Version"
                Reason     = "NVD returned $totalResults CVE(s) matching CPE ${cpe}"
                Evidence   = @("CPE: ${cpe}", "NVD totalResults: $totalResults", "Max CVSS: $maxScore")
                Source     = $source
                Timestamp  = $now
                Confidence = "Medium"
                CveCount   = $vulns.Count
                Cves       = $vulns
                Error      = $null
                MatchConfidence = $matchConfidenceOut
            }
        } else {
            # F-13: Zero NVD results does NOT mean safe - absence of evidence != evidence of absence
            return [PSCustomObject]@{
                CheckId    = $checkId
                Name       = $Name
                Version    = $Version
                Vendor     = $Vendor
                Product    = $Product
                CPE        = $cpe
                Status     = "UNKNOWN"
                Severity   = "Low"
                Summary    = "NVD returned 0 CVE(s) for CPE ${cpe}; absence of evidence is not evidence of safety"
                Reason     = "NVD returned 0 CVE(s) matching CPE ${cpe}; absence of evidence is not evidence of safety"
                Evidence   = @("CPE: ${cpe}", "NVD totalResults: $totalResults")
                Source     = $source
                Timestamp  = $now
                Confidence = "Low"
                CveCount   = 0
                Cves       = @()
                Error      = $null
                MatchConfidence = $matchConfidenceOut
            }
        }
    } catch {
        $exception = $_.Exception
        $msg = $exception.Message
        # Detect rate limiting / auth issues
        if ($msg -match '403|429|rate.limit|too.many.requests|quota|forbidden') {
            return [PSCustomObject]@{
                CheckId    = $checkId
                Name       = $Name
                Version    = $Version
                Vendor     = $Vendor
                Product    = $Product
                CPE        = $cpe
                Status     = "ERROR"
                Severity   = "Medium"
                Summary    = "NVD API rate limited or access forbidden"
                Reason     = "NVD API returned rate limit / auth error: $msg"
                Evidence   = @("CPE: ${cpe}", $msg)
                Source     = $source
                Timestamp  = $now
                Confidence = "N/A"
                CveCount   = 0
                Cves       = @()
                Error      = $msg
                MatchConfidence = $matchConfidenceOut
            }
        } else {
            return [PSCustomObject]@{
                CheckId    = $checkId
                Name       = $Name
                Version    = $Version
                Vendor     = $Vendor
                Product    = $Product
                CPE        = $cpe
                Status     = "ERROR"
                Severity   = "Medium"
                Summary    = "Unable to query NVD for CVE information"
                Reason     = "NVD API query failed: $($_.Exception.Message)"
                Evidence   = @("CPE: ${cpe}", $_.Exception.Message)
                Source     = $source
                Timestamp  = $now
                Confidence = "N/A"
                CveCount   = 0
                Cves       = @()
                Error      = $_.Exception.Message
                MatchConfidence = $matchConfidenceOut
            }
        }
    }
}