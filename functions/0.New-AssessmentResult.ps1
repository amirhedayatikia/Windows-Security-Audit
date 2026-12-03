function New-AssessmentResult {
    <#
    .SYNOPSIS
        Factory function to create standardized assessment result objects.

    .DESCRIPTION
        Creates a consistent result object used across all collectors and checks.
        Ensures uniform structure: CheckId, Name, Status, Severity, Summary, Reason,
        Evidence, Source, Timestamp, Confidence, Items, Error.

    .PARAMETER CheckId
        Unique identifier for the check (e.g., "SEC-TPM-001", "APP-CVE-CHROME").

    .PARAMETER Name
        Human-readable name of the check.

    .PARAMETER Status
        Assessment status: PASS, FAIL, VULNERABLE, PATCHED, NOT AFFECTED, UNKNOWN,
        ERROR, NOT APPLICABLE, NOT ASSESSED, REQUIRES ELEVATION.

    .PARAMETER Severity
        Severity level: Critical, High, Medium, Low, Informational.

    .PARAMETER Summary
        One-line summary of the finding.

    .PARAMETER Reason
        Detailed explanation of why this status was assigned.

    .PARAMETER Evidence
        Array of evidence strings supporting the verdict.

    .PARAMETER Source
        Data source(s) used for the assessment (e.g., "Get-Tpm", "MSRC SUG API v2.0").

    .PARAMETER Confidence
        Confidence level: High, Medium, Low, N/A.

    .PARAMETER Items
        Optional array of detailed item objects (e.g., per-volume BitLocker status).

    .PARAMETER SourceError
        Optional error message if the check failed due to an exception.

    .OUTPUTS
        PSCustomObject with standardized assessment structure.
    #>
    [CmdletBinding()]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory object without modifying system state'
    )]
    param(
        [Parameter(Mandatory=$true)][string]$CheckId,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)]
        [ValidateSet('PASS','FAIL','VULNERABLE','PATCHED','NOT AFFECTED','UNKNOWN','ERROR','NOT APPLICABLE','NOT ASSESSED','REQUIRES ELEVATION')]
        [string]$Status,

        [Parameter(Mandatory=$true)]
        [ValidateSet('Critical','High','Medium','Low','Informational')]
        [string]$Severity,

        [Parameter(Mandatory=$true)][string]$Summary,
        [Parameter(Mandatory=$true)][string]$Reason,
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][string[]]$Evidence,
        [Parameter(Mandatory=$true)][string]$Source,
        [Parameter(Mandatory=$true)]
        [ValidateSet('High','Medium','Low','N/A')]
        [string]$Confidence,

        [Parameter()][object[]]$Items = @(),
        [Parameter()][string]$SourceError = $null
    )

    return [PSCustomObject]@{
        CheckId    = $CheckId
        Name       = $Name
        Status     = $Status
        Severity   = $Severity
        Summary    = $Summary
        Reason     = $Reason
        Evidence   = $Evidence
        Source     = $Source
        Timestamp  = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
        Confidence = $Confidence
        Items      = $Items
        Error      = $SourceError
    }
}

function Merge-AssessmentCounter {
    <#
    .SYNOPSIS
        Merges assessment counters from multiple check arrays into a single counter object.

    .DESCRIPTION
        Counts occurrences of each status across all provided assessment results.
        Returns a hashtable with status names as keys and counts as values.

    .PARAMETER Results
        Array of assessment result objects (from New-AssessmentResult).

    .OUTPUTS
        Hashtable with status counts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, ValueFromPipeline=$true)]
        [object[]]$Results
    )

    begin {
        $counters = @{
            'PASS' = 0
            'FAIL' = 0
            'VULNERABLE' = 0
            'PATCHED' = 0
            'NOT AFFECTED' = 0
            'UNKNOWN' = 0
            'ERROR' = 0
            'NOT APPLICABLE' = 0
            'NOT ASSESSED' = 0
            'REQUIRES ELEVATION' = 0
        }
    }
    process {
        foreach ($r in $Results) {
            if ($r -and $r.Status -and $counters.ContainsKey($r.Status)) {
                $counters[$r.Status]++
            }
        }
    }
    end {
        return $counters
    }
}

function Get-CriticalFindingCount {
    <#
    .SYNOPSIS
        Calculates the total count of critical findings from assessment counters.

    .DESCRIPTION
        Sums FAIL, VULNERABLE, ERROR, UNKNOWN, REQUIRES ELEVATION counts.
        Used for overall assessment determination.

    .PARAMETER Counters
        Hashtable from Merge-AssessmentCounters.

    .OUTPUTS
        Integer count of critical findings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][hashtable]$Counters
    )

    $critical = 0
    $critical += if ($Counters.ContainsKey('FAIL')) { $Counters['FAIL'] } else { 0 }
    $critical += if ($Counters.ContainsKey('VULNERABLE')) { $Counters['VULNERABLE'] } else { 0 }
    $critical += if ($Counters.ContainsKey('ERROR')) { $Counters['ERROR'] } else { 0 }
    $critical += if ($Counters.ContainsKey('UNKNOWN')) { $Counters['UNKNOWN'] } else { 0 }
    $critical += if ($Counters.ContainsKey('REQUIRES ELEVATION')) { $Counters['REQUIRES ELEVATION'] } else { 0 }

    return $critical
}

function Get-AssessmentOverallStatus {
    <#
    .SYNOPSIS
        Determines overall assessment status from counters and completeness flag.

    .DESCRIPTION
        Returns "Audit incomplete", "Critical findings", or "No critical findings"
        based on counters and whether all required checks completed.

    .PARAMETER Counters
        Hashtable from Merge-AssessmentCounters.

    .PARAMETER AuditComplete
        Boolean indicating if all required checks completed successfully.

    .OUTPUTS
        String: "Audit incomplete", "Critical findings", or "No critical findings".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][hashtable]$Counters,
        [Parameter(Mandatory=$true)][bool]$AuditComplete
    )

    if (-not $AuditComplete) {
        return "Audit incomplete"
    }

    $critical = Get-CriticalFindingCount -Counters $Counters
    if ($critical -gt 0) {
        return "Critical findings"
    }

    return "No critical findings"
}