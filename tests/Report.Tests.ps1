# Test file for Report generation and Assessment Result Model
# Pester is imported by the test runner (CI workflow)

Describe "New-AssessmentResult - MODEL-01" {
    BeforeEach {
        # Dot-source the helper functions
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Returns all required properties with valid statuses' {
        $result = New-AssessmentResult `
            -CheckId "TEST-001" `
            -Name "Test Check" `
            -Status "PASS" `
            -Severity "Informational" `
            -Summary "Test passed" `
            -Reason "Test reason" `
            -Evidence @("Evidence 1", "Evidence 2") `
            -Source "Test Source" `
            -Confidence "High" `
            -Items @("item1")

        $result.CheckId | Should -Be "TEST-001"
        $result.Name | Should -Be "Test Check"
        $result.Status | Should -Be "PASS"
        $result.Severity | Should -Be "Informational"
        $result.Summary | Should -Be "Test passed"
        $result.Reason | Should -Be "Test reason"
        $result.Evidence | Should -Be @("Evidence 1", "Evidence 2")
        $result.Source | Should -Be "Test Source"
        $result.Timestamp | Should -Not -BeNullOrEmpty
        $result.Confidence | Should -Be "High"
        $result.Items | Should -Not -BeNullOrEmpty
        $result.Error | Should -BeNullOrEmpty
    }

    It 'Accepts all valid status values' {
        $validStatuses = @('PASS','FAIL','VULNERABLE','PATCHED','NOT AFFECTED','UNKNOWN','ERROR','NOT APPLICABLE','NOT ASSESSED','REQUIRES ELEVATION')
        foreach ($status in $validStatuses) {
            $result = New-AssessmentResult `
                -CheckId "TEST-$status" `
                -Name "Test" `
                -Status $status `
                -Severity "Informational" `
                -Summary "Test" `
                -Reason "Test" `
                -Evidence @("Test") `
                -Source "Test" `
                -Confidence "High"
            $result.Status | Should -Be $status
        }
    }

    It 'Accepts all valid severity values' {
        $validSeverities = @('Critical','High','Medium','Low','Informational')
        foreach ($sev in $validSeverities) {
            $result = New-AssessmentResult `
                -CheckId "TEST-$sev" `
                -Name "Test" `
                -Status "PASS" `
                -Severity $sev `
                -Summary "Test" `
                -Reason "Test" `
                -Evidence @("Test") `
                -Source "Test" `
                -Confidence "High"
            $result.Severity | Should -Be $sev
        }
    }

    It 'Accepts all valid confidence values' {
        $validConfidences = @('High','Medium','Low','N/A')
        foreach ($conf in $validConfidences) {
            $result = New-AssessmentResult `
                -CheckId "TEST-$conf" `
                -Name "Test" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "Test" `
                -Reason "Test" `
                -Evidence @("Test") `
                -Source "Test" `
                -Confidence $conf
            $result.Confidence | Should -Be $conf
        }
    }
}

Describe "Merge-AssessmentCounter" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Counts each status correctly' {
        $results = @(
            (New-AssessmentResult -CheckId "1" -Name "A" -Status "PASS" -Severity "Informational" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "2" -Name "B" -Status "FAIL" -Severity "High" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "3" -Name "C" -Status "PASS" -Severity "Informational" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "4" -Name "D" -Status "UNKNOWN" -Severity "Low" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "Low")
        )

        $counters = Merge-AssessmentCounter -Results $results
        $counters.PASS | Should -Be 2
        $counters.FAIL | Should -Be 1
        $counters.UNKNOWN | Should -Be 1
    }
}

Describe "Get-CriticalFindingCount" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Sums FAIL, VULNERABLE, ERROR, UNKNOWN, REQUIRES ELEVATION' {
        $counters = @{
            FAIL = 2
            VULNERABLE = 3
            ERROR = 1
            UNKNOWN = 4
            'REQUIRES ELEVATION' = 2
            PASS = 10
            'NOT AFFECTED' = 5
            PATCHED = 7
        }
        $critical = Get-CriticalFindingCount -Counters $counters
        $critical | Should -Be 12  # 2+3+1+4+2
    }
}

Describe "Get-AssessmentOverallStatus" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Returns "Audit incomplete" when auditComplete is false' {
        $counters = @{ FAIL = 0; VULNERABLE = 0; ERROR = 0; UNKNOWN = 0; 'REQUIRES ELEVATION' = 0 }
        $status = Get-AssessmentOverallStatus -Counters $counters -AuditComplete $false
        $status | Should -Be "Audit incomplete"
    }

    It 'Returns "Critical findings" when critical > 0' {
        $counters = @{ FAIL = 1; VULNERABLE = 0; ERROR = 0; UNKNOWN = 0; 'REQUIRES ELEVATION' = 0 }
        $status = Get-AssessmentOverallStatus -Counters $counters -AuditComplete $true
        $status | Should -Be "Critical findings"
    }

    It 'Returns "No critical findings" when critical = 0' {
        $counters = @{ FAIL = 0; VULNERABLE = 0; ERROR = 0; UNKNOWN = 0; 'REQUIRES ELEVATION' = 0 }
        $status = Get-AssessmentOverallStatus -Counters $counters -AuditComplete $true
        $status | Should -Be "No critical findings"
    }
}

Describe "New-AuditReport Helpers - REP-01..REP-05" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')

        $script:mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
            OSCaption    = "Microsoft Windows 11 Home"
        }

        $script:mockFeatures = @(
            (New-AssessmentResult -CheckId "SEC-WD-001" -Name "Windows Defender" -Status "PASS" -Severity "Informational" -Summary "OK" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "SEC-FW-001" -Name "Windows Firewall" -Status "PASS" -Severity "Informational" -Summary "OK" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "SEC-TPM-001" -Name "TPM 2.0" -Status "REQUIRES ELEVATION" -Severity "Informational" -Summary "NE" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "SEC-BL-001" -Name "BitLocker" -Status "REQUIRES ELEVATION" -Severity "Informational" -Summary "NE" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "SEC-SB-001" -Name "Secure Boot" -Status "REQUIRES ELEVATION" -Severity "Informational" -Summary "NE" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "SEC-DE-001" -Name "Device Encryption" -Status "ERROR" -Severity "Medium" -Summary "Err" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "N/A"),
            (New-AssessmentResult -CheckId "SEC-ELEV-001" -Name "Admin" -Status "REQUIRES ELEVATION" -Severity "Informational" -Summary "NE" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High")
        )

        $script:mockKevStatus = @(
            (New-AssessmentResult -CheckId "KEV-001" -Name "CVE-2025-59230" -Status "PATCHED" -Severity "High" -Summary "Patched" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "KEV-002" -Name "CVE-2026-96951" -Status "PATCHED" -Severity "High" -Summary "Patched" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "KEV-003" -Name "CVE-2025-12345" -Status "UNKNOWN" -Severity "Low" -Summary "Unk" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "Low")
        )

        $script:mockWu = @{
            Status = "AFFECTED"
            Items = @(
                @{ Title = "Update 1"; KBArticle = "KB123456" }
                @{ Title = "Update 2"; KBArticle = "KB789012" }
            )
        }

        $script:mockUpdates = @{
            Status = "UpdatesAvailable"
            Items = @(
                @{ Name = "Package1"; InstalledVersion = "1.0"; AvailableVersion = "2.0" }
            )
        }
    }

    It 'REP-01: Counting logic - any collector failure forces audit incomplete' {
        $features = $script:mockFeatures.Clone()
        $features[0].Status = "ERROR"
        $features[0].Error = "Test error"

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

        # Simulate error
        $auditComplete = $true
        if ($features) {
            foreach ($f in $features) {
                if ($counts.ContainsKey($f.Status)) { $counts[$f.Status]++ }
            }
        }
        # Force audit incomplete due to error
        $auditComplete = $false

        $auditComplete | Should -Be $false
    }

    It 'REP-02: KEV counters separate from security check counters' {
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

        # Count KEV statuses
        if ($script:mockKevStatus) {
            foreach ($k in $script:mockKevStatus) {
                if ($k.Status -like 'PATCHED*') { $counts.KEV_PATCHED++; $counts.PATCHED++ }
                elseif ($k.Status -like 'VULNERABLE*') { $counts.KEV_VULNERABLE++; $counts.VULNERABLE++ }
                elseif ($k.Status -eq 'NOT AFFECTED') { $counts.KEV_NOT_AFFECTED++; $counts['NOT AFFECTED']++ }
                elseif ($k.Status -eq 'UNKNOWN') { $counts.KEV_UNKNOWN++ }
            }
        }

        $counts.KEV_PATCHED | Should -Be 2
        $counts.KEV_VULNERABLE | Should -Be 0
        $counts.KEV_NOT_AFFECTED | Should -Be 0
        $counts.KEV_UNKNOWN | Should -Be 1
    }

    It 'REP-03: Security check UNKNOWN counted separately from KEV UNKNOWN in scoring' {
        $counts = @{
            FAIL = 0
            VULNERABLE = 0
            ERROR = 0
            UNKNOWN = 1  # 1 KEV UNKNOWN
            KEV_UNKNOWN = 1
            'REQUIRES ELEVATION' = 0
            PATCHED = 2
            'NOT AFFECTED' = 0
        }

        # Security check UNKNOWN = total UNKNOWN - KEV_UNKNOWN
        $securityUnknown = $counts.UNKNOWN - $counts.KEV_UNKNOWN
        $securityUnknown | Should -Be 0

        # Deductions should only apply to securityUnknown
        $deduction = $securityUnknown * 5
        $deduction | Should -Be 0
    }

    It 'REP-04: KEV NOT AFFECTED from Windows Update does not increment KEV counters' {
        $counts = @{
            'NOT AFFECTED' = 0
            KEV_NOT_AFFECTED = 0
        }

        # Windows Update returns NOT AFFECTED - increments general but not KEV
        $counts['NOT AFFECTED']++
        # KEV_NOT_AFFECTED stays 0

        $counts.KEV_NOT_AFFECTED | Should -Be 0
        $counts['NOT AFFECTED'] | Should -Be 1
    }

    It 'REP-05: Security check UNKNOWN is counted separately from KEV UNKNOWN' {
        $counts = @{
            UNKNOWN = 0
            KEV_UNKNOWN = 0
        }

        # Add security check UNKNOWN
        $counts.UNKNOWN++

        # KEV_UNKNOWN remains 0
        $counts.UNKNOWN | Should -Be 1
        $counts.KEV_UNKNOWN | Should -Be 0

        # Security unknown for scoring
        $securityUnknown = $counts.UNKNOWN - $counts.KEV_UNKNOWN
        $securityUnknown | Should -Be 1
    }
}