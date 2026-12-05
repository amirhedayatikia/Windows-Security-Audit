BeforeAll {
    $repoRoot = Split-Path $PSScriptRoot -Parent
    . (Join-Path $repoRoot 'functions\0.Invoke-AuditRestMethod.ps1')
    . (Join-Path $repoRoot 'functions\4.Compare-Version.ps1')
    . (Join-Path $repoRoot 'functions\5.Get-AppCveStatus.ps1')
    . (Join-Path $repoRoot 'functions\10.Get-SupportLifecycleStatus.ps1')
}

Describe 'Helper Functions Unit Tests (Compare-Version, Lifecycle, AppCve, RestMethod)' {

    It 'HELP-01: Compare-Version compares numeric version strings accurately' {
        (Compare-Version -Version1 '10.0.26100.9974' -Version2 '10.0.26100.9711') | Should -Be 1
        (Compare-Version -Version1 '10.0.26100.9711' -Version2 '10.0.26100.9974') | Should -Be -1
        (Compare-Version -Version1 '10.0.26100.9711' -Version2 '10.0.26100.9711') | Should -Be 0
        (Compare-Version -Version1 'v2.10.0' -Version2 '2.9.5') | Should -Be 1
        (Compare-Version -Version1 '1.2' -Version2 '1.2.0.0') | Should -Be 0
    }

    It 'HELP-02: Get-SupportLifecycleStatus handles eol=false, past EOL date, and API errors' {
        # Active release (eol = false)
        Mock Invoke-AuditRestMethod {
            return @(
                [PSCustomObject]@{
                    cycle       = '11-24h2-w'
                    releaseDate = '2024-10-01'
                    eol         = $false
                }
            )
        }
        $active = Get-SupportLifecycleStatus -Product 'windows' -Version '11-24h2-w'
        $active.Status | Should -Be 'PASS'
        $active.Items[0].IsSupported | Should -Be $true

        # End-of-life release (past date)
        Mock Invoke-AuditRestMethod {
            return @(
                [PSCustomObject]@{
                    cycle       = '11-22h2-w'
                    releaseDate = '2022-09-20'
                    eol         = '2024-10-08'
                }
            )
        }
        $eolRes = Get-SupportLifecycleStatus -Product 'windows' -Version '11-22h2-w'
        $eolRes.Status | Should -Be 'FAIL'
        $eolRes.Items[0].IsSupported | Should -Be $false

        # API error returns ERROR
        Mock Invoke-AuditRestMethod { throw 'Network unreachable' }
        $errRes = Get-SupportLifecycleStatus -Product 'windows' -Version '11-24h2-w'
        $errRes.Status | Should -Be 'ERROR'
    }

    It 'HELP-03: Get-AppCveStatus returns NOT ASSESSED without CPE mapping and evaluates mocked NVD responses' {
        # Unmapped app without vendor/product -> NOT ASSESSED (never false clean)
        $unmapped = Get-AppCveStatus -Name 'CustomInternalTool' -Version '1.0.0'
        $unmapped.Status | Should -Be 'NOT ASSESSED'

        # Explicit vendor/product with mocked NVD CVE -> VULNERABLE
        Mock Invoke-AuditRestMethod {
            return [PSCustomObject]@{
                totalResults    = 1
                vulnerabilities = @(
                    [PSCustomObject]@{
                        cve = [PSCustomObject]@{
                            id           = 'CVE-2026-12345'
                            descriptions = @([PSCustomObject]@{ lang = 'en'; value = 'Test vuln' })
                            metrics      = [PSCustomObject]@{
                                cvssMetricV31 = @([PSCustomObject]@{
                                    cvssData = [PSCustomObject]@{ baseScore = 8.1; baseSeverity = 'HIGH' }
                                })
                            }
                        }
                    }
                )
            }
        }
        $vuln = Get-AppCveStatus -Name 'TestApp' -Version '1.0.0' -Vendor 'example' -Product 'testapp'
        $vuln.Status | Should -Be 'VULNERABLE'
        $vuln.CveCount | Should -Be 1

        # Explicit vendor/product with 0 NVD results -> UNKNOWN (F-13: absence of evidence != safety)
        Mock Invoke-AuditRestMethod {
            return [PSCustomObject]@{
                totalResults    = 0
                vulnerabilities = @()
            }
        }
        $clean = Get-AppCveStatus -Name 'TestApp' -Version '2.0.0' -Vendor 'example' -Product 'testapp'
        $clean.Status | Should -Be 'UNKNOWN'
        $clean.CveCount | Should -Be 0
    }

    It 'HELP-04: Invoke-AuditRestMethod falls back to system proxy on transient failure and throws if both fail' {
        $script:restAttempt = 0
        Mock Invoke-RestMethod {
            $script:restAttempt++
            if ($script:restAttempt -eq 1) {
                throw 'Direct connection timed out'
            }
            return [PSCustomObject]@{ ok = $true }
        }

        $res = Invoke-AuditRestMethod -Uri 'https://example.invalid/test.json' -WarningAction SilentlyContinue
        $res.ok | Should -Be $true
        $script:restAttempt | Should -Be 2

        # Both direct and proxy fail -> throws original direct error
        Mock Invoke-RestMethod { throw 'DNS failure' }
        { Invoke-AuditRestMethod -Uri 'https://example.invalid/fail.json' -WarningAction SilentlyContinue } | Should -Throw '*DNS failure*'
    }
}
