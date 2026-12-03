# Test file for KEV vulnerability status evaluation
# Pester is imported by the test runner (CI workflow)

Describe "Get-KevVulnerabilityStatus - KEV-01..KEV-10" {
    BeforeAll {
        # Dot-source dependencies and function under test at Describe level
        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\0.New-AssessmentResult.ps1"
        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\4.Compare-Version.ps1"
        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\6.Get-WingetUpdate.ps1"
        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"
    }

    It 'KEV-01: N matching Windows KEVs return N rows (including historical when LookbackMonths=0)' {
        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
                @{
                    cveID              = "CVE-2026-96951"
                    vulnerabilityName  = "Microsoft Windows Command Injection Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/13/2026"
                    knownRansomwareCampaignUse = "Unknown"
                }
                @{
                    cveID              = "CVE-2026-81963"
                    vulnerabilityName  = "Microsoft Windows Link Following Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "09/08/2026"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    vectorString = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
                    kbArticles = @(
                        @{ articleName = "5066835"; fixedBuildNumber = "10.0.26100.6899" }
                    )
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $result.Count | Should -Be 3
        $result[0].CVE | Should -Be "CVE-2025-59230"
        $result[1].CVE | Should -Be "CVE-2026-96951"
        $result[2].CVE | Should -Be "CVE-2026-81963"
    }

    It 'KEV-02: Exact build-line matching - 10.0.26100.33828 vs 10.0.26100.33650 returns PATCHED' {
        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "5066835"; fixedBuildNumber = "10.0.26100.33650" }
                    )
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
        $patched[0].FixedBuild | Should -Be "10.0.26100.33650"
        $patched[0].KB | Should -Be "KB5066835"
    }

    It 'KEV-03: Lower installed build vs fixed build returns VULNERABLE' {
        $lowerBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33000
            FullBuild    = "10.0.26100.33000"
        }

        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "5066835"; fixedBuildNumber = "10.0.26100.33650" }
                    )
                }
            )
        }

        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $lowerBuildInfo -LookbackMonths 0
        $vuln = @($result | Where-Object { $_.Status -eq 'VULNERABLE' })
        $vuln.Count | Should -Be 1
        $vuln[0].InstalledUBR | Should -Be "10.0.26100.33000"
    }

    It 'KEV-04: Exact boundary equality (installed == fixed) returns PATCHED' {
        $exactBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33650
            FullBuild    = "10.0.26100.33650"
        }

        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "5066835"; fixedBuildNumber = "10.0.26100.33650" }
                    )
                }
            )
        }

        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $exactBuildInfo -LookbackMonths 0
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
    }

    It 'KEV-05: Cross-build-line isolation - fixed build for 22621 on 26100 host returns UNKNOWN' {
        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "5050009"; fixedBuildNumber = "10.0.22621.2715" }
                    )
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $unknown = @($result | Where-Object { $_.Status -eq 'UNKNOWN' })
        $unknown.Count | Should -Be 1
        $unknown[0].VulnerabilitySourceError | Should -Match "No MSRC FixedBuild found for build line 10.0.26100"
    }

    It 'KEV-06: Cross-build-line isolation - fixed build for Windows Server 2012 R2 (6.3.9600) on 26100 host returns UNKNOWN' {
        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "1234567"; fixedBuildNumber = "6.3.9600.12345" }
                    )
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $unknown = @($result | Where-Object { $_.Status -eq 'UNKNOWN' })
        $unknown.Count | Should -Be 1
        $unknown[0].VulnerabilitySourceError | Should -Match "No MSRC FixedBuild found for build line 10.0.26100"
    }

    It 'KEV-07: No NOT AFFECTED without explicit MSRC isAffected=false; API errors return UNKNOWN' {
        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        # Test explicit NOT AFFECTED
        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $false
                    baseScore = 0
                    severity = "None"
                    kbArticles = @()
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $notAffected = @($result | Where-Object { $_.Status -eq 'NOT AFFECTED' })
        $notAffected.Count | Should -Be 1
        $notAffected[0].VulnerabilitySourceError | Should -BeNullOrEmpty

        # Test API error returns UNKNOWN - redefine mock function
        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            throw "Network error"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $unknown = @($result | Where-Object { $_.Status -eq 'UNKNOWN' })
        $unknown.Count | Should -Be 1
        $unknown[0].VulnerabilitySourceError | Should -Match "MSRC SUG API lookup error"
    }

    It 'KEV-08: CISA KEV feed failure or empty feed throws error (never returns empty array)' {
        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                throw "Feed download failed"
            }
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        { Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 } | Should -Throw "Failed to retrieve CISA KEV catalog*"
    }

    It 'KEV-09: KB numeric strings normalize to KB<digits>' {
        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-59230"
                    vulnerabilityName  = "Microsoft Windows Improper Access Control Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "10/14/2025"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "5050009"; fixedBuildNumber = "10.0.26100.33650" }
                    )
                }
            )
        }

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
        $patched[0].KB | Should -Be "KB5050009"
    }

    It 'KEV-10: knownRansomwareCampaignUse from CISA KEV is preserved' {
        $mockBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33828
            FullBuild    = "10.0.26100.33828"
        }

        $mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID              = "CVE-2025-60710"
                    vulnerabilityName  = "Microsoft Windows Link Following Vulnerability"
                    vendorProject      = "Microsoft"
                    product            = "Windows 11"
                    dateAdded          = "04/13/2026"
                    knownRansomwareCampaignUse = "Known"
                }
            )
        }
        $mockSugResponse = @{
            value = @(
                @{
                    product = "Windows 11"
                    isAffected = $true
                    baseScore = 7.8
                    severity = "Important"
                    kbArticles = @(
                        @{ articleName = "5072033"; fixedBuildNumber = "10.0.26100.33650" }
                    )
                }
            )
        }

        function Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        . "G:\My Drive\My-Projects\Windows-Security-Audit\functions\3.Get-KevVulnerabilityStatus.ps1"

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
        $patched[0].Ransomware | Should -Be "Known"
    }
}
