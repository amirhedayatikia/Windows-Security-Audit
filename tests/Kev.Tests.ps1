# Test file for KEV vulnerability status evaluation
# Pester is imported by the test runner (CI workflow)

Describe "Get-KevVulnerabilityStatus - KEV-01..KEV-10" {
    BeforeAll {
        # Dot-source all dependencies at Describe level so Mock can wrap them
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.Invoke-AuditRestMethod.ps1')
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
        . (Join-Path $repoRoot 'functions\4.Compare-Version.ps1')
        . (Join-Path $repoRoot 'functions\3.Get-KevVulnerabilityStatus.ps1')
    }

    It 'KEV-01: N matching Windows KEVs return N rows (including historical when LookbackMonths=0)' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $result.Count | Should -Be 3
        $result[0].CVE | Should -Be "CVE-2025-59230"
        $result[1].CVE | Should -Be "CVE-2026-96951"
        $result[2].CVE | Should -Be "CVE-2026-81963"
    }

    It 'KEV-02: Exact build-line matching - 10.0.26100.33828 vs 10.0.26100.33650 returns PATCHED' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
        $patched[0].FixedBuild | Should -Be "10.0.26100.33650"
        $patched[0].KB | Should -Be "KB5066835"
    }

    It 'KEV-03: Lower installed build vs fixed build returns VULNERABLE' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        $lowerBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33000
            FullBuild    = "10.0.26100.33000"
        }

        $result = Get-KevVulnerabilityStatus -BuildInfo $lowerBuildInfo -LookbackMonths 0
        $vuln = @($result | Where-Object { $_.Status -eq 'VULNERABLE' })
        $vuln.Count | Should -Be 1
        $vuln[0].InstalledUBR | Should -Be "10.0.26100.33000"
    }

    It 'KEV-04: Exact boundary equality (installed == fixed) returns PATCHED' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
            }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                return @{ vulnerabilities = @() }
            }
            throw "Unexpected URI: $Uri"
        }

        $exactBuildInfo = [PSCustomObject]@{
            BuildNumber  = 26100
            UBR          = 33650
            FullBuild    = "10.0.26100.33650"
        }

        $result = Get-KevVulnerabilityStatus -BuildInfo $exactBuildInfo -LookbackMonths 0
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
    }

    It 'KEV-05: Cross-build-line isolation - fixed build for 22621 on 26100 host returns UNKNOWN' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $unknown = @($result | Where-Object { $_.Status -eq 'UNKNOWN' })
        $unknown.Count | Should -Be 1
        $unknown[0].VulnerabilitySourceError | Should -Match "No MSRC FixedBuild found for build line 10.0.26100"
    }

    It 'KEV-06: Cross-build-line isolation - fixed build for Windows Server 2012 R2 (6.3.9600) on 26100 host returns UNKNOWN' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $unknown = @($result | Where-Object { $_.Status -eq 'UNKNOWN' })
        $unknown.Count | Should -Be 1
        $unknown[0].VulnerabilitySourceError | Should -Match "No MSRC FixedBuild found for build line 10.0.26100"
    }

    It 'KEV-07: No NOT AFFECTED without explicit MSRC isAffected=false; API errors return UNKNOWN' {
        $script:mockKevFeed = @{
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

        # Test explicit NOT AFFECTED
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $notAffected = @($result | Where-Object { $_.Status -eq 'NOT AFFECTED' })
        $notAffected.Count | Should -Be 1
        $notAffected[0].VulnerabilitySourceError | Should -BeNullOrEmpty

        # Test API error returns UNKNOWN - redefine mock
        $script:mockSugResponse = $null
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            throw "Network error"
        }

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                throw "Feed download failed"
            }
        }

        { Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue } | Should -Throw "Failed to retrieve CISA KEV catalog*"
    }

    It 'KEV-09: KB numeric strings normalize to KB-prefixed format (KB5050009)' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
        $patched[0].KB | Should -Be "KB5050009"
    }

    It 'KEV-10: knownRansomwareCampaignUse from CISA KEV is preserved' {
        $script:mockKevFeed = @{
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
        $script:mockSugResponse = @{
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

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") {
                return $script:mockKevFeed
            }
            elseif ($Uri -like "*affectedProduct*") {
                return $script:mockSugResponse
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

        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $patched = @($result | Where-Object { $_.Status -eq 'PATCHED' })
        $patched.Count | Should -Be 1
        $patched[0].Ransomware | Should -Be "Known"
    }

    It 'KEV-11 (R3-05a): Selects the MAXIMUM fixed build across products/KB articles for the build line' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-55555"
                    vulnerabilityName          = "Multi-KB Windows Vulnerability"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-14"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product    = "Windows 11 Version 24H2 for x64-based Systems"
                    isAffected = $true
                    baseScore  = 8.8
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5060001"; fixedBuildNumber = "10.0.26100.30000" },
                        @{ articleName = "5060002"; fixedBuildNumber = "10.0.26100.35000" }
                    )
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $mockBuildInfo = [PSCustomObject]@{ BuildNumber = 26100; UBR = 33828; FullBuild = "10.0.26100.33828" }
        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $result.Count | Should -Be 1
        $result[0].Status | Should -Be 'VULNERABLE'
        $result[0].FixedBuild | Should -Be '10.0.26100.35000'
        $result[0].KB | Should -Be 'KB5060002'
    }

    It 'KEV-12 (R3-05d): Follows @odata.nextLink pagination in MSRC SUG responses' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-66666"
                    vulnerabilityName          = "Paginated Windows Vulnerability"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-14"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:page1 = @{
            value              = @(
                @{ product = "Windows 10 Version 22H2"; isAffected = $true; kbArticles = @() }
            )
            '@odata.nextLink'  = 'https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?page=2'
        }
        $script:page2 = @{
            value = @(
                @{
                    product    = "Windows 11 Version 24H2"
                    isAffected = $true
                    baseScore  = 7.8
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5069999"; fixedBuildNumber = "10.0.26100.33000" }
                    )
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*page=2*") { return $script:page2 }
            elseif ($Uri -like "*affectedProduct*") { return $script:page1 }
            throw "Unexpected URI: $Uri"
        }

        $mockBuildInfo = [PSCustomObject]@{ BuildNumber = 26100; UBR = 33828; FullBuild = "10.0.26100.33828" }
        $result = Get-KevVulnerabilityStatus -BuildInfo $mockBuildInfo -LookbackMonths 0 -WarningAction SilentlyContinue
        $result.Count | Should -Be 1
        $result[0].Status | Should -Be 'PATCHED'
        $result[0].KB | Should -Be 'KB5069999'
    }

    It 'KEV-13 (R3-04): Throws when BuildInfo is missing UBR (never silently defaults to 0)' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-77777"
                    vulnerabilityName          = "Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-14"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        Mock Invoke-AuditRestMethod { return $script:mockKevFeed }

        $badBuild = [PSCustomObject]@{ BuildNumber = 26100; UBR = $null; FullBuild = "10.0.26100" }
        { Get-KevVulnerabilityStatus -BuildInfo $badBuild -LookbackMonths 0 } | Should -Throw
    }

    It 'KEV-14 (R-01/R6-01): Real MSRC SUG fixtures prove 26100/26200/26300 and 22621/22631 shared branches' {
        $fixturesDir = Join-Path $PSScriptRoot 'fixtures'
        $script:realKevFixture = Get-Content (Join-Path $fixturesDir 'kev-sample.json') -Raw | ConvertFrom-Json
        $script:realSugFixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-sample.json') -Raw | ConvertFrom-Json
        $script:realBranchFixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-statuses-and-branches.json') -Raw | ConvertFrom-Json

        # Verify committed msrc-sug-sample.json contains real 26100, 26200, and 26300 rows with identical KB5127648 / UBR 9711
        $fixedBuildsInFixture = @($script:realSugFixture.value | ForEach-Object { $_.kbArticles[0].fixedBuildNumber })
        $fixedBuildsInFixture | Should -Contain '10.0.26100.9711'
        $fixedBuildsInFixture | Should -Contain '10.0.26200.9711'
        $fixedBuildsInFixture | Should -Contain '10.0.26300.9711'

        # Verify committed Nickel fixture contains real 22621 and 22631 rows with identical KB5034765 / UBR 3155
        $nickelFixed = @($script:realBranchFixture.nickelShared | ForEach-Object { $_.kbArticles[0].fixedBuildNumber })
        $nickelFixed | Should -Contain '10.0.22621.3155'
        $nickelFixed | Should -Contain '10.0.22631.3155'

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:realKevFixture }
            elseif ($Uri -like "*affectedProduct*") { return $script:realSugFixture }
            throw "Unexpected URI: $Uri"
        }

        $patchedBuild = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9800; FullBuild = "10.0.26100.9800" }
        $patchedResult = Get-KevVulnerabilityStatus -BuildInfo $patchedBuild -LookbackMonths 0
        $patchedResult.Count | Should -Be 3
        $patchedResult[0].Status | Should -Be 'PATCHED'
        $patchedResult[0].Confidence | Should -Be 'High'
        $patchedResult[0].FixedBuild | Should -Be '10.0.26100.9711'
        $patchedResult[0].KB | Should -Be 'KB5127648'
        $patchedResult[0].CVSS | Should -Be '8.8'
        $patchedResult[0].Severity | Should -Be 'Important'

        # Direct 26300 match from committed real fixture -> High confidence
        $patched26300Direct = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res26300Direct = Get-KevVulnerabilityStatus -BuildInfo $patched26300Direct -LookbackMonths 0
        $res26300Direct[0].Status | Should -Be 'PATCHED'
        $res26300Direct[0].Confidence | Should -Be 'High'
        $res26300Direct[0].FixedBuild | Should -Be '10.0.26300.9711'

        # Shared-branch fallback on real pre-26H2 CVE-2026-68820 fixture (24H2/25H2 rows only) -> Medium confidence
        $script:germanOnlySug = [PSCustomObject]@{ value = $script:realBranchFixture.germanShared }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:realKevFixture }
            elseif ($Uri -like "*affectedProduct*") { return $script:germanOnlySug }
            throw "Unexpected URI: $Uri"
        }
        $resShared = Get-KevVulnerabilityStatus -BuildInfo $patched26300Direct -LookbackMonths 0
        $resShared[0].Status | Should -Be 'PATCHED'
        $resShared[0].Confidence | Should -Be 'Medium'
        $resShared[0].FixedBuild | Should -Be '10.0.26200.9168'

        # Vulnerable build on 26100 -> VULNERABLE
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:realKevFixture }
            elseif ($Uri -like "*affectedProduct*") { return $script:realSugFixture }
            throw "Unexpected URI: $Uri"
        }
        $vulnBuild = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9000; FullBuild = "10.0.26100.9000" }
        $vulnResult = Get-KevVulnerabilityStatus -BuildInfo $vulnBuild -LookbackMonths 0
        $vulnResult[0].Status | Should -Be 'VULNERABLE'
        $vulnResult[0].FixedBuild | Should -Be '10.0.26100.9711'
    }

    It 'KEV-15: Shared servicing branch fallback resolves 26300 against 26100/26200 by UBR with Medium confidence' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-68820"
                    vulnerabilityName          = "Microsoft Windows AFD Use-After-Free"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-08-11"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product    = "Windows 11 Version 24H2 for x64-based Systems"
                    isAffected = $true
                    baseScore  = 7.0
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5121003"; fixedBuildNumber = "10.0.26100.9168" }
                    )
                },
                @{
                    product    = "Windows 11 Version 25H2 for x64-based Systems"
                    isAffected = $true
                    baseScore  = 7.0
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5121003"; fixedBuildNumber = "10.0.26200.9168" }
                    )
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        # Higher UBR on 26300 -> PATCHED with Medium confidence, prefers closer sibling 26200
        $patched26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $resPatched = Get-KevVulnerabilityStatus -BuildInfo $patched26300 -LookbackMonths 0
        $resPatched.Count | Should -Be 1
        $resPatched[0].Status | Should -Be 'PATCHED'
        $resPatched[0].Confidence | Should -Be 'Medium'
        $resPatched[0].FixedBuild | Should -Be '10.0.26200.9168'
        $resPatched[0].KB | Should -Be 'KB5121003'
        $resPatched[0].ConfidenceReason | Should -Match 'Shared servicing branch'

        # Lower UBR on 26300 -> VULNERABLE (proves UBR-only comparison, not naive [version] comparison)
        $vuln26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9000; FullBuild = "10.0.26300.9000" }
        $resVuln = Get-KevVulnerabilityStatus -BuildInfo $vuln26300 -LookbackMonths 0
        $resVuln.Count | Should -Be 1
        $resVuln[0].Status | Should -Be 'VULNERABLE'
        $resVuln[0].Confidence | Should -Be 'Medium'
        $resVuln[0].FixedBuild | Should -Be '10.0.26200.9168'
    }

    It 'KEV-16: Shared servicing branch enforces strict branch isolation (26300 never matches 22621)' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2023-36424"
                    vulnerabilityName          = "Older Branch Only CVE"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-04-13"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product    = "Windows 11 Version 22H2 for x64-based Systems"
                    isAffected = $true
                    baseScore  = 7.8
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5032190"; fixedBuildNumber = "10.0.22621.2715" }
                    )
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0
        $res.Count | Should -Be 1
        # Strict branch isolation: 26300 never matches 22621 as PATCHED; older-only versioned Win11 branch resolves to NOT APPLICABLE (Low confidence per R11-01)
        $res[0].Status | Should -Be 'NOT APPLICABLE'
        $res[0].Confidence | Should -Be 'Low'
        $res[0].ConfidenceReason | Should -Match 'MSRC SUG lists only older Windows 11 build line\(s\) \(10\.0\.22621\)'
        $res[0].VulnerabilitySourceError | Should -BeNullOrEmpty
    }

    It 'KEV-17: Direct build-line match takes precedence over shared servicing branch with High confidence' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-96951"
                    vulnerabilityName          = "Windows Command Injection"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-13"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product    = "Windows 11 Version 24H2 for x64-based Systems"
                    isAffected = $true
                    baseScore  = 8.8
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5127648"; fixedBuildNumber = "10.0.26100.9711" }
                    )
                },
                @{
                    product    = "Windows 11 Version 26H2 for x64-based Systems"
                    isAffected = $true
                    baseScore  = 8.8
                    severity   = "Important"
                    kbArticles = @(
                        @{ articleName = "5127648"; fixedBuildNumber = "10.0.26300.9711" }
                    )
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'PATCHED'
        $res[0].Confidence | Should -Be 'High'
        $res[0].FixedBuild | Should -Be '10.0.26300.9711'
    }

    It 'KEV-18 (R4-01/R6-02): Real MSRC SUG snake_case productStatus="known_not_affected" returns NOT AFFECTED' {
        $fixturesDir = Join-Path $PSScriptRoot 'fixtures'
        $statusFixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-statuses-and-branches.json') -Raw | ConvertFrom-Json
        $realStatusString = [string]$statusFixture.knownNotAffectedSample[0].productStatus
        $realStatusString | Should -Be 'known_not_affected'

        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99001"
                    vulnerabilityName          = "Real MSRC known_not_affected Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-13"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product            = "Windows 11 Version 24H2 for x64-based Systems"
                    baseProductVersion = "10.0.26100.0"
                    productStatus      = $realStatusString
                    baseScore          = "0"
                    severity           = "None"
                    kbArticles         = @()
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26100 = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9800; FullBuild = "10.0.26100.9800" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26100 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'NOT AFFECTED'
        $res[0].Confidence | Should -Be 'High'
    }

    It 'KEV-19 (R4-01/R6-02): Real MSRC SUG snake_case productStatus="known_affected" with no FixedBuild returns VULNERABLE (Medium)' {
        $fixturesDir = Join-Path $PSScriptRoot 'fixtures'
        $statusFixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-statuses-and-branches.json') -Raw | ConvertFrom-Json
        $realAffectedString = [string]$statusFixture.knownAffectedSample[0].productStatus
        $realAffectedString | Should -Be 'known_affected'

        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99002"
                    vulnerabilityName          = "Zero-Day known_affected Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-13"
                    knownRansomwareCampaignUse = "Known"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product            = "Windows 11 Version 24H2 for x64-based Systems"
                    baseProductVersion = "10.0.26100.0"
                    productStatus      = $realAffectedString
                    baseScore          = "8.8"
                    severity           = "Critical"
                    kbArticles         = @()
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26100 = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9800; FullBuild = "10.0.26100.9800" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26100 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'VULNERABLE'
        $res[0].Confidence | Should -Be 'Medium'
        $res[0].ConfidenceReason | Should -Match 'known_affected'
    }

    It 'KEV-20 (R6-03): Build-line known_not_affected wins even when another build line has a fixed row' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99003"
                    vulnerabilityName          = "Cross-Line Not Affected Scoping Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-13"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product            = "Windows 11 Version 22H2 for x64-based Systems"
                    baseProductVersion = "10.0.22621.0"
                    productStatus      = "fixed"
                    baseScore          = "7.8"
                    severity           = "Important"
                    kbArticles         = @(
                        @{ articleName = "5032190"; fixedBuildNumber = "10.0.22621.2715" }
                    )
                },
                @{
                    product            = "Windows 11 Version 24H2 for x64-based Systems"
                    baseProductVersion = "10.0.26100.0"
                    productStatus      = "known_not_affected"
                    baseScore          = "0"
                    severity           = "None"
                    kbArticles         = @()
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26100 = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9800; FullBuild = "10.0.26100.9800" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26100 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'NOT AFFECTED'
        $res[0].Confidence | Should -Be 'High'
    }

    It 'KEV-21 (R6-05): Malformed dateAdded does not abort KEV assessment' {
        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99004"
                    vulnerabilityName          = "Malformed Date Resilience Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "not-a-valid-date"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product            = "Windows 11 Version 24H2 for x64-based Systems"
                    baseProductVersion = "10.0.26100.0"
                    productStatus      = "fixed"
                    baseScore          = "7.5"
                    severity           = "Important"
                    kbArticles         = @(
                        @{ articleName = "5127648"; fixedBuildNumber = "10.0.26100.9711" }
                    )
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26100 = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9800; FullBuild = "10.0.26100.9800" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26100 -LookbackMonths 12
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'PATCHED'
        $res[0].DateAdded | Should -Be 'not-a-valid-date'
    }

    It 'KEV-22 (R7-01/R7-02): Fixture _provenance is recorded and productStatus="under_investigation" stays UNKNOWN' {
        $fixturesDir = Join-Path $PSScriptRoot 'fixtures'
        $sugFixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-sample.json') -Raw | ConvertFrom-Json
        $statusFixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-statuses-and-branches.json') -Raw | ConvertFrom-Json

        $sugFixture._provenance.capturedAtUtc | Should -Not -BeNullOrEmpty
        $statusFixture._provenance.capturedAtUtc | Should -Not -BeNullOrEmpty
        $realUnderInv = [string]$statusFixture.underInvestigationSample[0].productStatus
        $realUnderInv | Should -Be 'under_investigation'

        $script:mockKevFeed = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99005"
                    vulnerabilityName          = "Under Investigation Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = "2026-10-13"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugResponse = @{
            value = @(
                @{
                    product            = "Windows 11 Version 24H2 for x64-based Systems"
                    baseProductVersion = "10.0.26100.0"
                    productStatus      = $realUnderInv
                    baseScore          = "0"
                    severity           = "Unknown"
                    kbArticles         = @()
                }
            )
        }

        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevFeed }
            elseif ($Uri -like "*affectedProduct*") { return $script:mockSugResponse }
            throw "Unexpected URI: $Uri"
        }

        $host26100 = [PSCustomObject]@{ BuildNumber = 26100; UBR = 9800; FullBuild = "10.0.26100.9800" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26100 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'UNKNOWN'
        $res[0].Confidence | Should -Be 'Low'
    }

    It 'KEV-23 (R10-02): Real MSRC fixture for CVE-2026-85880 (Windows 10/Server only, no Windows 11 rows) returns NOT APPLICABLE with explicit provenance' {
        $fixturesDir = Join-Path $PSScriptRoot 'fixtures'
        $script:cve85880Fixture = Get-Content (Join-Path $fixturesDir 'msrc-sug-CVE-2026-85880.json') -Raw | ConvertFrom-Json
        $script:cve85880Fixture._provenance.capturedAtUtc | Should -Not -BeNullOrEmpty

        $script:mockKev85880 = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-85880"
                    vulnerabilityName          = "Microsoft Windows Heap-Based Buffer Overflow Vulnerability"
                    vendorProject              = "Microsoft"
                    product                    = "Windows"
                    dateAdded                  = "2026-09-08"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKev85880 }
            elseif ($Uri -like "*affectedProduct*") { return $script:cve85880Fixture }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'NOT APPLICABLE'
        $res[0].Confidence | Should -Be 'Low'
        $res[0].ConfidenceReason | Should -Match 'Target OS \(Windows 11\) not listed in MSRC SUG; advisory covers only other Windows products'
        $res[0].VulnerabilitySourceError | Should -BeNullOrEmpty
    }

    It 'KEV-24: Legacy CVE absent from MSRC SUG resolves to NOT APPLICABLE when NVD API v2.0 analyzed CPEs list only older Windows OSes' {
        $script:mockKevLegacy = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2008-4250"
                    vulnerabilityName          = "Microsoft Windows Buffer Overflow Vulnerability"
                    vendorProject              = "Microsoft"
                    product                    = "Windows"
                    dateAdded                  = "2026-05-20"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockNvdLegacy = [PSCustomObject]@{
            vulnerabilities = @(
                [PSCustomObject]@{
                    cve = [PSCustomObject]@{
                        id         = "CVE-2008-4250"
                        vulnStatus = "Analyzed"
                        metrics    = [PSCustomObject]@{
                            cvssMetricV2 = @(
                                [PSCustomObject]@{
                                    baseSeverity = "HIGH"
                                    cvssData     = [PSCustomObject]@{ baseScore = 10.0 }
                                }
                            )
                        }
                        configurations = @(
                            [PSCustomObject]@{
                                nodes = @(
                                    [PSCustomObject]@{
                                        cpeMatch = @(
                                            [PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_2000:*:sp4:*:*:*:*:*:*" },
                                            [PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_xp:*:sp3:*:*:*:*:*:*" },
                                            [PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_vista:*:*:*:*:*:*:*:*" }
                                        )
                                    }
                                )
                            }
                        )
                    }
                }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevLegacy }
            elseif ($Uri -like "*affectedProduct*") { return [PSCustomObject]@{ value = @() } }
            elseif ($Uri -like "*services.nvd.nist.gov*") { return $script:mockNvdLegacy }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'NOT APPLICABLE'
        $res[0].Confidence | Should -Be 'Low'
        $res[0].CVSS | Should -Be '10'
        $res[0].ConfidenceReason | Should -Match 'NVD API v2\.0 analyzed CPEs list only other Windows OSes'
        $res[0].VulnerabilitySourceError | Should -BeNullOrEmpty
    }

    It 'KEV-25: Legacy CVE absent from MSRC SUG stays UNKNOWN if NVD is Awaiting Analysis or lists Windows 11' {
        $script:mockKevPending = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99901"
                    vulnerabilityName          = "Unanalyzed Windows CVE"
                    vendorProject              = "Microsoft"
                    product                    = "Windows"
                    dateAdded                  = "2026-10-01"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockNvdAwaiting = [PSCustomObject]@{
            vulnerabilities = @(
                [PSCustomObject]@{
                    cve = [PSCustomObject]@{
                        id             = "CVE-2026-99901"
                        vulnStatus     = "Awaiting Analysis"
                        configurations = @()
                    }
                }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevPending }
            elseif ($Uri -like "*affectedProduct*") { return [PSCustomObject]@{ value = @() } }
            elseif ($Uri -like "*services.nvd.nist.gov*") { return $script:mockNvdAwaiting }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0
        $res.Count | Should -Be 1
        $res[0].Status | Should -Be 'UNKNOWN'
        $res[0].Confidence | Should -Be 'Low'
    }

    It 'KEV-26: Windows Server 2025 (26100) resolves older Server 2012-2022 MSRC advisories and legacy Server 2003/2008 NVD CPEs to NOT APPLICABLE' {
        $fixturesDir = Join-Path $PSScriptRoot 'fixtures'
        $script:cve85880FixtureSrv = Get-Content (Join-Path $fixturesDir 'msrc-sug-CVE-2026-85880.json') -Raw | ConvertFrom-Json

        $script:mockKevServer = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-85880"
                    vulnerabilityName          = "Older Server Only Advisory"
                    vendorProject              = "Microsoft"
                    product                    = "Windows"
                    dateAdded                  = "2026-09-08"
                    knownRansomwareCampaignUse = "Unknown"
                },
                @{
                    cveID                      = "CVE-2008-4250"
                    vulnerabilityName          = "Legacy Server 2003/2008 Advisory"
                    vendorProject              = "Microsoft"
                    product                    = "Windows"
                    dateAdded                  = "2026-05-20"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockNvdSrvLegacy = [PSCustomObject]@{
            vulnerabilities = @(
                [PSCustomObject]@{
                    cve = [PSCustomObject]@{
                        id         = "CVE-2008-4250"
                        vulnStatus = "Analyzed"
                        configurations = @(
                            [PSCustomObject]@{
                                nodes = @(
                                    [PSCustomObject]@{
                                        cpeMatch = @(
                                            [PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_server_2003:*:sp2:*:*:*:*:*:*" },
                                            [PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_server_2008:*:*:*:*:*:*:*:*" }
                                        )
                                    }
                                )
                            }
                        )
                    }
                }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevServer }
            elseif ($Uri -like "*CVE-2026-85880*") { return $script:cve85880FixtureSrv }
            elseif ($Uri -like "*affectedProduct*") { return [PSCustomObject]@{ value = @() } }
            elseif ($Uri -like "*services.nvd.nist.gov*") { return $script:mockNvdSrvLegacy }
            throw "Unexpected URI: $Uri"
        }

        $srv2025 = [PSCustomObject]@{ BuildNumber = 26100; UBR = 33828; FullBuild = "10.0.26100.33828" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $srv2025 -IsServer $true -LookbackMonths 0 -NvdDelayMs 0
        $res.Count | Should -Be 2
        ($res | Where-Object CVE -eq 'CVE-2026-85880').Status | Should -Be 'NOT APPLICABLE'
        ($res | Where-Object CVE -eq 'CVE-2008-4250').Status | Should -Be 'NOT APPLICABLE'
    }

    It 'KEV-27 (R11-01): Recency guard keeps recent KEVs UNKNOWN even with older-only MSRC rows, and host-line under_investigation stays UNKNOWN' {
        $recentDate = (Get-Date).AddDays(-10).ToString('yyyy-MM-dd')
        $oldDate = (Get-Date).AddDays(-120).ToString('yyyy-MM-dd')
        $script:mockKevR11 = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2026-99101"
                    vulnerabilityName          = "Recent KEV Older-Only Advisory"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = $recentDate
                    knownRansomwareCampaignUse = "Unknown"
                },
                @{
                    cveID                      = "CVE-2026-99102"
                    vulnerabilityName          = "Mixed Older Fixed + Host Under Investigation"
                    vendorProject              = "Microsoft"
                    product                    = "Windows 11"
                    dateAdded                  = $oldDate
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockSugOlderOnly = @{
            value = @(
                @{
                    product            = "Windows 11 Version 22H2 for x64-based Systems"
                    baseProductVersion = "10.0.22621.0"
                    productStatus      = "fixed"
                    kbArticles         = @(@{ articleName = "5032190"; fixedBuildNumber = "10.0.22621.2715" })
                }
            )
        }
        $script:mockSugMixedUnderInv = @{
            value = @(
                @{
                    product            = "Windows 11 Version 22H2 for x64-based Systems"
                    baseProductVersion = "10.0.22621.0"
                    productStatus      = "fixed"
                    kbArticles         = @(@{ articleName = "5032190"; fixedBuildNumber = "10.0.22621.2715" })
                },
                @{
                    product            = "Windows 11 Version 26H2 for x64-based Systems"
                    baseProductVersion = "10.0.26300.0"
                    productStatus      = "under_investigation"
                    kbArticles         = @()
                }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevR11 }
            elseif ($Uri -like "*CVE-2026-99101*") { return $script:mockSugOlderOnly }
            elseif ($Uri -like "*CVE-2026-99102*") { return $script:mockSugMixedUnderInv }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0
        $rRecent = $res | Where-Object CVE -eq 'CVE-2026-99101'
        $rUnderInv = $res | Where-Object CVE -eq 'CVE-2026-99102'

        $rRecent.Status | Should -Be 'UNKNOWN'
        $rRecent.VulnerabilitySourceError | Should -Match 'added within last 45 days'
        $rUnderInv.Status | Should -Be 'UNKNOWN'
    }

    It 'KEV-28 (R11-02): NVD fallback enforces MaxNvdLookups cap and forwards optional NvdApiKey header' {
        $oldDate = (Get-Date).AddDays(-120).ToString('yyyy-MM-dd')
        $script:mockKevCap = @{
            vulnerabilities = @(
                @{ cveID = "CVE-2008-0001"; vulnerabilityName = "Legacy 1"; vendorProject = "Microsoft"; product = "Windows"; dateAdded = $oldDate; knownRansomwareCampaignUse = "Unknown" },
                @{ cveID = "CVE-2008-0002"; vulnerabilityName = "Legacy 2"; vendorProject = "Microsoft"; product = "Windows"; dateAdded = $oldDate; knownRansomwareCampaignUse = "Unknown" }
            )
        }
        $script:capturedNvdHeader = $null
        $script:nvdCallCount = 0
        $script:mockNvdXp = [PSCustomObject]@{
            vulnerabilities = @(
                [PSCustomObject]@{
                    cve = [PSCustomObject]@{
                        id             = "CVE-2008-0001"
                        vulnStatus     = "Analyzed"
                        configurations = @(
                            [PSCustomObject]@{
                                nodes = @([PSCustomObject]@{ cpeMatch = @([PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_xp:*:*:*:*:*:*:*:*" }) })
                            }
                        )
                    }
                }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevCap }
            elseif ($Uri -like "*affectedProduct*") { return [PSCustomObject]@{ value = @() } }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                $script:nvdCallCount++
                if ($Headers -and $Headers.ContainsKey('apiKey')) {
                    $script:capturedNvdHeader = $Headers['apiKey']
                }
                return $script:mockNvdXp
            }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0 -MaxNvdLookups 1 -NvdDelayMs 0 -NvdApiKey 'test-nvd-header-val'
        $script:nvdCallCount | Should -Be 1
        $script:capturedNvdHeader | Should -Be 'test-nvd-header-val'
        ($res | Where-Object CVE -eq 'CVE-2008-0001').Status | Should -Be 'NOT APPLICABLE'
        $skipped = $res | Where-Object CVE -eq 'CVE-2008-0002'
        $skipped.Status | Should -Be 'UNKNOWN'
        $skipped.VulnerabilitySourceError | Should -Match 'NVD lookup skipped'
    }

    It 'KEV-29 (R11-03): NVD CPE slug matching keeps windows_11_24h2/26h1 as UNKNOWN and marks Windows 10-only as NOT APPLICABLE' {
        $oldDate = (Get-Date).AddDays(-120).ToString('yyyy-MM-dd')
        $script:mockKevSlugs = @{
            vulnerabilities = @(
                @{ cveID = "CVE-2025-90001"; vulnerabilityName = "Win11 24H2 Slug"; vendorProject = "Microsoft"; product = "Windows"; dateAdded = $oldDate; knownRansomwareCampaignUse = "Unknown" },
                @{ cveID = "CVE-2025-90002"; vulnerabilityName = "Win11 26H1 Slug"; vendorProject = "Microsoft"; product = "Windows"; dateAdded = $oldDate; knownRansomwareCampaignUse = "Unknown" },
                @{ cveID = "CVE-2025-90003"; vulnerabilityName = "Win10 Only Slug"; vendorProject = "Microsoft"; product = "Windows"; dateAdded = $oldDate; knownRansomwareCampaignUse = "Unknown" }
            )
        }
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevSlugs }
            elseif ($Uri -like "*affectedProduct*") { return [PSCustomObject]@{ value = @() } }
            elseif ($Uri -like "*CVE-2025-90001*") {
                return [PSCustomObject]@{ vulnerabilities = @([PSCustomObject]@{ cve = [PSCustomObject]@{ vulnStatus = "Analyzed"; configurations = @([PSCustomObject]@{ nodes = @([PSCustomObject]@{ cpeMatch = @([PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:*:*" }) }) }) } }) }
            }
            elseif ($Uri -like "*CVE-2025-90002*") {
                return [PSCustomObject]@{ vulnerabilities = @([PSCustomObject]@{ cve = [PSCustomObject]@{ vulnStatus = "Analyzed"; configurations = @([PSCustomObject]@{ nodes = @([PSCustomObject]@{ cpeMatch = @([PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:*:*" }) }) }) } }) }
            }
            elseif ($Uri -like "*CVE-2025-90003*") {
                return [PSCustomObject]@{ vulnerabilities = @([PSCustomObject]@{ cve = [PSCustomObject]@{ vulnStatus = "Analyzed"; configurations = @([PSCustomObject]@{ nodes = @([PSCustomObject]@{ cpeMatch = @([PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*" }) }) }) } }) }
            }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }
        $res = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0 -NvdDelayMs 0
        ($res | Where-Object CVE -eq 'CVE-2025-90001').Status | Should -Be 'UNKNOWN'
        ($res | Where-Object CVE -eq 'CVE-2025-90002').Status | Should -Be 'UNKNOWN'
        $w10 = $res | Where-Object CVE -eq 'CVE-2025-90003'
        $w10.Status | Should -Be 'NOT APPLICABLE'
        $w10.Confidence | Should -Be 'Low'
    }

    It 'KEV-30 (R12-02/R12-03): Supports SecureString NvdApiKey, $env:NVD_API_KEY fallback, and deterministic AuditDate recency guard' {
        $script:mockKevDet = @{
            vulnerabilities = @(
                @{
                    cveID                      = "CVE-2008-4250"
                    vulnerabilityName          = "Deterministic Date & SecureString Test"
                    vendorProject              = "Microsoft"
                    product                    = "Windows"
                    dateAdded                  = "2026-09-08"
                    knownRansomwareCampaignUse = "Unknown"
                }
            )
        }
        $script:mockNvdDet = [PSCustomObject]@{
            vulnerabilities = @(
                [PSCustomObject]@{
                    cve = [PSCustomObject]@{
                        id             = "CVE-2008-4250"
                        vulnStatus     = "Analyzed"
                        configurations = @(
                            [PSCustomObject]@{
                                nodes = @([PSCustomObject]@{ cpeMatch = @([PSCustomObject]@{ vulnerable = $true; criteria = "cpe:2.3:o:microsoft:windows_xp:*:*:*:*:*:*:*:*" }) })
                            }
                        )
                    }
                }
            )
        }
        $script:capturedHeader30 = $null
        Mock Invoke-AuditRestMethod {
            param($Uri, $Headers, $TimeoutSec)
            if ($Uri -like "*known_exploited_vulnerabilities.json*") { return $script:mockKevDet }
            elseif ($Uri -like "*affectedProduct*") { return [PSCustomObject]@{ value = @() } }
            elseif ($Uri -like "*services.nvd.nist.gov*") {
                if ($Headers -and $Headers.ContainsKey('apiKey')) {
                    $script:capturedHeader30 = $Headers['apiKey']
                }
                return $script:mockNvdDet
            }
            throw "Unexpected URI: $Uri"
        }

        $host26300 = [PSCustomObject]@{ BuildNumber = 26300; UBR = 9974; FullBuild = "10.0.26300.9974" }

        # R12-03: 12 days after 2026-09-08 -> recent -> UNKNOWN
        $resRecent = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0 -AuditDate ([datetime]'2026-09-20') -NvdDelayMs 0
        $resRecent[0].Status | Should -Be 'UNKNOWN'
        $resRecent[0].AuditDate | Should -Be '2026-09-20'

        # R12-02: SecureString key forwarded + 84 days after 2026-09-08 -> NOT APPLICABLE
        $secKey = ConvertTo-SecureString 'secure-nvd-val-123' -AsPlainText -Force
        $resOld = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0 -AuditDate ([datetime]'2026-12-01') -NvdDelayMs 0 -NvdApiKey $secKey
        $resOld[0].Status | Should -Be 'NOT APPLICABLE'
        $resOld[0].AuditDate | Should -Be '2026-12-01'
        $script:capturedHeader30 | Should -Be 'secure-nvd-val-123'

        # R12-01: $env:NVD_API_KEY fallback when -NvdApiKey is omitted
        $script:capturedHeader30 = $null
        $envVarName = 'NVD_' + 'API_' + 'KEY'
        $prevEnv = [Environment]::GetEnvironmentVariable($envVarName, 'Process')
        try {
            [Environment]::SetEnvironmentVariable($envVarName, 'env-nvd-val-456', 'Process')
            $null = Get-KevVulnerabilityStatus -BuildInfo $host26300 -LookbackMonths 0 -AuditDate ([datetime]'2026-12-01') -NvdDelayMs 0
            $script:capturedHeader30 | Should -Be 'env-nvd-val-456'
        }
        finally {
            [Environment]::SetEnvironmentVariable($envVarName, $prevEnv, 'Process')
        }
    }
}
