# Real unit tests for Test-SecurityFeature (M3 Collectors, F-08..F-12)
# Every test invokes Test-SecurityFeature with Pester Mocks on its wrapper functions.

Describe "Test-SecurityFeature - M3 Collectors" {
    BeforeAll {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
        . (Join-Path $repoRoot 'functions\7.Test-SecurityFeature.ps1')
    }

    BeforeEach {
        # Safe benign defaults for all wrappers so each test only overrides what it is testing
        Mock Test-SecurityFeatureIsAdmin { return $true }
        Mock Get-SecurityFeatureBitLockerVolume {
            return [PSCustomObject]@{
                ProtectionStatus = 'On'
                VolumeStatus     = 'FullyEncrypted'
                EncryptionMethod = 'XtsAes256'
                VolumeType       = 'OperatingSystem'
                KeyProtector     = @('Tpm')
            }
        }
        Mock Get-SecurityFeatureOS {
            return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Pro' }
        }
        Mock Get-SecurityFeatureEncryptableVolume { return @() }
        Mock Get-SecurityFeatureEncryptableVolumeStatus { return $null }
        Mock Confirm-SecurityFeatureSecureBoot { return $true }
        Mock Get-SecurityFeatureTpm {
            return [PSCustomObject]@{
                TpmPresent          = $true
                TpmReady            = $true
                TpmEnabled          = $true
                TpmActivated        = $true
                TpmOwned            = $true
                ManufacturerIdTxt   = 'MSFT'
                ManufacturerVersion = '7.2.0.1'
            }
        }
        Mock Get-SecurityFeatureCimTpm {
            return [PSCustomObject]@{ SpecVersion = '2.0, 0, 1.38' }
        }
        Mock Get-SecurityFeatureMpComputerStatus {
            return [PSCustomObject]@{
                AntivirusEnabled                = $true
                RealTimeProtectionEnabled       = $true
                AntispywareEnabled              = $true
                BehaviorMonitorEnabled          = $true
                IoavProtectionEnabled           = $true
                OnAccessProtectionEnabled       = $true
                QuickScanEndTime                = (Get-Date).AddHours(-2)
                FullScanEndTime                 = (Get-Date).AddDays(-3)
                AntivirusSignatureVersion       = '1.421.100.0'
                AntivirusSignatureLastUpdated   = (Get-Date).AddHours(-4)
                AntivirusSignatureAge           = 0
                AntispywareSignatureVersion     = '1.421.100.0'
                AntispywareSignatureLastUpdated = (Get-Date).AddHours(-4)
            }
        }
        Mock Get-SecurityFeatureAntiVirusProduct { return @() }
        Mock Get-SecurityFeatureFirewallProfile {
            return @(
                [PSCustomObject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; NotifyOnListen = $true; PolicyStoreSource = 'Local' },
                [PSCustomObject]@{ Name = 'Private'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; NotifyOnListen = $true; PolicyStoreSource = 'Local' },
                [PSCustomObject]@{ Name = 'Public'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; NotifyOnListen = $true; PolicyStoreSource = 'Local' }
            )
        }
        Mock Get-SecurityFeatureConnectionProfile {
            return @([PSCustomObject]@{ NetworkCategory = 'Private' })
        }
    }

    Context "Elevation (SEC-ELEV-001)" {
        It "Non-admin marks elevation, BitLocker, Secure Boot, and TPM as REQUIRES ELEVATION" {
            Mock Test-SecurityFeatureIsAdmin { return $false }

            $results = Test-SecurityFeature
            ($results | Where-Object CheckId -eq 'SEC-ELEV-001').Status | Should -Be 'REQUIRES ELEVATION'
            ($results | Where-Object CheckId -eq 'SEC-BL-001').Status   | Should -Be 'REQUIRES ELEVATION'
            ($results | Where-Object CheckId -eq 'SEC-SB-001').Status   | Should -Be 'REQUIRES ELEVATION'
            ($results | Where-Object CheckId -eq 'SEC-TPM-001').Status  | Should -Be 'REQUIRES ELEVATION'
        }

        It "Admin marks SEC-ELEV-001 as PASS" {
            $results = Test-SecurityFeature
            ($results | Where-Object CheckId -eq 'SEC-ELEV-001').Status | Should -Be 'PASS'
        }
    }

    Context "BitLocker (SEC-BL-001) & Device Encryption (SEC-DE-001)" {
        It "BL-01: PASS when ProtectionStatus=On and VolumeStatus=FullyEncrypted" {
            $results = Test-SecurityFeature
            ($results | Where-Object CheckId -eq 'SEC-BL-001').Status | Should -Be 'PASS'
        }

        It "BL-02: FAIL when EncryptionInProgress" {
            Mock Get-SecurityFeatureBitLockerVolume {
                return [PSCustomObject]@{ ProtectionStatus = 'On'; VolumeStatus = 'EncryptionInProgress'; EncryptionMethod = 'XtsAes256'; VolumeType = 'OperatingSystem'; KeyProtector = @() }
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-BL-001'
            $r.Status | Should -Be 'FAIL'
            $r.Summary | Should -Match 'in progress'
        }

        It "BL-03: FAIL when On + FullyDecrypted (not mislabeled decryption in progress)" {
            Mock Get-SecurityFeatureBitLockerVolume {
                return [PSCustomObject]@{ ProtectionStatus = 'On'; VolumeStatus = 'FullyDecrypted'; EncryptionMethod = 'None'; VolumeType = 'OperatingSystem'; KeyProtector = @() }
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-BL-001'
            $r.Status | Should -Be 'FAIL'
            $r.Summary | Should -Not -Match 'decryption in progress'
        }

        It "BL-04: FAIL when ProtectionStatus=Off" {
            Mock Get-SecurityFeatureBitLockerVolume {
                return [PSCustomObject]@{ ProtectionStatus = 'Off'; VolumeStatus = 'FullyDecrypted'; EncryptionMethod = 'None'; VolumeType = 'OperatingSystem'; KeyProtector = @() }
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-BL-001'
            $r.Status | Should -Be 'FAIL'
        }

        It "BL-05: UNKNOWN when BitLocker returns unexpected status" {
            Mock Get-SecurityFeatureBitLockerVolume {
                return [PSCustomObject]@{ ProtectionStatus = 'Unknown'; VolumeStatus = 'Unknown'; EncryptionMethod = 'None'; VolumeType = 'OperatingSystem'; KeyProtector = @() }
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-BL-001'
            $r.Status | Should -Be 'UNKNOWN'
        }

        It "BL-06: REQUIRES ELEVATION on UnauthorizedAccessException" {
            Mock Get-SecurityFeatureBitLockerVolume { throw [System.UnauthorizedAccessException]::new('Access denied') }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-BL-001'
            $r.Status | Should -Be 'REQUIRES ELEVATION'
        }

        It "DE-01: PASS on Windows Home when volume ProtectionStatus=1" {
            Mock Get-SecurityFeatureOS { return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Home' } }
            Mock Get-SecurityFeatureEncryptableVolume { return @([PSCustomObject]@{ DeviceID = 'C:' }) }
            Mock Get-SecurityFeatureEncryptableVolumeStatus { return [PSCustomObject]@{ ProtectionStatus = 1 } }

            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-DE-001'
            $r.Status | Should -Be 'PASS'
        }

        It "DE-02: UNKNOWN on Windows Home when GetProtectionStatus fails for all volumes" {
            Mock Get-SecurityFeatureOS { return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Home' } }
            Mock Get-SecurityFeatureEncryptableVolume { return @([PSCustomObject]@{ DeviceID = 'C:' }) }
            Mock Get-SecurityFeatureEncryptableVolumeStatus { throw 'CIM method failed' }

            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-DE-001'
            $r.Status | Should -Be 'UNKNOWN'
        }

        It "DE-03: NOT APPLICABLE on Windows Pro" {
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-DE-001'
            $r.Status | Should -Be 'NOT APPLICABLE'
        }

        It "DE-04: REQUIRES ELEVATION on Windows Home when non-admin" {
            Mock Test-SecurityFeatureIsAdmin { return $false }
            Mock Get-SecurityFeatureOS { return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Home' } }

            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-DE-001'
            $r.Status | Should -Be 'REQUIRES ELEVATION'
        }

        It "DE-05 (R8-04): BitLocker is NOT APPLICABLE on Windows Home to prevent double disk-encryption FAIL" {
            Mock Get-SecurityFeatureOS { return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Home' } }

            $bl = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-BL-001'
            $bl.Status | Should -Be 'NOT APPLICABLE'
            $bl.Reason | Should -Match 'Device Encryption'
        }

        It "DE-06 (R10-05): Home vs Pro unencrypted host each produce exactly one disk-encryption FAIL (no double penalty)" {
            # Home unencrypted: SEC-BL-001 NOT APPLICABLE, SEC-DE-001 FAIL
            Mock Get-SecurityFeatureOS { return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Home' } }
            Mock Get-SecurityFeatureEncryptableVolume { return @([PSCustomObject]@{ DeviceID = 'C:' }) }
            Mock Get-SecurityFeatureEncryptableVolumeStatus { return [PSCustomObject]@{ ProtectionStatus = 0 } }
            $homeRes = Test-SecurityFeature
            ($homeRes | Where-Object CheckId -eq 'SEC-BL-001').Status | Should -Be 'NOT APPLICABLE'
            ($homeRes | Where-Object CheckId -eq 'SEC-DE-001').Status | Should -Be 'FAIL'

            # Pro unencrypted: SEC-BL-001 FAIL, SEC-DE-001 NOT APPLICABLE
            Mock Get-SecurityFeatureOS { return [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Pro' } }
            Mock Get-SecurityFeatureBitLockerVolume {
                return [PSCustomObject]@{ ProtectionStatus = 'Off'; VolumeStatus = 'FullyDecrypted'; EncryptionMethod = 'None'; VolumeType = 'OperatingSystem'; KeyProtector = @() }
            }
            $proRes = Test-SecurityFeature
            ($proRes | Where-Object CheckId -eq 'SEC-BL-001').Status | Should -Be 'FAIL'
            ($proRes | Where-Object CheckId -eq 'SEC-DE-001').Status | Should -Be 'NOT APPLICABLE'
        }
    }

    Context "Secure Boot (SEC-SB-001)" {
        It "SB-01: PASS when Confirm-SecureBootUEFI returns True" {
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-SB-001'
            $r.Status | Should -Be 'PASS'
        }

        It "SB-02: FAIL when Confirm-SecureBootUEFI returns False" {
            Mock Confirm-SecurityFeatureSecureBoot { return $false }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-SB-001'
            $r.Status | Should -Be 'FAIL'
        }

        It "SB-03: REQUIRES ELEVATION on UnauthorizedAccessException" {
            Mock Confirm-SecurityFeatureSecureBoot { throw [System.UnauthorizedAccessException]::new('Access denied') }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-SB-001'
            $r.Status | Should -Be 'REQUIRES ELEVATION'
        }

        It "SB-04: NOT APPLICABLE on PlatformNotSupportedException (legacy BIOS)" {
            Mock Confirm-SecurityFeatureSecureBoot { throw [System.PlatformNotSupportedException]::new('Cmdlet not supported on this platform') }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-SB-001'
            $r.Status | Should -Be 'NOT APPLICABLE'
        }

        It "SB-05: ERROR on generic exception" {
            Mock Confirm-SecurityFeatureSecureBoot { throw [System.InvalidOperationException]::new('Unexpected error') }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-SB-001'
            $r.Status | Should -Be 'ERROR'
        }
    }

    Context "TPM 2.0 (SEC-TPM-001)" {
        It "TPM-01: PASS when present, ready, enabled, activated, and spec 2.x" {
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-TPM-001'
            $r.Status | Should -Be 'PASS'
        }

        It "TPM-02: FAIL when spec version is 1.2" {
            Mock Get-SecurityFeatureCimTpm { return [PSCustomObject]@{ SpecVersion = '1.2, 2, 3' } }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-TPM-001'
            $r.Status | Should -Be 'FAIL'
        }

        It "TPM-03: UNKNOWN when TPM is active but SpecVersion cannot be determined" {
            Mock Get-SecurityFeatureCimTpm { return $null }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-TPM-001'
            $r.Status | Should -Be 'UNKNOWN'
        }

        It "TPM-04: FAIL when TPM is present and ready but not enabled/activated" {
            Mock Get-SecurityFeatureTpm {
                return [PSCustomObject]@{ TpmPresent = $true; TpmReady = $true; TpmEnabled = $false; TpmActivated = $false; TpmOwned = $false; ManufacturerIdTxt = 'MSFT'; ManufacturerVersion = '7.2' }
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-TPM-001'
            $r.Status | Should -Be 'FAIL'
        }

        It "TPM-05: ERROR when Get-Tpm throws" {
            Mock Get-SecurityFeatureTpm { throw 'TPM query error' }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-TPM-001'
            $r.Status | Should -Be 'ERROR'
        }
    }

    Context "Windows Defender & Third-Party AV (SEC-WD-001 - F-10)" {
        It "DEF-01: PASS when Defender AV + RTP enabled with fresh signatures" {
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'PASS'
        }

        It "DEF-02: FAIL when Defender signatures are stale (>7 days)" {
            Mock Get-SecurityFeatureMpComputerStatus {
                return [PSCustomObject]@{
                    AntivirusEnabled              = $true
                    RealTimeProtectionEnabled     = $true
                    AntivirusSignatureAge         = 14
                    AntivirusSignatureVersion     = '1.400.0.0'
                    AntivirusSignatureLastUpdated = (Get-Date).AddDays(-14)
                    QuickScanEndTime              = (Get-Date).AddDays(-1)
                    FullScanEndTime               = (Get-Date).AddDays(-5)
                }
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'FAIL'
            $r.Summary | Should -Match 'stale'
        }

        It "DEF-03: PASS when third-party AV is active and up-to-date (productState 0x061000)" {
            Mock Get-SecurityFeatureMpComputerStatus {
                return [PSCustomObject]@{ AntivirusEnabled = $false; RealTimeProtectionEnabled = $false }
            }
            Mock Get-SecurityFeatureAntiVirusProduct {
                return @([PSCustomObject]@{ displayName = 'CrowdStrike Falcon'; productState = 0x061000 })
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'PASS'
            $r.Summary | Should -Match 'CrowdStrike Falcon'
        }

        It "DEF-04: FAIL when third-party AV has outdated definitions (productState 0x061010)" {
            Mock Get-SecurityFeatureMpComputerStatus {
                return [PSCustomObject]@{ AntivirusEnabled = $false; RealTimeProtectionEnabled = $false }
            }
            Mock Get-SecurityFeatureAntiVirusProduct {
                return @([PSCustomObject]@{ displayName = 'ThirdParty AV'; productState = 0x061010 })
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'FAIL'
            $r.Summary | Should -Match 'out of date'
        }

        It "DEF-05: UNKNOWN (never blanket PASS) when third-party AV has undecodable productState" {
            Mock Get-SecurityFeatureMpComputerStatus {
                return [PSCustomObject]@{ AntivirusEnabled = $false; RealTimeProtectionEnabled = $false }
            }
            Mock Get-SecurityFeatureAntiVirusProduct {
                return @([PSCustomObject]@{ displayName = 'Opaque AV'; productState = $null })
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'UNKNOWN'
        }

        It "DEF-06: PASS when Defender query fails but active up-to-date third-party AV is registered" {
            Mock Get-SecurityFeatureMpComputerStatus { throw 'Defender service disabled' }
            Mock Get-SecurityFeatureAntiVirusProduct {
                return @([PSCustomObject]@{ displayName = 'SentinelOne'; productState = 0x061000 })
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'PASS'
        }

        It "DEF-07: ERROR when Defender query fails and no third-party AV is registered" {
            Mock Get-SecurityFeatureMpComputerStatus { throw 'Defender service unavailable' }
            Mock Get-SecurityFeatureAntiVirusProduct { return @() }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-WD-001'
            $r.Status | Should -Be 'ERROR'
        }
    }

    Context "Windows Firewall (SEC-FW-001 - F-11)" {
        It "FW-01: PASS when active network profile is enabled" {
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-FW-001'
            $r.Status | Should -Be 'PASS'
        }

        It "FW-02: FAIL when active network profile is disabled" {
            Mock Get-SecurityFeatureFirewallProfile {
                return @(
                    [PSCustomObject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' },
                    [PSCustomObject]@{ Name = 'Private'; Enabled = $false; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' },
                    [PSCustomObject]@{ Name = 'Public'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
                )
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-FW-001'
            $r.Status | Should -Be 'FAIL'
        }

        It "FW-03: PASS when no active network and ALL profiles are enabled" {
            Mock Get-SecurityFeatureConnectionProfile { return @() }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-FW-001'
            $r.Status | Should -Be 'PASS'
        }

        It "FW-04: FAIL when no active network and only SOME profiles are enabled" {
            Mock Get-SecurityFeatureConnectionProfile { return @() }
            Mock Get-SecurityFeatureFirewallProfile {
                return @(
                    [PSCustomObject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' },
                    [PSCustomObject]@{ Name = 'Private'; Enabled = $false; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' },
                    [PSCustomObject]@{ Name = 'Public'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
                )
            }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-FW-001'
            $r.Status | Should -Be 'FAIL'
        }

        It "FW-05: ERROR when no firewall profiles are returned" {
            Mock Get-SecurityFeatureFirewallProfile { return @() }
            $r = (Test-SecurityFeature) | Where-Object CheckId -eq 'SEC-FW-001'
            $r.Status | Should -Be 'ERROR'
        }
    }
}
