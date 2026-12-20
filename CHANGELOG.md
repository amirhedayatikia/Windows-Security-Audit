# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Remote / Fleet Audit Foundation (`RM0`: `RA-01`, `RA-02`, `RA-04`)**: Added `Get-AuditExecutionContext` (`SYSTEM` / `Administrator` / `StandardUser` + 32-bit-on-64-bit incomplete guard) and `ConvertTo-AuditFact` (`win11-cve-audit-facts-v1` UTF-8 JSON without BOM); added `-Mode Local|Collect`, `-Quiet`, `-OutputPath -` (stdout), `-InventoryMode Full|Summary|Hashed|None`, `-Transport`, and exit code `3` (unhandled tool error) to `win11-cve-audit.ps1`.
- **KEV `NOT APPLICABLE` Confirmation & Guards (`R10-02`, `R11-01..03`, `R12-01..03`, `R13-01`)**: Added NVD API v2.0 secondary confirmation for legacy CVEs absent from MSRC SUG (0 rows, with optional `-NvdApiKey` accepting `[SecureString]` or `$env:NVD_API_KEY`, plain-string/unsupported-type warnings, polite delay, and per-run `-MaxNvdLookups` cap exposed on `win11-cve-audit.ps1` and `New-AuditReport`), plus MSRC older-OS-family and strictly older versioned OS build-line classification as `NOT APPLICABLE` (`Low` confidence) with explicit provenance notes and a deterministic `-AuditDate` 45-day recency guard (recent KEVs stay `UNKNOWN`).
- **Public Architecture Summary & Badges (`README.md`)**: Added CI and PowerShell Gallery badges, `Install-Module` instructions, and an Architecture & Verdict Rules overview.

### Changed
- **Standard-User Completeness (`R10-01`)**: Marks any run with `REQUIRES ELEVATION` security or Windows Update checks as `Audit incomplete` (`AUDIT_INCOMPLETE`, exit code `2` with `-ExitOnCriticalFindings`) rather than `No critical findings`.
- **Windows 11 Home Device Encryption (`R10-04`)**: Notes Microsoft hardware prerequisites (`TPM 2.0 / Modern Standby`) in `SEC-DE-001` remediation text.
- **Release & CI Hardening (`R10-03`, `R9-04`)**: Stable tags now fail if `PSGALLERY_API_KEY` is missing; SHA-pinned GitHub Actions (`actions/checkout`, `actions/upload-artifact`) across workflows.
- **Unit Test Suite (`R10-05`, `R11-01..03`)**: Added tests for elevation `AUDIT_INCOMPLETE`, mixed driver/security WU counts, Home-vs-Pro disk encryption, KEV recency guard, NVD cap/API key/CPE slugs, and Windows Server 2025 older-generation matching (run `.\run-tests.ps1`).

---

## [1.2.1-beta.3] - 2026-12-06 (PSGallery: `1.2.1-beta3`)

### Added
- **PowerShell Gallery Publishing**: Automated `Publish-Module` in `.github/workflows/release.yml` via GitHub Environment `psgallery` (published `win11-cve-audit` `1.2.1-beta3`).
- **Unknown KEV Visibility (`R8-01`)**: Dedicated `KEV Vulnerabilities (Unknown)` Executive Summary row, Overall-line mention, `-2` (cap `-10`) score deduction, and `Unknown KEV reasons` subsection.

### Changed
- **Coverage & Scoring (`R8-02`)**: Excludes `SEC-ELEV-001` from control coverage denominator and suppresses numeric posture score when coverage `< 100%`.
- **Windows Update Driver Separation (`R8-03`)**: Separates pure optional driver updates (`Pending Driver Updates (Informational)`) from security/quality Windows Updates.
- **Windows 11 Home Disk Encryption (`R8-04`)**: Marks `SEC-BL-001` `NOT APPLICABLE` on Home (preventing double disk-encryption FAIL) and provides check-specific remediation text.
- **Remediation Safety (`R8-05`)**: Removed third-party `PSWindowsUpdate -AutoReboot` recommendation in favor of built-in Settings > Windows Update.
- **MSIX Publisher Readability (`R8-06`)**: Shortens X.509 certificate subjects to `O=` / `CN=` in the Markdown Installed Applications table.

### Fixed
- **Release Gate Hardening (`R9-01`, `R9-02`, `R9-04`, `R9-05`)**: Added tag-vs-manifest verification, Windows PowerShell 5.1 Pester `6.2.0` release gate, job-scoped `contents: write`, and `Test-ModuleManifest` before publishing.

---

## [1.2.1-beta.1] - 2026-12-06 (PSGallery: `1.2.1-beta1`)

### Added
- **Real Unit Test Suite (115 tests across 9 files)**: Rewrote `tests/SecurityFeature.Tests.ps1` (34 tests invoking `Test-SecurityFeature` via mockable wrappers) and `tests/Report.Tests.ps1` (23 hermetic tests invoking `Get-AuditData`, `Get-AuditCount`, `New-AuditReport`, and entry-script AST contract). Added `tests/Helpers.Tests.ps1` (`Compare-Version`, `Get-SupportLifecycleStatus`, `Get-AppCveStatus`, `Invoke-AuditRestMethod`, `Get-AuditModuleVersion`), KEV max-fixed-build/pagination/shared-branch/`productStatus`/malformed-date tests (`KEV-01..KEV-22`), ARM64 build info, and WU reboot-pending/access-denied tests.
- **Committed Live MSRC SUG Fixtures with Provenance (`R-01`, `R6-01`, `R7-01`)**: Added `tests/fixtures/msrc-sug-sample.json` (`CVE-2026-96951` proving identical `KB5127648` / UBR `9711` across `24H2`/`25H2`/`26H2`) and `tests/fixtures/msrc-sug-statuses-and-branches.json` (`CVE-2026-68820`, `CVE-2024-21338` `22H2`/`23H2`, and verbatim MSRC `productStatus` enum samples) with `_provenance` metadata.
- **CLI Enhancements (`win11-cve-audit.ps1`)**: Added `[CmdletBinding()]` (fixing `-Verbose`), `-Format Markdown|JSON`, `-NonInteractive`, `[ValidateRange(0, 120)][int]$LookbackMonths = 12`, and distinct exit codes (`0` = clean, `1` = critical findings, `2` = audit incomplete) via `Get-LastAuditResult`.
- **Inventory Failure Tracking & Cross-Source Dedupe Metadata (`F-15`, `R6-07`, `R7-05`)**: `Get-LocalSoftwareInventory` records `Coverage.FailedSources`, `UniqueAppCount`, `CrossSourceDuplicateCount`, and attaches `NormalizedKey` / `DuplicateOf` (deterministic tie-breaking) while preserving per-source transparency.
- **Build Info Coverage (`F-16`)**: Added ARM64 (`12`) architecture mapping and `DisplayVersion` registry lookup in `Get-WindowsBuildInfo`.
- **Automated GitHub Release Workflow (`.github/workflows/release.yml`)**: Automatically runs PSScriptAnalyzer + Pester 6.2.0 gate, packages clean runtime ZIP + `SHA256SUMS.txt`, and publishes GitHub Releases on `v*` tags.

### Changed
- **Audit Completeness (`Get-AuditData`)**: Forces `AuditComplete = $false` whenever any collector fails (`CollectionFailures.Count -gt 0`), including null build/features/WU/winget, empty inventory, skipped KEV, or MSRC SUG API lookup errors; surfaces all failures in Markdown and JSON `auditMetadata.auditErrors`.
- **KEV Matching (`Get-KevVulnerabilityStatus`)**: Selects the **maximum** `[version]` fixed build for the installed build line (`High` confidence); falls back by UBR-only comparison within documented Windows 11 enablement-package shared servicing branches (`22631->22621`, `26200->26100`, `26300->26200/26100`, `Medium` confidence, strict cross-branch isolation); normalizes real MSRC SUG snake_case `productStatus` (`fixed`, `known_not_affected`, `known_affected`, `under_investigation`); scopes both affected and not-affected tracking to the host build line; restores OData `@odata.nextLink` pagination; rejects missing UBR; guards malformed `dateAdded`; defaults `-LookbackMonths` to `12`.
- **Security Feature Collectors (`Test-SecurityFeature`, `R-03`/`F-21`)**: Adopted `New-AssessmentResult` across all 7 checks, extracted mockable wrappers, and refactored into 7 focused per-feature helper functions (`Get-ElevationAssessment`, `Get-BitLockerAssessment`, `Get-DeviceEncryptionAssessment`, `Get-SecureBootAssessment`, `Get-TpmAssessment`, `Get-DefenderAssessment`, `Get-FirewallAssessment`).
- **Dynamic Manifest Version (`R6-06`)**: Added `Get-AuditModuleVersion` reading `ModuleVersion` once from `win11-cve-audit.psd1` for HTTP User-Agent and report footers.
- **Module Exports (`R-04`)**: Removed dead `functions/12.Get-WingetUpdateStructured.ps1`; aligned `win11-cve-audit.psd1` and `win11-cve-audit.psm1` to export the same 21 functions; fixed `LicenseUri` to `/blob/master/LICENSE`.
- **Documentation (`README.md`, `R6-09`)**: Added explicit outbound-data disclosure, inventory sensitivity note, Medium-confidence servicing-branch rule, and `NOT ASSESSED` App CVE policy.
- **CI Pipeline (`.github/workflows/powershell.yml`)**: Both `pwsh` 7 and Windows PowerShell 5.1 jobs install/import Pester 6.2.0 with `-ErrorAction Stop` and run all tests via `Invoke-Pester -Path tests`; integration test asserts the actual OS `BuildNumber`.

### Fixed
- **Defender (`F-10`)**: Decodes SecurityCenter2 `productState` (`0x1000` enabled, `0x0010` out-of-date) instead of blanket third-party PASS; checks signature freshness (>7 days -> `FAIL`); fixes `QuickScanEndTime`/`FullScanEndTime`; queries SecurityCenter2 even when `Get-MpComputerStatus` throws.
- **Firewall (`F-11`)**: No-active-network fallback now requires all profiles enabled for `PASS`.
- **Secure Boot (`F-12`)**: `PlatformNotSupportedException` (legacy BIOS) returns `NOT APPLICABLE`.
- **TPM (`F-08`) & BitLocker/DE (`F-09`)**: Unknown TPM spec version returns `UNKNOWN`; fixed `FullyDecrypted` wording; Home Device Encryption gates on elevation (`REQUIRES ELEVATION` for standard users) and returns `UNKNOWN` on unreadable status.
- **Windows Update (`F-18`)**: Reboot-pending with 0 updates returns `AFFECTED`; access denied returns `REQUIRES ELEVATION`; WU `NOT AFFECTED` no longer inflates KEV `NOT AFFECTED`.
- **Lifecycle, App CVE & Version Helpers (`F-23`, `R6-08`, `R7-06`)**: Fixed `eol: false` in `Get-SupportLifecycleStatus` to return `PASS`; fixed `Get-AppCveStatus` (`N/A` version -> `NOT ASSESSED`, CPE 2.3 escaping, malformed NVD JSON -> `ERROR`); upgraded `Compare-Version` to `BigInteger` + SemVer pre-release ordering.
- **Single-Row Markdown Tables (`CI-01`)**: Fixed `AddTable` in `Write-AuditReportMarkdown` so 1-row tables do not unwrap into 1-column lines (`REP-08`).
- **WinGet Inventory & Upgrade Parsers (`CI-02`, `CI-03`)**: Fixed `Version` column boundary at `Available`; updated `Invoke-WingetProcess` with `--source winget --disable-interactivity --accept-source-agreements`, 120s timeout, `\r` spinner stripping, and 4-column parsing.
- **Report Date & Timestamp Formatting (`CI-04`)**: Normalized KEV `Date Added` to `yyyy-MM-dd` and Data Sources timestamps to `yyyy-MM-dd HH:mm`.

---

## [1.2.0] - 2026-11-29

### Added
- **JSON Report Format** (`-Format JSON` parameter): Canonical machine-readable report following schema `win11-cve-audit-report-v1` with full assessment data, executive summary, data sources, limitations, and remediation actions
- **JSON Schema Documentation** (`docs/JSON-SCHEMA.md`): Complete schema definition for programmatic report consumption
- **Phase 1-7 Evidence Document** (`docs/PHASE-1-7-EVIDENCE.md`): Comprehensive evidence linking code to implementation requirements
- **Security Posture Scoring** in executive summary: Critical issues count includes FAIL, VULNERABLE, PendingWindowsUpdates, AvailableWingetUpdates, ERROR, UNKNOWN, REQUIRES ELEVATION
- **Windows 11 Home Device Encryption Check** (SEC-DE-001): Via `Win32_EncryptableVolume` CIM class
- **WinGet Scope Detection**: Separate `--scope user` and `--scope machine` queries with proper labeling
- **TPM SpecVersion**: Authoritative `Win32_Tpm.SpecVersion` via CIM with fallback to `ManufacturerVersionFull20`
- **Secure Boot Typed Exception Handling**: `UnauthorizedAccessException` and `CmdletInvocationException` with inner exception inspection
- **Firewall Effective Policy**: ActiveStore (`Get-NetFirewallProfile -PolicyStoreSource ActiveStore`) + `Get-NetConnectionProfile` for active network categories
- **WinGet Structured API**: `Microsoft.WinGet.Client` module integration with console fallback

### Changed
- **Executive Summary Logic**: Separate counters for `PendingWindowsUpdates` and `AvailableWingetUpdates` (no longer shared AFFECTED)
- **KEV Failure Handling**: Try/catch with explicit `$auditComplete = false`, executive summary shows "Audit incomplete" with error details
- **Critical Assessment Logic**: Now includes ERROR, UNKNOWN, and REQUIRES ELEVATION in critical issues count
- **Windows Build Info**: Validates UBR before KEV matching (throws on missing), returns edition, architecture, channel
- **Module Manifest**: Author corrected to "Amir Hedayatikia", valid GUID, version 1.2.0
- **WinGet Parser**: "No installed package found matching input criteria" → NoUpdates (not ParseError)
- **Report Version**: Updated to 1.2.0 in footer and module manifest

### Fixed
- **WinGet False-Success**: 7 explicit statuses (UpdatesAvailable, NoUpdates, Unavailable, ExecutionFailed, SourceError, ParseError, Unknown) — never equates failed check with clean result
- **KEV Verdicts**: Missing fix metadata → UNKNOWN (never NOT AFFECTED); affected product with no fix metadata = UNKNOWN
- **Build Validation**: Missing UBR throws before KEV matching (no silent zero)
- **Firewall Policy**: Uses ActiveStore for effective policy, maps active network categories to firewall profiles
- **Secure Boot**: Typed exception handling (UnauthorizedAccessException, CmdletInvocationException with inner inspection)
- **TPM SpecVersion**: Win32_Tpm CIM class with fallback
- **WinGet Scope**: Separate user/machine queries instead of defaulting to Machine
- **CI Test Recursion**: Removed Pester import from test files; workflow imports Pester once before running tests
- **Test String Assertions**: Fixed to match actual function output ('upgrades' vs 'updates', 'not available' vs 'not found')
- **Integration Test Artifact Path**: Uses `${{ runner.temp }}` for GitHub Actions compatibility

### Security
- All assessments remain read-only; no system modifications
- No sensitive data (recovery keys, credentials) in reports
- TLS 1.2+ enforced for all HTTPS via `Invoke-AuditRestMethod`
- UNKNOWN/ERROR/NOT ASSESSED/REQUIRES ELEVATION never presented as clean results

---

## [1.1.0] - 2026-11-26

### Added
- **Structured WinGet Result**: 7 explicit statuses (UpdatesAvailable, NoUpdates, Unavailable, ExecutionFailed, SourceError, ParseError, Unknown)
- **Evidence-Based KEV Verdicts**: PATCHED/PATCHED(inherited)/VULNERABLE/VULNERABLE(inherited)/NOT AFFECTED/UNKNOWN with confidence scoring (High/Medium/Low)
- **Build/UBR Validation**: Throws on missing build number or UBR before KEV matching
- **Confidence Scoring**: High (direct MSRC fix metadata), Medium (servicing family inheritance), Low (limited metadata)
- **Expanded Report Sections**: 10 sections including Executive Summary, System Info, Security Features, Installed Apps, KEV Coverage, winget Updates, Pending Windows Updates, Coverage/Limitations, Data Sources/Timestamps, Recommended Actions
- **Executive Summary**: Outcome counts, "Audit incomplete" / "N critical findings" / "No critical findings"
- **Coverage/Limitations Table**: Explicit table of what is/isn't covered
- **Data Sources & Timestamps**: Provenance for every data source
- **Recommended Actions**: Priority remediation guidance
- **Pester Unit Tests**: 13 tests (Verify-P01, Verify-Winget) with CI fixtures
- **GitHub Actions CI**: Pester tests, linting, syntax validation, integration test job

### Changed
- **Module Exports**: Added Get-WingetUpdate, Test-SecurityFeature, Get-PendingWindowsUpdate, Get-SupportLifecycleStatus, Get-ReleaseChannelStatus, Get-WingetUpdateStructured
- **Report Structure**: 10 sections with evidence-based verdicts
- **README**: Complete rewrite with all 10 sections, usage, validation matrix

---

## [1.0.0] - 2026-11-15

### Added
- Initial release: Windows 11 CVE security audit tool
- CISA KEV catalog integration with MSRC SUG API v2.0
- Windows build information (build, UBR, edition, architecture)
- Multi-source application inventory (Registry, winget, MSIX/AppX)
- Security feature checks: BitLocker, Secure Boot, TPM, Defender, Firewall
- winget update checking via console parsing
- Markdown report generation
- GitHub Actions CI with PSScriptAnalyzer

---

## Legend

- **Added** for new features
- **Changed** for changes in existing functionality
- **Fixed** for bug fixes
- **Security** for vulnerability fixes
- **Removed** for deprecated features