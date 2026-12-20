# Windows 11 CVE Security Audit

[![CI](https://github.com/amirhedayatikia/Windows-Security-Audit/actions/workflows/powershell.yml/badge.svg)](https://github.com/amirhedayatikia/Windows-Security-Audit/actions/workflows/powershell.yml)
[![PowerShell Gallery](https://img.shields.io/powershellgallery/v/win11-cve-audit?include_prereleases&label=PSGallery)](https://www.powershellgallery.com/packages/win11-cve-audit)
[![Security Policy](https://img.shields.io/badge/Security-Policy-blue)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue)](https://learn.microsoft.com/powershell)
[![Repository](https://img.shields.io/badge/GitHub-amirhedayatikia%2FWindows--Security--Audit-blue)](https://github.com/amirhedayatikia/Windows-Security-Audit)

A portable, read-only security audit tool and report generator for Windows 11 systems.

**Repository**: [amirhedayatikia/Windows-Security-Audit](https://github.com/amirhedayatikia/Windows-Security-Audit)
**License**: [MIT](LICENSE)

## What this audit checks

1. **Executive Summary** — High-level counts: passed/failed/unknown checks, vulnerable KEV entries, pending updates
2. **System Information** — OS version, build, UBR, architecture, edition, install/boot dates
3. **Security Features** — Evidence-based assessment of:
   - BitLocker (system volume encryption state)
   - Secure Boot (UEFI state)
   - TPM 2.0 (present, ready, enabled, activated, spec version)
   - Windows Defender (AV enabled, real-time protection, signature freshness)
   - Windows Firewall (active profiles, default actions)
   - Administrator privilege detection (explicit REQUIRES ELEVATION status)
4. **Installed Applications** — Multi-source inventory:
   - Registry (HKLM x64/x86, HKCU)
   - winget repository
   - MSIX/AppX (current user)
   - Deduplication by (Id, Scope, Architecture) — not display name
   - Coverage metadata (source counts)
5. **CISA KEV Coverage** — Every Microsoft Windows KEV entry from the lookback window (default: 12 months, use `-LookbackMonths 0` for all historical entries), with per-CVE verdict:
   - PATCHED / VULNERABLE / NOT AFFECTED / NOT APPLICABLE / UNKNOWN
   - Confidence scoring: High (direct MSRC fix metadata), Medium (shared servicing branch), Low (absence-based `NOT APPLICABLE` via MSRC older-OS/older-branch scope or NVD API v2.0 secondary confirmation for legacy CVEs, or `UNKNOWN`)
   - Fixed build (maximum fixed build for the installed build line), KB article, ransomware flag, CVSS, severity
6. **Available Updates (winget)** — Structured outcome: UpdatesAvailable / NoUpdates / Unavailable / ExecutionFailed / SourceError / ParseError / Unknown
7. **Pending Windows Updates** — Windows Update Agent COM scan (read-only):
   - Applicable updates with Title, KB, Category, Severity, Download Size
   - Pending reboot detection (SystemInfo COM + registry)
   - Outcome: AFFECTED / NOT AFFECTED / ERROR
8. **Assessment Coverage and Limitations** — Explicit table of what is/isn't covered
9. **Data Sources and Timestamps** — Provenance for every data source
10. **Recommended Actions** — Priority remediation guidance for failed checks, vulnerable KEV entries, pending Windows Updates, winget updates

## Usage

### Quick Run
```powershell
# Run directly with PowerShell
powershell.exe -ExecutionPolicy Bypass -File win11-cve-audit.ps1
```

### With Options
```powershell
# Custom output path and KEV lookback window (default: 12 months; 0 = all historical)
powershell.exe -ExecutionPolicy Bypass -File win11-cve-audit.ps1 -OutputPath ".\my-report.md" -LookbackMonths 12

# JSON output (schema win11-cve-audit-report-v1)
powershell.exe -ExecutionPolicy Bypass -File win11-cve-audit.ps1 -OutputPath ".\my-report.json" -Format JSON -NonInteractive

# CI/automation mode with distinct exit codes (0 = clean, 1 = findings, 2 = audit incomplete)
powershell.exe -ExecutionPolicy Bypass -File win11-cve-audit.ps1 -NonInteractive -ExitOnCriticalFindings

# Optional NVD API key for legacy KEV fallback (prefer $env:NVD_API_KEY so the key stays out of shell history)
$env:NVD_API_KEY = "<your-nvd-api-key>"
powershell.exe -ExecutionPolicy Bypass -File win11-cve-audit.ps1 -NonInteractive -MaxNvdLookups 10 -NotApplicableMinAgeDays 45

# Endpoint-only facts collection for SSH / MDM / GPO pipelines (win11-cve-audit-facts-v1 JSON on stdout)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File win11-cve-audit.ps1 -Mode Collect -Quiet -OutputPath - | ConvertFrom-Json
```

### Import as Module
```powershell
# Import the module for granular function calls
Import-Module win11-cve-audit

# Get specific info
Get-WindowsBuildInfo
Get-LocalSoftwareInventory
Test-SecurityFeature
Get-PendingWindowsUpdate
Get-WingetUpdate
Get-KevVulnerabilityStatus -BuildNumber 26200 -UBR 9974

# Full audit report
$report = New-AuditReport -OutputPath ".\security-audit-report.md"
```

## Output

The audit generates a `security-audit-report.md` containing all sections above. Key features:
- **Evidence-based verdicts** — UNKNOWN/ERROR/NOT ASSESSED/REQUIRES ELEVATION are never presented as clean results
- **Confidence scoring** — High/Medium/Low with reasoning
- **Executive summary table** — Counts by outcome for quick triage
- **Remediation guidance** — Concrete next steps for each finding

## Architecture & Verdict Rules

The module follows a linear, read-only pipeline (`win11-cve-audit.ps1` -> `New-AuditReport`):

1. **Collect (`Get-AuditData`)** — Runs six independent collectors: OS build/UBR, 7 security feature checks, multi-source software inventory (Registry, winget, MSIX/AppX), CISA KEV + MSRC SUG patch comparison, winget updates, and Windows Update Agent (COM). Any collector error, missing required input, or `REQUIRES ELEVATION` security/WU check records a `CollectionFailures` entry and sets `AuditComplete = $false`.
2. **Count (`Get-AuditCount`)** — Aggregates per-status counts. Critical issues comprise `FAIL` security checks, `VULNERABLE` KEV entries, pending security/quality Windows Updates (excluding pure optional drivers), available winget updates, and unresolved `ERROR` states.
3. **Render (`Write-AuditReportMarkdown` / `Write-AuditReportJson`)** — Produces Markdown or schema `win11-cve-audit-report-v1` JSON with strict verdict precedence:
   - **`AUDIT_INCOMPLETE` (exit `2` with `-ExitOnCriticalFindings`)** — Any collector failed or any required security check was skipped due to missing Administrator privileges. Numeric posture score is suppressed when control coverage is below 100%.
   - **`CRITICAL_FINDINGS` (exit `1`)** — Audit completed, one or more critical issues require attention.
   - **`NO_CRITICAL_FINDINGS` (exit `0`)** — Audit completed with zero critical findings (any `UNKNOWN` KEV entries are still surfaced explicitly for manual verification).

## Project Structure

```
Windows-Security-Audit/
├── win11-cve-audit.ps1      # Main entry point script
├── win11-cve-audit.psm1     # PowerShell module loader
├── win11-cve-audit.psd1     # PowerShell module manifest
├── functions/               # Modular PowerShell functions
│   ├── 0.Invoke-AuditRestMethod.ps1
│   ├── 0.New-AssessmentResult.ps1
│   ├── 1.Get-WindowsBuildInfo.ps1
│   ├── 2.Get-LocalSoftwareInventory.ps1
│   ├── 3.Get-KevVulnerabilityStatus.ps1
│   ├── 4.Compare-Version.ps1
│   ├── 5.Get-AppCveStatus.ps1
│   ├── 6.Get-WingetUpdate.ps1
│   ├── 7.Test-SecurityFeature.ps1
│   ├── 8.New-AuditReport.ps1
│   ├── 9.Get-PendingWindowsUpdate.ps1
│   ├── 10.Get-SupportLifecycleStatus.ps1
│   ├── 11.Get-ReleaseChannelStatus.ps1
│   └── 12.ConvertTo-AuditFacts.ps1
├── .github/workflows/       # CI/CD validation
├── SECURITY.md
└── README.md
```

## Data Sources (All Public APIs)

| Source | Purpose | Auth Required |
|--------|---------|---------------|
| CISA KEV JSON | Known Exploited Vulnerabilities | No |
| MSRC SUG API v2.0 | Vulnerability details, affected products, fixed builds | No |
| Windows Update Agent (COM) | Pending Windows Updates | No |
| winget | Windows package updates | No |
| NVD API v2.0 (optional) | Third-party application CVE lookup (not wired into default report) | No |
| endoflife.date API (optional) | Windows support lifecycle lookup (not wired into default report) | No |
| Local WMI/CIM | System info, security features | No |
| Registry | Installed applications | No |

## Requirements

- PowerShell 5.1+ (built into Windows 11)
- Internet access for KEV/MSRC/winget queries
- **No admin rights required** for most checks (read-only)
- **Administrator privileges required** for BitLocker, TPM, and Secure Boot queries (explicitly reported as REQUIRES ELEVATION)
- Pester 6.2.0 (optional, for regression tests: `Install-Module -Name Pester -RequiredVersion 6.2.0 -Force -Scope CurrentUser`)
- CI runs on PowerShell 7 (`pwsh`) and Windows PowerShell 5.1 (`powershell`). Note: GitHub Actions `windows-latest` is a Windows Server image, so it verifies cross-version compatibility but does not replace manual testing on Windows 11 Home/Pro hardware.

## Installation

### Option 1: PowerShell Gallery (Recommended)
```powershell
Install-Module -Name win11-cve-audit -Scope CurrentUser -AllowPrerelease
Import-Module win11-cve-audit
New-AuditReport -OutputPath ".\security-audit-report.md"
```
*(Omit `-AllowPrerelease` once a stable release is published.)*

### Option 2: GitHub Release ZIP or Git Clone
1. Clone or download the repository:
   ```powershell
   git clone https://github.com/amirhedayatikia/Windows-Security-Audit.git
   cd Windows-Security-Audit
   ```

2. Run the audit:
   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File win11-cve-audit.ps1 [-Verbose] [-OutputPath ".\report.md"] [-LookbackMonths 12]
   ```

3. Or import as a module:
   ```powershell
   Import-Module .\win11-cve-audit.psm1
   New-AuditReport
   ```

## Security, Privacy & Methodology Notes

This script is **read-only** and performs no system modifications:
- **Outbound network requests (default audit):**
  - `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` — downloads the public CISA KEV catalog (no local host data sent).
  - `https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?...` — queries public MSRC Security Update Guide advisories by CVE ID only (no local OS build, username, or software list is transmitted).
  - `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=...` — secondary confirmation called **only** for legacy KEV CVEs (>45 days since `dateAdded`) where MSRC SUG returns 0 rows (sends CVE ID only; capped at 5 lookups per run by default; optional `-NvdApiKey` supported).
  - Local `winget` CLI and Windows Update Agent (COM) contact Microsoft/winget update endpoints using standard Windows client behavior.
  - Optional standalone helpers `Get-AppCveStatus` (NVD API v2.0) and `Get-SupportLifecycleStatus` (`endoflife.date`) are **not called** by the default audit.
- **Report sensitivity:** Generated audit reports contain your full local application inventory (including user-scoped apps and exact versions), OS build/UBR, and security control posture. Treat saved reports as sensitive operational data and do not publish them to public repositories without sanitization.
- **KEV matching & confidence levels:**
  - **High confidence:** Direct MSRC `fixedBuildNumber` match for the host's exact build line (`10.0.<build>.*`), or explicit build-line `known_not_affected` status.
  - **Medium confidence:** UBR-only comparison via documented Windows 11 enablement-package shared servicing branches (`22631 -> 22621`, `26200 -> 26100`, `26300 -> 26200/26100`) when MSRC has no direct row for the newer enablement-package build, or build-line `known_affected` with no `fixedBuildNumber` yet. Never matches across unrelated OS branches.
  - **Low confidence (`UNKNOWN`):** Insufficient MSRC metadata (e.g., pre-2009 legacy CVEs or advisories without a matching servicing branch).
- **Application Inventory cross-source metadata:** `Get-LocalSoftwareInventory` preserves every per-source record and attaches `NormalizedKey` / `DuplicateOf` metadata (Registry > MSIX/AppX > winget, deterministic tie-breaking). Because Registry and winget version strings sometimes differ in format (e.g., `2.56.1` vs `2.56.1.2`), some cross-source duplicates may remain unlinked.
- **Application CVEs:** Explicitly reported as **`NOT ASSESSED`** in default reports to avoid false precision from heuristic name-to-CPE matching.
- **Transport & release integrity:** TLS 1.2+ enabled for all HTTPS connections via `Invoke-AuditRestMethod`; no telemetry or persistence. Note: `SHA256SUMS.txt` hosted alongside GitHub Release ZIPs verifies download integrity against file corruption (it is not cryptographic code signing). The PowerShell Gallery package (`win11-cve-audit`) distributes the same unsigned module scripts as the GitHub Release ZIP.

See [SECURITY.md](SECURITY.md) for security best practices and vulnerability reporting.

## Tests

Regression tests live under `tests/` (10 test files) and run under Pester 6.2.0 (`.\run-tests.ps1`):

| Test file | Covers |
|-----------|--------|
| `tests/Winget.Tests.ps1` | winget output parsing, source agreements, timeout, and failure paths |
| `tests/Report.Tests.ps1` | assessment result model, counters, hermetic per-collector failures, elevation completeness, entry-script AST contract |
| `tests/Kev.Tests.ps1` | KEV vulnerability status, real MSRC SUG/KEV fixtures (`_provenance`), shared servicing branches, `productStatus`, recency guard, NVD secondary confirmation |
| `tests/SecurityFeature.Tests.ps1` | all 7 security feature collectors via mockable wrappers (including Home vs Pro encryption) |
| `tests/Syntax.Tests.ps1` | AST syntax validation for all `.ps1`/`.psm1`/`.psd1` files + broken-file self-test |
| `tests/Inventory.Tests.ps1` | multi-source inventory dedupe, `NormalizedKey`/`DuplicateOf` cross-source metadata, failures |
| `tests/BuildInfo.Tests.ps1` | Windows build info, missing UBR, ARM64, channel detection |
| `tests/PendingUpdate.Tests.ps1` | pending Windows Updates, reboot-pending, elevation handling |
| `tests/Helpers.Tests.ps1` | `Compare-Version`, `Get-SupportLifecycleStatus`, `Get-AppCveStatus`, `Invoke-AuditRestMethod`, `Get-AuditModuleVersion` |
| `tests/RemoteAudit.Tests.ps1` | Remote/fleet facts schema (`win11-cve-audit-facts-v1`), execution context (`SYSTEM`/Admin/Standard, 32-bit guard), inventory privacy modes |

Run all tests with:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\run-tests.ps1 -Output Normal
```

## Contributing

We welcome contributions! Please read our [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT — Free to use, modify, and distribute.