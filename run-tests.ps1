[CmdletBinding()]
param(
    [ValidateSet('None', 'Normal', 'Detailed', 'Diagnostic')]
    [string]$Output = 'Detailed'
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -eq [version]'6.2.0' })) {
    Write-Error "Pester 6.2.0 is required. Install with: Install-Module Pester -RequiredVersion 6.2.0 -Force -Scope CurrentUser"
    exit 1
}

Import-Module Pester -RequiredVersion 6.2.0 -Force -ErrorAction Stop

$testsPath = Join-Path $PSScriptRoot 'tests'
$r = Invoke-Pester -Path $testsPath -Output $Output -PassThru

Write-Host "TOTAL=$($r.TotalCount) PASSED=$($r.PassedCount) FAILED=$($r.FailedCount)"
if ($r.TotalCount -eq 0 -or $r.FailedCount -gt 0) {
    exit 1
}
exit 0
