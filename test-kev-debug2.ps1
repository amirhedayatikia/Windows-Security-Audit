cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test 1: Check if Invoke-AuditRestMethod is available
Write-Host "Test 1: Check Invoke-AuditRestMethod availability"
\$func = Get-Command Invoke-AuditRestMethod -ErrorAction SilentlyContinue
Write-Host "  Available: \$(\$func -ne \$null)"

# Test 2: Call Get-WindowsBuildInfo with SilentlyContinue
Write-Host "Test 2: Get-WindowsBuildInfo with SilentlyContinue"
\$build = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
Write-Host "  build object: \$(\$build -ne \$null)"
if (\$build) {
    Write-Host "  BuildNumber: '\$(\$build.BuildNumber)'"
    Write-Host "  UBR: '\$(\$build.UBR)'"
    Write-Host "  OSCaption: '\$(\$build.OSCaption)'"
}

# Test 3: Check if Invoke-AuditRestMethod is still available after Get-WindowsBuildInfo
Write-Host "Test 3: Check Invoke-AuditRestMethod after Get-WindowsBuildInfo"
\$func = Get-Command Invoke-AuditRestMethod -ErrorAction SilentlyContinue
Write-Host "  Available: \$(\$func -ne \$null)"

# Test 4: Call Get-KevVulnerabilityStatus
Write-Host "Test 4: Call Get-KevVulnerabilityStatus"
\$build = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
\$auditDate = Get-Date
\$LookbackMonths = 1

try {
    \$isServer = [bool](\$build.OSCaption -match 'Server')
    \$kevStatus = Get-KevVulnerabilityStatus -BuildNumber \$build.BuildNumber -UBR \$build.UBR `
        -AuditDate (Get-Date) -LookbackMonths 1 `
        -IsServer:\$isServer -ErrorAction Stop
    Write-Host "Result: \$(\$kevStatus.Count) entries"
} catch {
    Write-Host "ERROR: \$(\$_.Exception.Message)"
}