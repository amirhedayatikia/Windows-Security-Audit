cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test 1: Direct call with Stop
$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "Test 1: Direct call with Stop"
$kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
    -AuditDate (Get-Date) -LookbackMonths 1 `
    -IsServer:([bool]($build.OSCaption -match 'Server')) -ErrorAction Stop
Write-Host "Test 1 result: $($kevStatus.Count) entries"

# Test 2: With SilentlyContinue on Get-WindowsBuildInfo
Write-Host "Test 2: With SilentlyContinue on Get-WindowsBuildInfo"
$build2 = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
$kevStatus2 = Get-KevVulnerabilityStatus -BuildNumber $build2.BuildNumber -UBR $build2.UBR `
    -AuditDate (Get-Date) -LookbackMonths 1 `
    -IsServer:([bool]($build2.OSCaption -match 'Server')) -ErrorAction Stop
Write-Host "Test 2 result: $($kevStatus2.Count) entries"