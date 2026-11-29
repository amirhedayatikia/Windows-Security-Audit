cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test 1: Call via module
$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "Test 1: Via module"
$isServer = [bool]($build.OSCaption -match 'Server')
$kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
    -AuditDate (Get-Date) -LookbackMonths 1 `
    -IsServer:$isServer -ErrorAction Stop
Write-Host "Test 1 result: $($kevStatus.Count) entries"

# Test 2: Direct call from functions directory
Write-Host "Test 2: Direct call"
$kevStatus2 = & ".\functions\3.Get-KevVulnerabilityStatus.ps1" -BuildNumber $build.BuildNumber -UBR $build.UBR `
    -AuditDate (Get-Date) -LookbackMonths 1 `
    -IsServer:$isServer -ErrorAction Stop
Write-Host "Test 2 result: $($kevStatus2.Count) entries"