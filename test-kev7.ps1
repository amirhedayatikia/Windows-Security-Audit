cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the exact same call as in the report generation
$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "BuildNumber: $($build.BuildNumber)"
Write-Host "UBR: $($build.UBR)"
Write-Host "OSCaption: $($build.OSCaption)"

$isServer = [bool]($build.OSCaption -match 'Server')
Write-Host "IsServer: $isServer"

# Test with exact same parameters as report generation
$kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
    -AuditDate (Get-Date) -LookbackMonths 1 `
    -IsServer:([bool]($build.OSCaption -match 'Server')) -ErrorAction Stop
Write-Host "Result: $($kevStatus.Count) entries"