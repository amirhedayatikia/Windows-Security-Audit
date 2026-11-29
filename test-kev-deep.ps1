cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Call Get-KevVulnerabilityStatus with Verbose to see what's happening
$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "BuildNumber: $($build.BuildNumber)"
Write-Host "UBR: $($build.UBR)"

$isServer = [bool]($build.OSCaption -match 'Server')
Write-Host "IsServer: $isServer"

# Call with Verbose to see what's happening
$kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
    -AuditDate (Get-Date) -LookbackMonths 1 `
    -IsServer:$isServer -ErrorAction Stop -Verbose
Write-Host "Result: $($kevStatus.Count) entries"