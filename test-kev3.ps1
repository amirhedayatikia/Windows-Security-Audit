cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "build: True"
Write-Host "BuildNumber: $($build.BuildNumber)"
Write-Host "UBR: $($build.UBR)"

$kevStatus = @()
$kevError = $null
$auditComplete = $true

try {
    Write-Host 'Calling Get-KevVulnerabilityStatus...'
    $isServer = [bool]($build.OSCaption -match 'Server')
    Write-Host "IsServer: $isServer"
    $kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
        -AuditDate (Get-Date) -LookbackMonths 1 `
        -IsServer:$isServer -ErrorAction Stop
    Write-Host "Returned: $($kevStatus.Count) entries"
    $kevStatus = @($kevStatus)
} catch {
    $kevError = $_.Exception.Message
    Write-Host "ERROR: $kevError"
    $kevStatus = @()
}

Write-Host "kevStatus count: $($kevStatus.Count)"
if ($kevStatus.Count -gt 0) {
    $kevStatus | Select-Object CVE, Status, FixedBuild | Format-Table -AutoSize
}