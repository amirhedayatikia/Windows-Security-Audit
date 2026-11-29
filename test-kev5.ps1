cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test without SilentlyContinue on Get-WindowsBuildInfo
$auditDate = Get-Date
$LookbackMonths = 1

$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "After Get-WindowsBuildInfo -ErrorAction Stop:"
Write-Host "  BuildNumber: '$($build.BuildNumber)'"
Write-Host "  UBR: '$($build.UBR)'"
Write-Host "  OSCaption: '$($build.OSCaption)'"

$kevStatus = @()
$kevError = $null
$auditComplete = $true

if ($build -and -not [string]::IsNullOrWhiteSpace([string]$build.BuildNumber) -and $null -ne $build.UBR) {
    Write-Host "Condition passed"
    try {
        $isServer = [bool]($build.OSCaption -match 'Server')
        Write-Host "IsServer: $isServer"
        $kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
            -AuditDate $auditDate -LookbackMonths $LookbackMonths `
            -IsServer:$isServer -ErrorAction Stop
        $kevStatus = @($kevStatus)
        Write-Host "Get-KevVulnerabilityStatus returned $($kevStatus.Count) entries"
    } catch {
        $kevError = $_.Exception.Message
        $kevStatus = @()
        Write-Host "ERROR: $kevError"
    }
}

Write-Host "kevStatus count: $($kevStatus.Count)"