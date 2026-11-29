cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

$auditDate = Get-Date
$LookbackMonths = 1

$build = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
$wu = Get-PendingWindowsUpdate -ErrorAction SilentlyContinue
$kevStatus = @()
$kevError = $null
$auditComplete = $true

if ($build -and -not [string]::IsNullOrWhiteSpace([string]$build.BuildNumber) -and $null -ne $build.UBR) {
    try {
        $kevStatus = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR `
            -AuditDate $auditDate -LookbackMonths $LookbackMonths `
            -IsServer:([bool]($build.OSCaption -match 'Server')) -ErrorAction Stop
        $kevStatus = @($kevStatus)
    } catch {
        $kevError = $_.Exception.Message
        $kevStatus = @()
        $auditComplete = $false
    }
}

Write-Host "kevStatus type: $($kevStatus.GetType().Name)"
Write-Host "kevStatus count: $($kevStatus.Count)"

if ($kevStatus.Count -gt 0) {
    Write-Host "Would show KEV table with $($kevStatus.Count) entries"
} else {
    Write-Host "Would show: No Microsoft Windows KEV entries were added in the lookback window."
}