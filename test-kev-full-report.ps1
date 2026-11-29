cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Exact replication of report generation logic
$auditDate = Get-Date
$LookbackMonths = 1

$build = Get-WindowsBuildInfo -ErrorAction SilentlyContinue
Write-Host "After Get-WindowsBuildInfo -ErrorAction SilentlyContinue:"
Write-Host "  build object: $($build -ne $null)"
if ($build) {
    Write-Host "  BuildNumber: '$($build.BuildNumber)'"
    Write-Host "  UBR: '$($build.UBR)'"
    Write-Host "  OSCaption: '$($build.OSCaption)'"
}

$features = Test-SecurityFeature -ErrorAction SilentlyContinue
$inv = Get-LocalSoftwareInventory -ErrorAction SilentlyContinue
$apps = if ($inv) { $inv.Inventory | Sort-Object Name } else { @() }
$coverage = if ($inv) { $inv.Coverage } else { $null }
$wu = Get-PendingWindowsUpdate -ErrorAction SilentlyContinue
$kevStatus = @()
$kevError = $null
$auditComplete = $true
if ($build -and -not [string]::IsNullOrWhiteSpace([string]$build.BuildNumber) -and $null -ne $build.UBR) {
    Write-Host "Condition passed: build and BuildNumber and UBR are valid"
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
        $auditComplete = $false
        Write-Host "ERROR in Get-KevVulnerabilityStatus: $kevError"
    }
} else {
    Write-Host "Condition FAILED: build=$($build -ne $null), BuildNumber='$($build.BuildNumber)', UBR='$($build.UBR)'"
}

$updates = Get-WingetUpdate -ErrorAction SilentlyContinue

Write-Host "Final kevStatus count: $($kevStatus.Count)"