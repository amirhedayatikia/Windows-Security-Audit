cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the KEV function with verbose output
$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "Build: $($build.BuildNumber), UBR: $($build.UBR), OSCaption: $($build.OSCaption)"

$isServer = [bool]($build.OSCaption -match 'Server')
Write-Host "IsServer: $isServer"

$kevParams = @{
    BuildNumber = $build.BuildNumber
    UBR = $build.UBR
    AuditDate = (Get-Date)
    LookbackMonths = 12
    ErrorAction = 'Stop'
}
if ($isServer) { $kevParams.IsServer = $true }

try {
    $kevStatus = Get-KevVulnerabilityStatus @kevParams
    Write-Host "KEV Count: $($kevStatus.Count)"
    $kevStatus | ForEach-Object { Write-Host "CVE: $($_.CVE), Status: '$($_.Status)', Confidence: $($_.Confidence), FixedBuild: $($_.FixedBuild), KB: $($_.KB)" }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    Write-Host "Stack: $($_.ScriptStackTrace)"
}