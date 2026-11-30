cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the KEV function step by step
$build = Get-WindowsBuildInfo -ErrorAction Stop
Write-Host "Build: $($build.BuildNumber), UBR: $($build.UBR), OSCaption: $($build.OSCaption)"

$isServer = [bool]($build.OSCaption -match 'Server')
Write-Host "IsServer: $isServer"

$buildPrefix = "10.0.$($build.BuildNumber)."
Write-Host "Build prefix: $buildPrefix"
Write-Host "Installed UBR: $($build.UBR)"

# Now test the function
$kev = Get-KevVulnerabilityStatus -BuildNumber $build.BuildNumber -UBR $build.UBR -LookbackMonths 12 -ErrorAction Stop
Write-Host "KEV Count: $($kev.Count)"
$kev | ForEach-Object { Write-Host "CVE: $($_.CVE), Status: '$($_.Status)', Confidence: $($_.Confidence), FixedBuild: $($_.FixedBuild), KB: $($_.KB)" }