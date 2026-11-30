cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the full KEV flow
$buildNumber = "26200"
$UBR = 9974
$AuditDate = Get-Date
$LookbackMonths = 12
$Product = "Windows"
$IsServer = $false

$kevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
$sugBase = "https://api.msrc.microsoft.com/sug/v2.0/en-US"

try {
    $response = Invoke-AuditRestMethod -Uri $kevUrl -TimeoutSec 120
    $vulns = $response.vulnerabilities
} catch {
    throw "Failed to download or parse CISA KEV catalog: $($_.Exception.Message)"
}

if (-not $vulns) { throw "CISA KEV catalog response did not contain vulnerabilities" }

$cutoff = $AuditDate.AddMonths(-1 * [Math]::Abs($LookbackMonths))
$winKev = $vulns | Where-Object {
    $_.vendorProject -eq "Microsoft" -and
    $_.product -eq $Product -and
    ([datetime]$_.dateAdded) -ge $cutoff -and
    ([datetime]$_.dateAdded) -le $AuditDate
} | Sort-Object dateAdded -Descending

Write-Host "Total winKev entries: $($winKev.Count)"
$winKev | ForEach-Object { Write-Host "  $($_.cveID) - $($_.dateAdded)" }