cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

$sugBase = 'https://api.msrc.microsoft.com/sug/v2.0/en-US'
$cve = 'CVE-2025-62221'
$filter = [uri]::EscapeDataString("cveNumber eq '$cve'")
# Use `$ to escape the $ in the URL string
$url = "$sugBase/affectedProduct?`$filter=$filter&`$top=1000"
Write-Host "Constructed URL: $url"
$ap = Invoke-AuditRestMethod -Uri $url -TimeoutSec 30
Write-Host "Count: $($ap.value.Count)"