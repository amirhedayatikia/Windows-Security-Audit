cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the exact URL from the function with proper escaping
$filter = [uri]::EscapeDataString("cveNumber eq 'CVE-2025-62221'")
$url = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?`$filter=$filter&`$top=1000"

Write-Host "URL: $url"
$ap = Invoke-AuditRestMethod -Uri $url -TimeoutSec 30
Write-Host "Count: $($ap.value.Count)"
$relevant = $ap.value | Where-Object { $_.cveNumber -eq 'CVE-2025-62221' }
Write-Host "Relevant: $($relevant.Count)"