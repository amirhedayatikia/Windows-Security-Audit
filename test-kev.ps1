cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Debug the KEV function step by step
$sugBase = 'https://api.msrc.microsoft.com/sug/v2.0/en-US'
$cve = 'CVE-2025-62221'
$filter = [uri]::EscapeDataString("cveNumber eq '$cve'")
$url = "$sugBase/affectedProduct?`$filter=$filter&`$top=1000"

$products = @()
do {
    $ap = Invoke-AuditRestMethod -Uri $url -TimeoutSec 20
    if ($ap -and $ap.value) { $products += @($ap.value) }
    $url = if ($ap -and $ap.'@odata.nextLink') { $ap.'@odata.nextLink' } else { $null }
} while ($url)

Write-Host "Total products: $($products.Count)"
$relevant = $products | Where-Object { $_.cveNumber -eq $cve }
Write-Host "Relevant: $($relevant.Count)"