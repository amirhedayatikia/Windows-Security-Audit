cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the CISA KEV API directly
$kevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
Write-Host "Testing CISA KEV API directly..."

try {
    $response = Invoke-AuditRestMethod -Uri $kevUrl -TimeoutSec 120
    Write-Host "Response type: $($response.GetType().Name)"
    Write-Host "Has vulnerabilities: $($response.vulnerabilities -ne $null)"
    if ($response.vulnerabilities) {
        Write-Host "Total vulnerabilities: $($response.vulnerabilities.Count)"

        $cutoff = (Get-Date).AddMonths(-1)
        $winKev = $response.vulnerabilities | Where-Object {
            $_.vendorProject -eq "Microsoft" -and
            $_.product -eq "Windows" -and
            ([datetime]$_.dateAdded) -ge (Get-Date).AddMonths(-1) -and
            ([datetime]$_.dateAdded) -le (Get-Date)
        } | Sort-Object dateAdded -Descending

        Write-Host "Filtered Windows entries (last 1 month): $($winKev.Count)"
        if ($winKev.Count -gt 0) {
            $winKev | Select-Object cveID, vendorProject, product, dateAdded | Format-Table -AutoSize
        }
    }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
}