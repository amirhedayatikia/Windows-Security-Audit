cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Test the full KEV flow with one CVE - exact replication of function
$buildNumber = "26200"
$UBR = 9974
$AuditDate = Get-Date
$LookbackMonths = 12
$Product = "Windows"
$IsServer = $false
$installedUbr = 9974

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

# Test with just one CVE
$entry = $winKev[14]  # CVE-2025-62221
$cve = $entry.cveID
Write-Host "Testing CVE: $cve"

$filter = [uri]::EscapeDataString("cveNumber eq '$cve'")
$url = "$sugBase/affectedProduct?`$filter=$filter&`$top=1000"

$products = @()
try {
    do {
        $ap = Invoke-AuditRestMethod -Uri $url -TimeoutSec 20
        if ($ap -and $ap.value) { $products += @($ap.value) }
        $url = if ($ap -and $ap.'@odata.nextLink') { $ap.'@odata.nextLink' } else { $null }
    } while ($url)
} catch {
    Write-Host "Error: $($_.Exception.Message)"
}

Write-Host "Total products: $($products.Count)"
$relevant = $products | Where-Object { $_.cveNumber -eq $cve }
Write-Host "Relevant: $($relevant.Count)"

if ($relevant.Count -gt 0) {
    $relevant | Select-Object -First 5 product, baseProductVersion | Format-Table -AutoSize
}

# Now simulate the matching logic
$buildPrefix = "10.0.$buildNumber."
$fixedUbr = $null
$fixedBuild = ""
$kb = ""
$rebootRequired = $false
$matchedProducts = @()

foreach ($p in $relevant) {
    $nameOk = if ($IsServer) { [string]$p.product -match 'Server' } else { [string]$p.product -notmatch 'Server' }
    Write-Host "Product: $($p.product), nameOk: $nameOk"
    if (-not $nameOk) { continue }
    $baseVer = [string]$p.baseProductVersion
    $baseMatches = $baseVer -like "$buildPrefix*" -or $baseVer -like "10.0.$buildNumber"
    Write-Host "  baseVer: $baseVer, baseMatches: $baseMatches"

    if (-not $baseMatches) {
        foreach ($kba in @($p.kbArticles)) {
            if ($kba.fixedBuildNumber -like "$buildPrefix*") {
                $baseMatches = $true
                break
            }
        }
    }

    if (-not $baseMatches) { continue }

    $matchedProducts += $p
    foreach ($kba in @($p.kbArticles)) {
        $fb = [string]$kba.fixedBuildNumber
        if ($fb -notlike "$buildPrefix*") { continue }
        $ubrPart = ($fb -split '\.')[-1]
        $ubrNum = 0
        if ([int]::TryParse($ubrPart, [ref]$ubrNum) -and $ubrNum -gt 0) {
            if ($null -eq $fixedUbr -or $ubrNum -gt $fixedUbr) {
                $fixedUbr = $ubrNum
                $fixedBuild = $fb
                $kb = [string]$kba.articleName
                $rebootRequired = [bool]$kba.rebootRequired
            }
        }
    }
}

Write-Host "Matched products: $($matchedProducts.Count)"
Write-Host "Fixed UBR: $fixedUbr"
Write-Host "Fixed Build: $fixedBuild"
Write-Host "KB: $kb"