cd 'G:\My Drive\My-Projects\Windows-Security-Audit'
Import-Module .\win11-cve-audit.psd1 -Force -ErrorAction Stop

# Debug the KEV function step by step with one CVE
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
$relevant = $products | Where-Object { $_.cveNumber -eq 'CVE-2025-62221' }
Write-Host "Relevant: $($relevant.Count)"

$buildNumber = "26200"
$isServer = $false
$buildPrefix = "10.0.$buildNumber."
$fixedUbr = $null
$fixedBuild = ""
$kb = ""
$rebootRequired = $false
$matchedProducts = @()

$installedUbr = 9974

foreach ($p in $relevant) {
    $nameOk = if ($isServer) { [string]$p.product -match 'Server' } else { [string]$p.product -notmatch 'Server' }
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