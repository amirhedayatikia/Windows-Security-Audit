function Invoke-AuditRestMethod {
    <#
    .SYNOPSIS
        Internal helper: HTTP GET with TLS 1.2, direct connection first.

    .DESCRIPTION
        The .NET default web proxy (system/IE proxy with auto-detect) can add
        20+ seconds of latency per request on machines with WPAD enabled. This
        helper attempts a direct connection first and falls back to the system
        default proxy on failure. HTTP 404 is rethrown immediately (definitive
        answer) without proxy fallback.

    .PARAMETER Uri
        Request URI.

    .PARAMETER TimeoutSec
        Per-attempt timeout in seconds.

    .PARAMETER Headers
        Optional hashtable of HTTP headers to include in the request.

    .OUTPUTS
        Whatever Invoke-RestMethod returns (JSON deserialized).
    #>
    param(
        [Parameter(Mandatory=$true)]
        [string]$Uri,

        [int]$TimeoutSec = 30,

        [hashtable]$Headers = @{}
    )

    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $oldProxy = [System.Net.WebRequest]::DefaultWebProxy

    # Attempt 1: direct (no proxy)
    [System.Net.WebRequest]::DefaultWebProxy = $null
    $directError = $null
    try {
        return Invoke-RestMethod -Uri $Uri -TimeoutSec $TimeoutSec -UserAgent "win11-cve-audit/1.2.0" -Headers $Headers
    } catch {
        $directError = $_
        # 404 means the resource does not exist; no point retrying via proxy
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode -eq [System.Net.HttpStatusCode]::NotFound) {
            throw
        }
        # Fall through to proxy fallback
        Write-Warning "Direct connection failed, trying system proxy"
    } finally {
        [System.Net.WebRequest]::DefaultWebProxy = $oldProxy
    }

    # Attempt 2: system default proxy
    try {
        return Invoke-RestMethod -Uri $Uri -TimeoutSec $TimeoutSec -UserAgent "win11-cve-audit/1.2.0" -Headers $Headers
    } catch {
        # Surface the direct error - it is usually the more meaningful one
        if ($directError) { throw $directError }
        throw
    }
}