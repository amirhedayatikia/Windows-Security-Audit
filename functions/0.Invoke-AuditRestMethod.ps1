function Get-AuditModuleVersion {
    <#
    .SYNOPSIS
        Reads ModuleVersion once from win11-cve-audit.psd1 and caches it (R6-06).
    #>
    [CmdletBinding()]
    param()

    if ($script:AuditModuleVersion) {
        return $script:AuditModuleVersion
    }

    $manifestPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'win11-cve-audit.psd1'
    if (Test-Path $manifestPath) {
        try {
            $manifest = Import-PowerShellDataFile -Path $manifestPath -ErrorAction Stop
            if ($manifest -and $manifest.ModuleVersion) {
                $ver = [string]$manifest.ModuleVersion
                $pre = $null
                if ($manifest.PrivateData -and $manifest.PrivateData.PSData -and $manifest.PrivateData.PSData.Prerelease) {
                    $pre = [string]$manifest.PrivateData.PSData.Prerelease
                }
                $script:AuditModuleVersion = if ($pre) { "$ver-$pre" } else { $ver }
                return $script:AuditModuleVersion
            }
        } catch {
            Write-Verbose "Import-PowerShellDataFile failed for manifest: $($_.Exception.Message)"
        }
    }

    $loaded = Get-Module -Name 'win11-cve-audit' | Select-Object -First 1
    if ($loaded -and $loaded.Version) {
        $script:AuditModuleVersion = $loaded.Version.ToString()
        return $script:AuditModuleVersion
    }

    $script:AuditModuleVersion = '0.0.0'
    return $script:AuditModuleVersion
}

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

    $userAgent = "win11-cve-audit/$(Get-AuditModuleVersion)"
    $oldProxy = [System.Net.WebRequest]::DefaultWebProxy

    # Attempt 1: direct (no proxy)
    [System.Net.WebRequest]::DefaultWebProxy = $null
    $directError = $null
    try {
        return Invoke-RestMethod -Uri $Uri -TimeoutSec $TimeoutSec -UserAgent $userAgent -Headers $Headers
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
        return Invoke-RestMethod -Uri $Uri -TimeoutSec $TimeoutSec -UserAgent $userAgent -Headers $Headers
    } catch {
        # Surface the direct error - it is usually the more meaningful one
        if ($directError) { throw $directError }
        throw
    }
}