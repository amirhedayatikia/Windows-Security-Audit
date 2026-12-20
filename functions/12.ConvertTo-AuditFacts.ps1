# Remote / Fleet Audit Facts & Execution Context (RM0: RA-01, RA-02)

function Get-AuditCurrentIdentity {
    <#
    .SYNOPSIS
        Thin mockable wrapper returning current Windows identity metadata.
    #>
    [CmdletBinding()]
    param()

    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
        return [PSCustomObject]@{
            UserSid = if ($id.User) { $id.User.Value } else { '' }
            IsAdmin = [bool]$principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
    }
    catch {
        return [PSCustomObject]@{
            UserSid = ''
            IsAdmin = $false
        }
    }
}

function Test-AuditIs64BitProcess {
    <#
    .SYNOPSIS
        Thin mockable wrapper for [Environment]::Is64BitProcess.
    #>
    [CmdletBinding()]
    param()
    return [Environment]::Is64BitProcess
}

function Test-AuditIs64BitOS {
    <#
    .SYNOPSIS
        Thin mockable wrapper for [Environment]::Is64BitOperatingSystem.
    #>
    [CmdletBinding()]
    param()
    return [Environment]::Is64BitOperatingSystem
}

function Get-AuditExecutionContext {
    <#
    .SYNOPSIS
        Detects execution context (SYSTEM, Administrator, StandardUser) and process bitness (RA-02).
    #>
    [CmdletBinding()]
    param()

    $ident = Get-AuditCurrentIdentity
    $is64Proc = [bool](Test-AuditIs64BitProcess)
    $is64Os = [bool](Test-AuditIs64BitOS)

    $ctxName = if ($ident.UserSid -eq 'S-1-5-18') {
        'SYSTEM'
    }
    elseif ($ident.IsAdmin) {
        'Administrator'
    }
    else {
        'StandardUser'
    }

    return [PSCustomObject]@{
        ExecutionContext = $ctxName
        IsElevated       = ($ctxName -in @('SYSTEM', 'Administrator'))
        Is64BitProcess   = $is64Proc
        Is64BitOS        = $is64Os
        PSVersion        = $PSVersionTable.PSVersion.ToString()
    }
}

function ConvertTo-AuditFact {
    <#
    .SYNOPSIS
        Converts collected audit data into the win11-cve-audit-facts-v1 JSON contract (RA-01).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Data,

        [ValidateSet('manual', 'intune', 'jumpcloud', 'gpo', 'ssh')]
        [string]$Transport = 'manual',

        [ValidateSet('Full', 'Summary', 'Hashed', 'None')]
        [string]$InventoryMode = 'Summary'
    )

    $auditId = [guid]::NewGuid().ToString()
    $auditUtc = if ($Data.AuditDate -is [datetime]) {
        $Data.AuditDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    else {
        (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }

    $toolVersion = [string]$Data.ModuleVersion
    $baseVer = $toolVersion
    $preLabel = $null
    if ($toolVersion -match '^(\d+\.\d+\.\d+)-(.+)$') {
        $baseVer = $Matches[1]
        $preLabel = $Matches[2]
    }

    $execCtx = if ($Data.PSObject.Properties['ExecutionContext'] -and $Data.ExecutionContext) {
        $Data.ExecutionContext
    }
    else {
        Get-AuditExecutionContext
    }

    $machineGuid = $null
    try {
        $cryptoKey = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction SilentlyContinue
        if ($cryptoKey -and $cryptoKey.MachineGuid) { $machineGuid = [string]$cryptoKey.MachineGuid }
    }
    catch {
        $machineGuid = $null
    }

    $domainJoined = $false
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs) { $domainJoined = [bool]$cs.PartOfDomain }
    }
    catch {
        $domainJoined = $false
    }

    $controlChecks = @()
    if ($Data.Features) {
        $controlChecks = @($Data.Features | Where-Object { $_.CheckId -ne 'SEC-ELEV-001' })
    }
    $completedChecks = @($controlChecks | Where-Object { $_.Status -notin @('ERROR', 'UNKNOWN', 'REQUIRES ELEVATION') }).Count

    $limitations = [System.Collections.Generic.List[string]]::new()
    if ($Data.PSObject.Properties['KevSkipped'] -and $Data.KevSkipped) {
        $limitations.Add('KEV: deferred to central assessment (-Mode Collect)')
    }
    if ($InventoryMode -ne 'Full') {
        $limitations.Add("inventory: collected in $InventoryMode mode")
    }
    if ($execCtx.ExecutionContext -eq 'SYSTEM') {
        $limitations.Add('context: executed as SYSTEM (per-user HKCU/MSIX profiles limited)')
    }
    if ($execCtx.Is64BitOS -and -not $execCtx.Is64BitProcess) {
        $limitations.Add('32-bit PowerShell on 64-bit Windows: TPM/BitLocker/Defender checks unreliable')
    }

    $inventoryItems = @()
    if ($InventoryMode -eq 'Full' -and $Data.Apps) {
        $inventoryItems = @($Data.Apps | ForEach-Object {
            [PSCustomObject]@{
                name          = $_.Name
                version       = $_.Version
                publisher     = $_.Publisher
                source        = $_.Source
                scope         = $_.Scope
                architecture  = $_.Architecture
                id            = $_.Id
                normalizedKey = if ($_.PSObject.Properties['NormalizedKey']) { $_.NormalizedKey } else { $null }
                duplicateOf   = if ($_.PSObject.Properties['DuplicateOf']) { $_.DuplicateOf } else { $null }
            }
        })
    }
    elseif ($InventoryMode -eq 'Hashed' -and $Data.Apps) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $inventoryItems = @($Data.Apps | ForEach-Object {
                $rawKey = ("$($_.Name)|$($_.Version)").ToLowerInvariant()
                $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($rawKey))
                $hashHex = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
                [PSCustomObject]@{
                    hash         = $hashHex
                    source       = $_.Source
                    scope        = $_.Scope
                    architecture = $_.Architecture
                }
            })
        }
        finally {
            $sha.Dispose()
        }
    }

    $facts = [PSCustomObject]@{
        schema        = 'win11-cve-audit-facts'
        schemaVersion = 1
        tool          = [PSCustomObject]@{
            name       = 'win11-cve-audit'
            version    = $baseVer
            prerelease = $preLabel
        }
        auditId       = $auditId
        auditUtc      = $auditUtc
        device        = [PSCustomObject]@{
            hostname       = $env:COMPUTERNAME
            machineGuid    = $machineGuid
            entraDeviceId  = $null
            domainJoined   = $domainJoined
            osCaption      = if ($Data.Build) { [string]$Data.Build.OSCaption } else { $null }
            buildNumber    = if ($Data.Build) { $Data.Build.BuildNumber } else { $null }
            ubr            = if ($Data.Build) { $Data.Build.UBR } else { $null }
            displayVersion = if ($Data.Build -and $Data.Build.PSObject.Properties['DisplayVersion']) { $Data.Build.DisplayVersion } else { $null }
            architecture   = if ($Data.Build) { $Data.Build.Architecture } else { $null }
            isServer       = if ($Data.Build) { [bool]([string]$Data.Build.OSCaption -match 'Server') } else { $false }
        }
        context       = [PSCustomObject]@{
            executionContext = $execCtx.ExecutionContext
            isElevated       = $execCtx.IsElevated
            psVersion        = $execCtx.PSVersion
            is64BitProcess   = $execCtx.Is64BitProcess
            transport        = $Transport
        }
        assessments   = if ($Data.Features) {
            @($Data.Features | ForEach-Object {
                [PSCustomObject]@{
                    checkId    = $_.CheckId
                    name       = $_.Name
                    status     = $_.Status
                    severity   = $_.Severity
                    confidence = $_.Confidence
                    summary    = $_.Summary
                    reason     = $_.Reason
                    evidence   = if ($_.Evidence) { @($_.Evidence) } else { @() }
                    error      = $_.Error
                }
            })
        }
        else { @() }
        windowsUpdate = if ($Data.Wu) {
            [PSCustomObject]@{
                status        = $Data.Wu.Status
                pending       = if ($Data.Wu.Items) { @($Data.Wu.Items) } else { @() }
                rebootPending = [bool]$Data.Wu.PendingReboot
                reason        = $Data.Wu.Reason
                error         = $Data.Wu.Error
            }
        }
        else { $null }
        winget        = if ($Data.Updates) {
            [PSCustomObject]@{
                status = $Data.Updates.Status
                items  = if ($Data.Updates.Items) { @($Data.Updates.Items) } else { @() }
                reason = $Data.Updates.Reason
                error  = $Data.Updates.Error
            }
        }
        else { $null }
        inventory     = [PSCustomObject]@{
            mode     = $InventoryMode
            coverage = if ($Data.Coverage) {
                [PSCustomObject]@{
                    totalCount                = $Data.Coverage.TotalCount
                    uniqueAppCount            = if ($Data.Coverage.PSObject.Properties['UniqueAppCount']) { $Data.Coverage.UniqueAppCount } else { $null }
                    crossSourceDuplicateCount = if ($Data.Coverage.PSObject.Properties['CrossSourceDuplicateCount']) { $Data.Coverage.CrossSourceDuplicateCount } else { $null }
                    registryCount             = $Data.Coverage.RegistryCount
                    wingetCount               = $Data.Coverage.WingetCount
                    msixCount                 = $Data.Coverage.MSIXCount
                    sources                   = if ($Data.Coverage.SuccessfulSources) { @($Data.Coverage.SuccessfulSources) } else { @() }
                }
            }
            else { $null }
            items    = $inventoryItems
        }
        coverage      = [PSCustomObject]@{
            completed   = $completedChecks
            total       = $controlChecks.Count
            limitations = $limitations.ToArray()
        }
        collectionFailures = if ($Data.CollectionFailures) { @($Data.CollectionFailures) } else { @() }
        auditComplete      = [bool]$Data.AuditComplete
    }

    return ($facts | ConvertTo-Json -Depth 10 -Compress)
}
