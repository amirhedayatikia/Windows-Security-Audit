function Get-LocalSoftwareInventoryRegistry {
    <#
    .SYNOPSIS
        Gets raw registry uninstall items (wrapper for mocking in tests).
    .DESCRIPTION
        Queries registry uninstall keys and returns raw property objects.
        Separated from Get-LocalSoftwareInventory so tests can mock this wrapper
        instead of the built-in Get-ItemProperty cmdlet (which Pester cannot mock
        under PowerShell 5.1).
    .PARAMETER Paths
        Array of registry paths to query.
    .OUTPUTS
        Array of registry property objects.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string[]]$Paths
    )

    $items = @()
    foreach ($path in $Paths) {
        try {
            $found = Get-ItemProperty $path -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayName.Trim() }
            foreach ($f in $found) {
                # Tag each item with the registry path it came from so the caller
                # can map it back to scope/architecture.
                $f | Add-Member -MemberType NoteProperty -Name SourcePath -Value $path -Force
                $items += $f
            }
        } catch {
            Write-Verbose "Registry inventory failed for ${path}: $($_.Exception.Message)"
        }
    }
    return $items
}

function Get-LocalSoftwareInventoryWinget {
    <#
    .SYNOPSIS
        Gets raw winget list output (wrapper for mocking in tests).
    .DESCRIPTION
        Runs winget list and returns raw console output lines.
        Separated from Get-LocalSoftwareInventory so tests can mock this wrapper
        instead of the external winget executable.
    .PARAMETER Scope
        winget scope: 'user' or 'machine'.
    .OUTPUTS
        Array of raw console output strings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Scope
    )

    try {
        $output = winget list --source winget --scope $Scope 2>$null
        if ($output) { return @($output) }
    } catch {
        Write-Verbose "WinGet inventory failed for scope '$Scope': $($_.Exception.Message)"
    }
    return @()
}

function Get-LocalSoftwareInventoryAppx {
    <#
    .SYNOPSIS
        Gets raw MSIX/AppX packages (wrapper for mocking in tests).
    .DESCRIPTION
        Queries Get-AppxPackage and returns raw package objects.
        Separated from Get-LocalSoftwareInventory so tests can mock this wrapper
        instead of the built-in Get-AppxPackage cmdlet (which Pester cannot mock
        under PowerShell 5.1).
    .OUTPUTS
        Array of appx package objects.
    #>
    [CmdletBinding()]
    param()

    try {
        $packages = Get-AppxPackage -ErrorAction SilentlyContinue
        if ($packages) { return @($packages) }
    } catch {
        Write-Verbose "MSIX/AppX inventory failed: $($_.Exception.Message)"
    }
    return @()
}

function Get-LocalSoftwareInventory {
    <#
    .SYNOPSIS
        Gets inventory of installed software from multiple sources with identity preservation.

    .DESCRIPTION
        Collects installed applications from:
        - Machine-wide registry (HKLM 64-bit and 32-bit)
        - Current-user registry (HKCU)
        - WinGet repository packages
        - MSIX/AppX packages (current user)
        Returns structured objects with preserved package identity, version, publisher, scope, and source.
        Deduplicates by (Id, Scope, Architecture) rather than display name.

    .OUTPUTS
        Array of PSCustomObject with Name, Version, Publisher, Source, Scope, Architecture, Id, InstallLocation, InstallDate
    #>
    [CmdletBinding()]
    param()

    $results = @()
    $failedSources = @()

    # --- 1. Registry inventory (HKLM 64-bit, HKLM 32-bit, HKCU) ---
    $registryPaths = @(
        @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"; Scope = "Machine"; Architecture = "x64" },
        @{ Path = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"; Scope = "Machine"; Architecture = "x86" },
        @{ Path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"; Scope = "User"; Architecture = "x64" }
    )

    $registryFailed = $false
    foreach ($rp in $registryPaths) {
        try {
            $items = Get-LocalSoftwareInventoryRegistry -Paths @($rp.Path)
            foreach ($item in $items) {
                $results += [PSCustomObject]@{
                    Name             = $item.DisplayName.Trim()
                    Version          = if ($item.DisplayVersion) { $item.DisplayVersion.Trim() } else { 'N/A' }
                    Publisher        = if ($item.Publisher) { $item.Publisher.Trim() } else { 'N/A' }
                    Source           = 'Registry'
                    Scope            = $rp.Scope
                    Architecture     = $rp.Architecture
                    Id               = $item.PSChildName
                    InstallLocation  = if ($item.InstallLocation) { $item.InstallLocation.Trim() } else { 'N/A' }
                    InstallDate      = if ($item.InstallDate) { $item.InstallDate } else { 'N/A' }
                    RegistryPath     = $item.PSPath
                }
            }
        } catch {
            $registryFailed = $true
            Write-Verbose "Registry inventory failed for $($rp.Path): $($_.Exception.Message)"
        }
    }
    if ($registryFailed) { $failedSources += 'Registry' }

    # --- 2. WinGet repository inventory (scope-specific) ---
    $wingetScopes = @('user', 'machine')
    $wingetFailed = $false
    foreach ($scope in $wingetScopes) {
        try {
            $wingetOutput = Get-LocalSoftwareInventoryWinget -Scope $scope
        } catch {
            $wingetFailed = $true
            Write-Verbose "WinGet inventory failed for scope '$scope': $($_.Exception.Message)"
            $wingetOutput = $null
        }
        if (-not $wingetOutput) { continue }
        $lines = $wingetOutput -split "`n"
        $headerIndex = $null
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '^\s*Name\s+Id\s+Version') {
                $headerIndex = $i
                break
            }
        }
        if ($null -ne $headerIndex) {
            $header = $lines[$headerIndex]
            $namePos = $header.IndexOf('Name')
            $idPos = $header.IndexOf('Id')
            $verPos = $header.IndexOf('Version')
            $availPos = $header.IndexOf('Available')
            $srcPos = $header.IndexOf('Source')
            $verEndPos = -1
            if ($availPos -gt $verPos) { $verEndPos = $availPos }
            elseif ($srcPos -gt $verPos) { $verEndPos = $srcPos }
            for ($i = $headerIndex + 1; $i -lt $lines.Count; $i++) {
                $line = $lines[$i]
                if (-not $line -or $line -match '^[-\s]*$') { continue }
                $name = ''
                $id = ''
                $version = 'N/A'
                if ($namePos -ge 0 -and $idPos -gt $namePos -and $line.Length -gt $namePos) {
                    $len = [math]::Min($idPos - $namePos, $line.Length - $namePos)
                    $name = $line.Substring($namePos, $len).Trim()
                }
                if ($idPos -ge 0 -and $verPos -gt $idPos -and $line.Length -gt $idPos) {
                    $len = [math]::Min($verPos - $idPos, $line.Length - $idPos)
                    $id = $line.Substring($idPos, $len).Trim()
                }
                if ($verPos -ge 0 -and $verEndPos -gt $verPos -and $line.Length -gt $verPos) {
                    $len = [math]::Min($verEndPos - $verPos, $line.Length - $verPos)
                    $version = $line.Substring($verPos, $len).Trim()
                } elseif ($verPos -ge 0 -and $line.Length -gt $verPos) {
                    $version = $line.Substring($verPos).Trim()
                }
                if ($name -and $id) {
                    $results += [PSCustomObject]@{
                        Name             = $name
                        Version          = if ($version) { $version } else { 'N/A' }
                        Publisher        = 'N/A'
                        Source           = 'winget'
                        Scope            = if ($scope -eq 'user') { 'User' } else { 'Machine' }
                        Architecture     = 'Unknown'
                        Id               = $id
                        InstallLocation  = 'N/A'
                        InstallDate      = 'N/A'
                        RegistryPath     = $null
                    }
                }
            }
        }
    }

    if ($wingetFailed) { $failedSources += 'winget' }

    # --- 3. MSIX/AppX inventory (current user; -AllUsers requires admin) ---
    try {
        $appxPackages = Get-LocalSoftwareInventoryAppx
    } catch {
        $failedSources += 'MSIX/AppX'
        Write-Verbose "MSIX/AppX inventory failed: $($_.Exception.Message)"
        $appxPackages = @()
    }
    foreach ($pkg in $appxPackages) {
        if ($pkg.PackageFamilyName -match '^Microsoft\.(VCLibs|NET|WindowsAppRuntime|WinAppRuntime)' -and -not $pkg.Name) { continue }
        $results += [PSCustomObject]@{
            Name             = if ($pkg.Name) { $pkg.Name } else { $pkg.PackageFamilyName }
            Version          = if ($pkg.Version) { $pkg.Version.ToString() } else { 'N/A' }
            Publisher        = if ($pkg.PublisherDisplayName) { $pkg.PublisherDisplayName } elseif ($pkg.Publisher) { $pkg.Publisher } else { 'N/A' }
            Source           = 'MSIX/AppX'
            Scope            = if ($pkg.IsFramework) { 'System' } else { 'User' }
            Architecture     = $pkg.Architecture
            Id               = $pkg.PackageFamilyName
            InstallLocation  = if ($pkg.InstallLocation) { $pkg.InstallLocation } else { 'N/A' }
            InstallDate      = if ($pkg.InstallDate) { $pkg.InstallDate.ToString() } else { 'N/A' }
            RegistryPath     = $null
        }
    }

    # --- Deduplicate by (Id, Scope, Architecture) - preserve first occurrence ---
    $seen = @{}
    $deduped = @(foreach ($r in $results) {
        if ($null -eq $r.Id -or $r.Id -eq '') {
            $r
        } else {
            $key = $r.Id + '|' + $r.Scope + '|' + $r.Architecture
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                $r
            }
        }
    })

    # --- Cross-source dedupe metadata (R6-07 / R4-07): attach NormalizedKey & DuplicateOf ---
    # Preserves per-source records transparently while linking duplicates across Registry / MSIX / winget.
    # Primary source preference: Registry (0) > MSIX/AppX (1) > winget (2).
    $sourcePriority = @{ 'Registry' = 0; 'MSIX/AppX' = 1; 'winget' = 2 }
    $primaryByNormKey = @{}
    $orderedForCrossDedupe = $deduped | Sort-Object `
        @{ Expression = { if ($sourcePriority.ContainsKey($_.Source)) { $sourcePriority[$_.Source] } else { 9 } } }, `
        @{ Expression = { [string]$_.Id } }, `
        @{ Expression = { [string]$_.Scope } }, `
        @{ Expression = { [string]$_.Architecture } }
    foreach ($item in $orderedForCrossDedupe) {
        $normName = (([string]$item.Name).ToLowerInvariant() -replace '[^a-z0-9]+', '')
        $normVer  = (([string]$item.Version).ToLowerInvariant().Trim() -replace '\.0+$', '')
        $normKey  = if ($normName) { "$normName|$normVer" } else { '' }
        $dupOf    = $null
        if ($normKey) {
            if ($primaryByNormKey.ContainsKey($normKey)) {
                $dupOf = $primaryByNormKey[$normKey]
            } else {
                $primaryByNormKey[$normKey] = "$($item.Source):$($item.Id)"
            }
        }
        $item | Add-Member -NotePropertyName 'NormalizedKey' -NotePropertyValue $normKey -Force
        $item | Add-Member -NotePropertyName 'DuplicateOf' -NotePropertyValue $dupOf -Force
    }

    # Compute coverage metadata
    $attemptedSources = @('Registry', 'winget', 'MSIX/AppX')
    $successfulSources = @()
    foreach ($r in $deduped) {
        if ($r.Source -and -not ($successfulSources -contains $r.Source)) {
            $successfulSources += $r.Source
        }
    }
    $crossSourceDupCount = @($deduped | Where-Object { $null -ne $_.DuplicateOf }).Count
    $coverage = @{
        TotalCount                = $deduped.Count
        UniqueAppCount            = $deduped.Count - $crossSourceDupCount
        CrossSourceDuplicateCount = $crossSourceDupCount
        AttemptedSources          = $attemptedSources
        SuccessfulSources         = $successfulSources
        FailedSources             = $failedSources
        RegistryCount             = @($deduped | Where-Object Source -eq 'Registry').Count
        WingetCount               = @($deduped | Where-Object Source -eq 'winget').Count
        MSIXCount                 = @($deduped | Where-Object Source -eq 'MSIX/AppX').Count
    }

    return [PSCustomObject]@{
        Inventory = @($deduped)
        Coverage  = $coverage
    }
}
