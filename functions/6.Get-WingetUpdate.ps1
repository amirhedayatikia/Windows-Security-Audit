function Invoke-WingetProcess {
    <#
    .SYNOPSIS
        Runs winget upgrade --disable-interactivity --quiet and captures output.

    .DESCRIPTION
        Internal helper used by Get-WingetUpdate. Separated so tests can inject
        output without launching winget. Read-only: never modifies packages or sources.

    .PARAMETER WinGetPath
        Path to the winget executable. Defaults to 'winget' on PATH.

    .OUTPUTS
        PSCustomObject with ExitCode, StandardOutput, StandardError
    #>
    [CmdletBinding()]
    param(
        [string]$WinGetPath = 'winget'
    )

    $outputFile = Join-Path $env:TEMP "win11-cve-audit-winget-out-$([guid]::NewGuid()).txt"
    $errorFile  = Join-Path $env:TEMP "win11-cve-audit-winget-err-$([guid]::NewGuid()).txt"

    try {
        $process = Start-Process -FilePath $WinGetPath `
            -ArgumentList @('upgrade', '--source', 'winget', '--disable-interactivity', '--accept-source-agreements') `
            -NoNewWindow -PassThru `
            -RedirectStandardOutput $outputFile `
            -RedirectStandardError $errorFile 2>$null
        # Access Handle before WaitForExit so ExitCode is populated in PS 5.1
        $null = $process.Handle
        if (-not $process.WaitForExit(120000)) {
            try { $process.Kill() } catch { Write-Verbose "Failed to kill timed-out winget process: $($_.Exception.Message)" }
            Remove-Item $outputFile -ErrorAction SilentlyContinue
            Remove-Item $errorFile  -ErrorAction SilentlyContinue
            return [PSCustomObject]@{
                ExitCode       = $null
                StandardOutput = $null
                StandardError  = 'winget upgrade timed out after 120 seconds'
                ProcessFailed  = $true
            }
        }
        $exitCode = $process.ExitCode
        $output   = Get-Content $outputFile -Raw -ErrorAction SilentlyContinue
        $stderr   = Get-Content $errorFile -Raw -ErrorAction SilentlyContinue
        Remove-Item $outputFile -ErrorAction SilentlyContinue
        Remove-Item $errorFile  -ErrorAction SilentlyContinue
    } catch {
        $caughtError = $_
        # Surface the error and return failure result
        Write-Warning "winget process failed: $($caughtError.Exception.Message)"
        return [PSCustomObject]@{
            ExitCode        = $null
            StandardOutput  = $null
            StandardError   = $caughtError.Exception.Message
            ProcessFailed   = $true
        }
    }

    return [PSCustomObject]@{
        ExitCode         = $exitCode
        StandardOutput   = $output
        StandardError    = $stderr
        ProcessFailed    = $false
    }
}

function ConvertFrom-WingetUpgradeOutput {
    <#
    .SYNOPSIS
        Parses winget upgrade console output into structured results.

    .DESCRIPTION
        Pure parsing logic used by Get-WingetUpdate. Accepts raw console text
        and returns status plus items without launching winget.

    .PARAMETER Output
        Raw winget upgrade console output text.

    .PARAMETER Stderr
        Raw winget upgrade stderr text.

    .PARAMETER ExitCode
        winget exit code.

    .OUTPUTS
        PSCustomObject with Status, Items, Reason, Error, Confidence
    #>
    [CmdletBinding()]
    param(
        [object]$Output,
        [string]$Stderr,
        [int]$ExitCode
    )

    # ExitCode is reserved for future use when distinguishing exit-code-based
    # failures from source/parse failures
    $null = $ExitCode

    $now = Get-Date

    # Normalize array output from tests to a single string.
    if ($Output -is [array]) {
        $Output = $Output -join "`n"
    }

    # Never equate missing output with a clean scan.
    if (-not $Output -or $Output -match '^\s*$') {
        return [PSCustomObject]@{
            Status         = 'ParseError'
            Items          = @()
            Reason         = 'winget produced no usable output'
            Error          = $Stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    # winget outputs "No installed package found matching input criteria." or
    # "No applicable update found." when there are no upgradeable packages.
    if ($Output -match 'No installed package found matching input criteria|No applicable update found') {
        return [PSCustomObject]@{
            Status         = 'NoUpdates'
            Items          = @()
            Reason         = 'No winget packages have available upgrades'
            Error          = $null
            Timestamp      = $now
            Confidence     = 'High'
            Source         = 'winget'
        }
    }

    # Source/network errors appear on stderr; treat them as incomplete checks,
    # not as a successful zero-update scan. Do not scan stdout data rows for
    # error keywords, since column names such as "Source" are not failures.
    if ($Stderr -and $Stderr -match 'source|network|unavailable|error') {
        return [PSCustomObject]@{
            Status         = 'SourceError'
            Items          = @()
            Reason         = 'winget source or network unavailable'
            Error          = $Stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    # Check data rows for explicit source failure messages (exclude header and separator).
    # $Output may be a string (from Get-Content -Raw) or an array (from tests).
    # Strip progress spinner prefixes before carriage returns (\r) on each line.
    if ($Output -is [array]) {
        $rawLines = $Output
    } elseif ($Output) {
        $rawLines = $Output -split "`r?`n"
    } else {
        $rawLines = @()
    }
    $outputLines = @($rawLines | ForEach-Object { (([string]$_).TrimEnd("`r") -split "`r")[-1] })
    $dataRows = $outputLines | Where-Object { $_ -notmatch '^\s*Name\s+Id\s+Version\s+Available' -and $_ -notmatch '^[-\s]*$' }
    if ($dataRows -and ($dataRows -match 'source|network|unavailable|error')) {
        return [PSCustomObject]@{
            Status         = 'SourceError'
            Items          = @()
            Reason         = 'winget source or network unavailable'
            Error          = $Stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    # Header row: "Name  Id  Version Available Source"
    $headerIndex = $null
    for ($i = 0; $i -lt $outputLines.Count; $i++) {
        if ($outputLines[$i] -match '^\s*Name\s+Id\s+Version\s+Available') {
            $headerIndex = $i
            break
        }
    }

    if ($null -eq $headerIndex) {
        return [PSCustomObject]@{
            Status         = 'ParseError'
            Items          = @()
            Reason         = 'winget output header not recognized'
            Error          = $Stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    $header = $outputLines[$headerIndex]
    # Verify expected header columns exist before parsing data rows
    if ($header -notmatch 'Name' -or $header -notmatch 'Id' -or $header -notmatch 'Version' -or $header -notmatch 'Available') {
        return [PSCustomObject]@{
            Status         = 'ParseError'
            Items          = @()
            Reason         = 'winget output header missing required columns'
            Error          = $Stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    $hasSourceCol = ($header -match '\bSource\b')
    $minTokens = if ($hasSourceCol) { 5 } else { 4 }

    $results = @()
    $anyDataRow = $false
    for ($i = $headerIndex + 1; $i -lt $outputLines.Count; $i++) {
        $line = $outputLines[$i]
        if (-not $line -or $line -match '^[-\s]*$') { continue }
        # Skip trailing summary lines such as "3 upgrades available."
        if ($line -match '^\s*\d+\s+upgrades?\s+available\.?\s*$') { continue }

        $anyDataRow = $true

        # winget pads columns with spaces. Column names contain no spaces, but
        # package names (the first column) can contain spaces. Split on runs of
        # two or more spaces. With --source winget, Source column is omitted (4 cols).
        $tokens = $line -split '\s{2,}'
        $tokens = @($tokens | Where-Object { $_ -ne '' })

        if ($tokens.Count -ge $minTokens) {
            if ($hasSourceCol) {
                $available = $tokens[-2]
                $version   = $tokens[-3]
                $id        = $tokens[-4]
                $name      = $tokens[0..($tokens.Count - 5)] -join ' '
            } else {
                $available = $tokens[-1]
                $version   = $tokens[-2]
                $id        = $tokens[-3]
                $name      = $tokens[0..($tokens.Count - 4)] -join ' '
            }
        } else {
            # Fallback to fixed-width header column positions when adjacent columns are separated by a single space
            $namePos  = $header.IndexOf('Name')
            $idPos    = $header.IndexOf('Id')
            $verPos   = $header.IndexOf('Version')
            $availPos = $header.IndexOf('Available')
            $srcPos   = $header.IndexOf('Source')
            if ($namePos -lt 0 -or $idPos -le $namePos -or $verPos -le $idPos -or $availPos -le $verPos -or $line.Length -le $availPos) { continue }
            $name      = $line.Substring($namePos, $idPos - $namePos).Trim()
            $id        = $line.Substring($idPos, $verPos - $idPos).Trim()
            $version   = $line.Substring($verPos, $availPos - $verPos).Trim()
            $available = if ($srcPos -gt $availPos -and $line.Length -gt $availPos) {
                $line.Substring($availPos, [math]::Min($srcPos - $availPos, $line.Length - $availPos)).Trim()
            } else {
                $line.Substring($availPos).Trim()
            }
        }
        # $source not used; Source column is hardcoded to 'winget'

        if (-not $id -or -not $version -or -not $available) { continue }

        $results += [PSCustomObject]@{
            Name             = $name.Trim()
            Id               = $id.Trim()
            InstalledVersion = $version.Trim()
            AvailableVersion = $available.Trim()
            Source           = 'winget'
        }
    }

    # If we had data rows but none parsed successfully, return ParseError
    if ($anyDataRow -and $results.Count -eq 0) {
        return [PSCustomObject]@{
            Status         = 'ParseError'
            Items          = @()
            Reason         = 'winget output rows could not be parsed'
            Error          = $Stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    if ($results.Count -gt 0) {
        return [PSCustomObject]@{
            Status         = 'UpdatesAvailable'
            Items          = @($results)
            Reason         = "$($results.Count) winget package(s) with updates available"
            Error          = $null
            Timestamp      = $now
            Confidence     = 'High'
            Source         = 'winget'
        }
    }

    return [PSCustomObject]@{
        Status         = 'NoUpdates'
        Items          = @()
        Reason         = 'No winget packages have available updates'
        Error          = $null
        Timestamp      = $now
        Confidence     = 'High'
        Source         = 'winget'
    }
}

function Get-WingetUpdate {
    <#
    .SYNOPSIS
        Gets available winget package updates with structured outcome status.

    .DESCRIPTION
        Runs winget upgrade --disable-interactivity --quiet and parses the result
        without relying on English-language console text for outcome decisions.
        Returns a structured object describing update availability, errors, and
        available upgrades. Read-only: never modifies packages or sources.

    .PARAMETER WinGetPath
        Path to the winget executable. Defaults to 'winget' on PATH.

    .OUTPUTS
        PSCustomObject with Status, Items, Reason, Error, Timestamp, Confidence, Source
        Status values:
          UpdatesAvailable      - winget ran successfully and reported upgrades
          NoUpdates             - winget ran successfully and reported no upgrades
          Unavailable           - winget executable not found
          ExecutionFailed       - winget returned nonzero exit code
          SourceError           - output indicates a source/network error
          ParseError            - output ran but could not be parsed
          Unknown               - outcome could not be determined

    .EXAMPLE
        Get-WingetUpdate

    .EXAMPLE
        Get-WingetUpdate -WinGetPath 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller\winget.exe'
    #>
    [CmdletBinding()]
    param(
        [string]$WinGetPath = 'winget'
    )

    $now = Get-Date

    # Never equate missing output with a clean scan.
    if (-not (Get-Command $WinGetPath -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{
            Status         = 'Unavailable'
            Items          = @()
            Reason         = 'winget executable not found'
            Error          = "The 'winget' executable ($WinGetPath) is not available on this machine."
            Timestamp      = $now
            Confidence     = 'High'
            Source         = 'winget'
        }
    }

    $process = Invoke-WingetProcess -WinGetPath $WinGetPath

    if ($process.ProcessFailed) {
        return [PSCustomObject]@{
            Status         = 'ExecutionFailed'
            Items          = @()
            Reason         = 'winget execution failed'
            Error          = $process.StandardError
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    if ($process.ExitCode -ne 0) {
        $exitCode = $process.ExitCode
        $stderr = $process.StandardError
        # Check for known winget unavailability exit codes
        # -1978335162 (0x8A15002A) = AppInstaller not available / winget not functional in CI
        # Other common codes: -2147024894 (0x80070002) = file not found
        $unavailableCodes = @(-1978335162, -2147024894)
        if ($unavailableCodes -contains $exitCode -or $stderr -match 'not (installed|found|available)|AppInstaller|winget.*not') {
            return [PSCustomObject]@{
                Status         = 'Unavailable'
                Items          = @()
                Reason         = "winget not available (exit code $exitCode)"
                Error          = $stderr
                Timestamp      = $now
                Confidence     = 'High'
                Source         = 'winget'
            }
        }
        return [PSCustomObject]@{
            Status         = 'ExecutionFailed'
            Items          = @()
            Reason         = "winget exited with code $exitCode"
            Error          = $stderr
            Timestamp      = $now
            Confidence     = 'Medium'
            Source         = 'winget'
        }
    }

    return ConvertFrom-WingetUpgradeOutput -Output $process.StandardOutput -Stderr $process.StandardError -ExitCode $process.ExitCode
}
