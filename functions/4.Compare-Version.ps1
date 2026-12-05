function Compare-Version {
    <#
    .SYNOPSIS
        Compares two version strings.

    .PARAMETER Version1
        First version string

    .PARAMETER Version2
        Second version string

    .OUTPUTS
        -1 if Version1 < Version2, 0 if equal, 1 if Version1 > VersionVersion2
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Version1,
        [Parameter(Mandatory=$true)][string]$Version2
    )

    # Normalize version strings: remove leading 'v', split by non-numeric separators
    $normalize = {
        param([string]$v)
        $v = $v -replace '^v', ''
        # Split by common separators and convert to 64-bit integers (handles large build timestamps)
        $parts = $v -split '[^0-9]+' | Where-Object { $_ -ne '' } | ForEach-Object { [int64]$_ }
        return $parts
    }

    $v1Parts = & $normalize $Version1
    $v2Parts = & $normalize $Version2

    # Compare each component
    $maxLen = [math]::Max($v1Parts.Count, $v2Parts.Count)
    for ($i = 0; $i -lt $maxLen; $i++) {
        $p1 = if ($i -lt $v1Parts.Count) { $v1Parts[$i] } else { 0 }
        $p2 = if ($i -lt $v2Parts.Count) { $v2Parts[$i] } else { 0 }
        if ($p1 -lt $p2) { return -1 }
        if ($p1 -gt $p2) { return 1 }
    }
    return 0
}