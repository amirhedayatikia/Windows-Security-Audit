function Compare-Version {
    <#
    .SYNOPSIS
        Compares two version strings (supports arbitrary-precision numeric components and SemVer pre-release tags).

    .PARAMETER Version1
        First version string

    .PARAMETER Version2
        Second version string

    .OUTPUTS
        -1 if Version1 < Version2, 0 if equal, 1 if Version1 > Version2
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Version1,
        [Parameter(Mandatory=$true)][string]$Version2
    )

    $parseVersion = {
        param([string]$v)
        $clean = ($v -replace '^[vV]', '').Trim()
        # SemVer build metadata (+...) does not affect version precedence
        $clean = $clean -replace '\+.*$', ''
        $pre = $null
        $dashIdx = $clean.IndexOf('-')
        if ($dashIdx -ge 0) {
            $pre = $clean.Substring($dashIdx + 1)
            $clean = $clean.Substring(0, $dashIdx)
        }
        $numParts = @($clean -split '[^0-9]+' | Where-Object { $_ -ne '' } | ForEach-Object {
            [System.Numerics.BigInteger]::Parse($_, [System.Globalization.CultureInfo]::InvariantCulture)
        })
        return [PSCustomObject]@{ Core = $numParts; PreRelease = $pre }
    }

    $p1Obj = & $parseVersion $Version1
    $p2Obj = & $parseVersion $Version2

    # Compare numeric core components using BigInteger (never overflows on >19-digit components)
    $maxLen = [math]::Max($p1Obj.Core.Count, $p2Obj.Core.Count)
    for ($i = 0; $i -lt $maxLen; $i++) {
        $n1 = if ($i -lt $p1Obj.Core.Count) { $p1Obj.Core[$i] } else { [System.Numerics.BigInteger]::Zero }
        $n2 = if ($i -lt $p2Obj.Core.Count) { $p2Obj.Core[$i] } else { [System.Numerics.BigInteger]::Zero }
        $cmp = $n1.CompareTo($n2)
        if ($cmp -lt 0) { return -1 }
        if ($cmp -gt 0) { return 1 }
    }

    # Core versions are equal: compare SemVer pre-release precedence (release > pre-release)
    $hasPre1 = -not [string]::IsNullOrEmpty($p1Obj.PreRelease)
    $hasPre2 = -not [string]::IsNullOrEmpty($p2Obj.PreRelease)
    if (-not $hasPre1 -and -not $hasPre2) { return 0 }
    if ($hasPre1 -and -not $hasPre2) { return -1 }
    if (-not $hasPre1 -and $hasPre2) { return 1 }

    $pre1Parts = $p1Obj.PreRelease -split '\.'
    $pre2Parts = $p2Obj.PreRelease -split '\.'
    $preMax = [math]::Max($pre1Parts.Count, $pre2Parts.Count)
    for ($i = 0; $i -lt $preMax; $i++) {
        if ($i -ge $pre1Parts.Count) { return -1 }
        if ($i -ge $pre2Parts.Count) { return 1 }
        $s1 = $pre1Parts[$i]
        $s2 = $pre2Parts[$i]
        $isNum1 = $s1 -match '^[0-9]+$'
        $isNum2 = $s2 -match '^[0-9]+$'
        if ($isNum1 -and $isNum2) {
            $b1 = [System.Numerics.BigInteger]::Parse($s1, [System.Globalization.CultureInfo]::InvariantCulture)
            $b2 = [System.Numerics.BigInteger]::Parse($s2, [System.Globalization.CultureInfo]::InvariantCulture)
            $c = $b1.CompareTo($b2)
            if ($c -lt 0) { return -1 }
            if ($c -gt 0) { return 1 }
        } elseif ($isNum1 -and -not $isNum2) {
            return -1
        } elseif (-not $isNum1 -and $isNum2) {
            return 1
        } else {
            $c = [string]::CompareOrdinal($s1, $s2)
            if ($c -lt 0) { return -1 }
            if ($c -gt 0) { return 1 }
        }
    }
    return 0
}