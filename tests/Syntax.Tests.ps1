# Syntax validation tests - ensures broken PowerShell files are caught
$repoRoot = Split-Path $PSScriptRoot -Parent

Describe "Syntax Validation" {
    It "All .ps1 and .psm1 files parse cleanly" {
        $errors = @()
        $files = Get-ChildItem -Path $repoRoot -Recurse -Include *.ps1,*.psm1,*.psd1 |
            Where-Object { $_.Name -notmatch '^test-' } | ForEach-Object { $_.FullName }

        foreach ($file in $files) {
            $errs = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$errs)
            if ($errs -and $errs.Count -gt 0) {
                $errors += "${file}: $($errs[0].Message) (line $($errs[0].Extent.StartLineNumber))"
            }
        }

        if ($errors.Count -gt 0) {
            throw "Parse errors found:`n$($errors -join "`n")"
        }
    }

    It "Detects a broken file with missing closing brace" {
        $brokenFile = Join-Path $env:TEMP 'test-broken.ps1'
        'function Test-Broken { ' | Set-Content $brokenFile
        $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($brokenFile, [ref]$null, [ref]$errs)
        $errs.Count | Should -BeGreaterThan 0
        Remove-Item $brokenFile -ErrorAction SilentlyContinue
    }
}