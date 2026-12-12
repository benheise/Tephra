<#
.SYNOPSIS
    Conformance runner for the .NET engine: every case in conformance/ must give the reference engine's output.
    pwsh -NoProfile -File dotnet/Test-Tephra.ps1        (Windows PowerShell 5.1: powershell -File ...)
#>
param([string]$Root = (Split-Path -Parent $PSScriptRoot))
$ErrorActionPreference = 'Stop'
# compile the engine and the test helpers together (Tephra.ps1 then finds the engine loaded)
if (-not ('TephraEngine.ConformanceCase' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'Tephra.cs'), (Join-Path $PSScriptRoot 'TephraTest.cs')
}
. (Join-Path $PSScriptRoot 'Tephra.ps1')

$suites = @(@('dist/tephra.json', 'conformance/cases'), @('conformance/engine/library.json', 'conformance/engine/cases'))
$failures = 0; $total = 0
foreach ($s in $suites) {
    $lib = [TephraEngine.Library]::Load((Join-Path $Root $s[0]))
    foreach ($e in $lib.TestExamples()) { Write-Output "FAIL $($s[0]) $e"; $failures++ }
    foreach ($f in Get-ChildItem -LiteralPath (Join-Path $Root $s[1]) -Filter *.json | Sort-Object Name) {
        $total++
        $case = [TephraEngine.Json]::Parse([IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8))
        $obs = [TephraEngine.ConformanceCase]::Observe($case)
        $unv = [TephraEngine.ConformanceCase]::IncludeUnverified($case)
        $got = [TephraEngine.ConformanceCase]::Detections($lib.Match($obs, $unv))
        [TephraEngine.Library]::UsePrefilter = $false
        $raw = [TephraEngine.ConformanceCase]::Detections($lib.Match($obs, $unv))
        [TephraEngine.Library]::UsePrefilter = $true
        $want = [TephraEngine.ConformanceCase]::Canon($case['expect'])
        $ext = [TephraEngine.ConformanceCase]::Extracted($case, $obs)
        $wantExt = if ($case.ContainsKey('extracted')) { [TephraEngine.ConformanceCase]::Canon($case['extracted']) } else { 'null' }
        if ($got -ne $raw) { Write-Output "FAIL $($f.Name): the prefilter changed the result"; $failures++ }
        if ($got -ne $want) { Write-Output "FAIL $($f.Name): detections differ`n  got  $got`n  want $want"; $failures++ }
        $emptyExt = @('null', '{}')
        if ($ext -ne $wantExt -and -not ($emptyExt -contains $ext -and $emptyExt -contains $wantExt)) {
            Write-Output "FAIL $($f.Name): extracted fields differ`n  got  $ext`n  want $wantExt"; $failures++
        }
    }
}
Write-Output ("{0} case(s), {1} failure(s), {2} regex timeout(s); PowerShell {3}" -f $total, $failures, [TephraEngine.Library]::Timeouts, $PSVersionTable.PSVersion)
if ($failures -gt 0) { exit 1 }
