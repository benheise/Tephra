<#
.SYNOPSIS
    Tephra engine for PowerShell: loads dotnet/Tephra.cs (C# 5; Windows PowerShell 5.1 and PowerShell 7).

.DESCRIPTION
    Dot-source this file, then:

        $lib = Import-TephraLibrary -Path .\tephra.json
        $obs = New-TephraObservation -Port 443
        Add-TephraHttpResponse -Observation $obs -Url $url -Status 200 -Headers @(,@('Server','nginx/1.25.3')) -Body $html
        Invoke-TephraMatch -Library $lib -Observation $obs

    Hinterland embeds Tephra.cs in its own build; this wrapper is for scripts and for the conformance runner.
#>
Set-StrictMode -Version 2.0

if (-not ('TephraEngine.Library' -as [type])) {
    $src = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Tephra.cs')
    Add-Type -TypeDefinition $src -Language CSharp
}

function Import-TephraLibrary {
    param([Parameter(Mandatory = $true)][string]$Path)
    [TephraEngine.Library]::Load((Resolve-Path -LiteralPath $Path).ProviderPath)
}

function New-TephraObservation {
    param([int]$Port = 0)
    $o = New-Object TephraEngine.Observation
    $o.Port = $Port
    $o
}

function Add-TephraHttpResponse {
    param(
        [Parameter(Mandatory = $true)][TephraEngine.Observation]$Observation,
        [string]$Prefix = '',
        [string]$Url = '',
        [int]$Status = 0,
        [object[]]$Headers = @(),
        [string]$Body = ''
    )
    $r = New-Object TephraEngine.HttpResponse
    $r.Url = $Url; $r.Status = $Status; $r.Body = $Body
    foreach ($h in $Headers) { $r.Headers.Add([string[]]@([string]$h[0], [string]$h[1])) }
    [TephraEngine.Http]::Extract($Observation, $Prefix, $r)
}

function Invoke-TephraMatch {
    param(
        [Parameter(Mandatory = $true)][TephraEngine.Library]$Library,
        [Parameter(Mandatory = $true)][TephraEngine.Observation]$Observation,
        [switch]$IncludeUnverified
    )
    $Library.Match($Observation, [bool]$IncludeUnverified)
}
