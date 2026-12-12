<#
.SYNOPSIS
    Compiles dotnet/Tephra.cs as C# 5 against the .NET Framework 4.7.2 reference assemblies, which is what
    Windows PowerShell 5.1's Add-Type uses, so a C# 6 feature or a .NET Core-only API fails here and not on a
    Windows host. Needs PowerShell 7 (for Roslyn) and the reference assemblies from the NuGet package
    microsoft.netframework.referenceassemblies.net472 (build/.NETFramework/v4.7.2).

    pwsh -NoProfile -File dotnet/Test-CSharp5.ps1 -RefDir <dir>/build/.NETFramework/v4.7.2
#>
param([Parameter(Mandatory = $true)][string]$RefDir, [string[]]$Path = @((Join-Path $PSScriptRoot 'Tephra.cs'), (Join-Path $PSScriptRoot 'TephraTest.cs')))
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSHOME 'Microsoft.CodeAnalysis.dll')
Add-Type -Path (Join-Path $PSHOME 'Microsoft.CodeAnalysis.CSharp.dll')
$po = [Microsoft.CodeAnalysis.CSharp.CSharpParseOptions]::new([Microsoft.CodeAnalysis.CSharp.LanguageVersion]::CSharp5)
$trees = foreach ($p in $Path) { [Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText((Get-Content -Raw -LiteralPath $p), $po, $p) }
$refs = foreach ($n in 'mscorlib', 'System', 'System.Core') { [Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile((Join-Path $RefDir "$n.dll")) }
$co = [Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new([Microsoft.CodeAnalysis.OutputKind]::DynamicallyLinkedLibrary)
$comp = [Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create('TephraCheck', [Microsoft.CodeAnalysis.SyntaxTree[]]$trees, [Microsoft.CodeAnalysis.MetadataReference[]]$refs, $co)
$ms = [IO.MemoryStream]::new()
$res = $comp.Emit($ms)
$diags = @($res.Diagnostics | Where-Object { $_.Severity -ge [Microsoft.CodeAnalysis.DiagnosticSeverity]::Warning })
foreach ($d in $diags) { Write-Output ("{0} {1}: {2} @ {3}" -f $d.Severity, $d.Id, $d.GetMessage(), $d.Location.GetLineSpan()) }
Write-Output ("C# 5 / .NET Framework 4.7.2 compile: success={0} diagnostics={1}" -f $res.Success, $diags.Count)
if (-not $res.Success -or $diags.Count -gt 0) { exit 1 }
