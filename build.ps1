$ErrorActionPreference = 'Stop'
$taskCompiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $taskCompiler)) { throw '64-bit .NET Framework compiler not found.' }
$taskSource = Join-Path $PSScriptRoot 'Program.cs'
$taskExe = Join-Path $PSScriptRoot 'CS2-ESP.exe'
& $taskCompiler /nologo /target:exe /platform:x64 /optimize+ /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll "/out:$taskExe" $taskSource
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
& $taskExe --self-test
if ($LASTEXITCODE -ne 0) { throw 'Self-test failed.' }
