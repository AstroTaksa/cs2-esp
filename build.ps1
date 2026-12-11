param([switch]$OnlineTests)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$taskCompiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $taskCompiler)) { throw '64-bit .NET Framework compiler not found.' }
$taskTempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$taskBuildDir = Join-Path $taskTempRoot ('CS2-ESP-build-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $taskBuildDir | Out-Null
$taskSource = Join-Path $PSScriptRoot 'Program.cs'
$taskTestsSource = Join-Path $PSScriptRoot 'SecurityTests.cs'
$taskAuditSource = Join-Path $PSScriptRoot 'BuildAudit.cs'
$taskSourceHashes = @{}
foreach ($taskPath in @($taskSource,$taskTestsSource,$taskAuditSource)) { $taskSourceHashes[$taskPath] = (Get-FileHash -LiteralPath $taskPath -Algorithm SHA256).Hash }
$taskLog = [Collections.Generic.List[string]]::new()
function Invoke-CheckedTask {
    param([string]$Executable, [string[]]$Arguments)
    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { throw ('Executable not found: ' + $Executable) }
    $taskSavedPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5 treats native stderr as ErrorRecord; exit code remains authoritative.
        $ErrorActionPreference = 'Continue'
        $taskOutput = & $Executable @Arguments 2>&1
        $taskExit = $LASTEXITCODE
    } finally { $ErrorActionPreference = $taskSavedPreference }
    foreach ($taskLine in $taskOutput) { $taskLog.Add([string]$taskLine); Write-Output ([string]$taskLine) }
    if ($taskExit -ne 0) { throw ('Check failed: ' + [IO.Path]::GetFileName($Executable) + ' (exit ' + $taskExit + ')') }
}
try {
    $taskExe = Join-Path $taskBuildDir 'CS2-ESP.exe'
    $taskTestExe = Join-Path $taskBuildDir 'SecurityTests.exe'
    $taskAuditExe = Join-Path $taskBuildDir 'BuildAudit.exe'
    $taskCompileArgs = @('/nologo','/target:exe','/platform:x64','/optimize+','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:System.Web.Extensions.dll')
    Invoke-CheckedTask $taskCompiler ($taskCompileArgs + @(('/out:' + $taskExe),$taskSource))
    Invoke-CheckedTask $taskCompiler @('/nologo','/target:exe','/platform:x64',('/out:' + $taskAuditExe),$taskAuditSource)
    Invoke-CheckedTask $taskCompiler ($taskCompileArgs + @('/main:Cs2Esp.SecurityTests',('/out:' + $taskTestExe),$taskSource,$taskTestsSource))
    Invoke-CheckedTask $taskExe @('--self-test')
    $taskSecurityArgs = @($PSScriptRoot)
    if ($OnlineTests) { $taskSecurityArgs += '--online' }
    Invoke-CheckedTask $taskTestExe $taskSecurityArgs
    Invoke-CheckedTask $taskAuditExe @($taskExe,(Join-Path $taskBuildDir 'first.normalized'))
    $taskSecondDir = Join-Path $taskBuildDir 'rebuild'
    New-Item -ItemType Directory -Path $taskSecondDir | Out-Null
    $taskSecondExe = Join-Path $taskSecondDir 'CS2-ESP.exe'
    Invoke-CheckedTask $taskCompiler ($taskCompileArgs + @(('/out:' + $taskSecondExe),$taskSource))
    Invoke-CheckedTask $taskAuditExe @($taskSecondExe,(Join-Path $taskBuildDir 'second.normalized'))
    if ((Get-FileHash -LiteralPath (Join-Path $taskBuildDir 'first.normalized')).Hash -ne (Get-FileHash -LiteralPath (Join-Path $taskBuildDir 'second.normalized')).Hash) { throw 'Fresh rebuild is not equivalent.' }
    foreach ($taskPath in $taskSourceHashes.Keys) { if ((Get-FileHash -LiteralPath $taskPath).Hash -ne $taskSourceHashes[$taskPath]) { throw 'Source changed during build.' } }
    $taskExpectedHash = (Get-FileHash -LiteralPath $taskExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $taskFinalExe = Join-Path $PSScriptRoot 'CS2-ESP.exe'
    Copy-Item -LiteralPath $taskExe -Destination $taskFinalExe -Force
    $taskFinalHash = (Get-FileHash -LiteralPath $taskFinalExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($taskExpectedHash -ne $taskFinalHash) { throw 'Copied executable SHA-256 mismatch.' }
    $taskSums = foreach ($taskName in @('CS2-ESP.exe','offsets.json','client_dll.json')) { (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $taskName) -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $taskName }
    [IO.File]::WriteAllLines((Join-Path $PSScriptRoot 'SHA256SUMS.txt'),$taskSums,[Text.UTF8Encoding]::new($false))
    $taskLog.Add('PASS: independent rebuild comparison (excluding timestamp and compiler-generated GUIDs).')
    $taskLog.Add('PASS: final executable SHA256 ' + $taskFinalHash)
    [IO.File]::WriteAllLines((Join-Path $PSScriptRoot 'TEST_RESULTS.txt'),$taskLog,[Text.UTF8Encoding]::new($false))
    Write-Output ('SHA256 EXE: ' + $taskFinalHash)
} catch {
    $taskLog.Add('FAIL: ' + $_.Exception.Message)
    [IO.File]::WriteAllLines((Join-Path $PSScriptRoot 'TEST_RESULTS.txt'),$taskLog,[Text.UTF8Encoding]::new($false))
    throw
} finally {
    # Delete only the exact, newly created task directory under the resolved temp root.
    $taskResolvedBuildDir = [IO.Path]::GetFullPath($taskBuildDir)
    if ((Split-Path -Parent $taskResolvedBuildDir) -ne $taskTempRoot.TrimEnd('\') -or (Split-Path -Leaf $taskResolvedBuildDir) -notmatch '^CS2-ESP-build-[0-9a-f]{32}$') { throw 'Unsafe temporary cleanup target.' }
    if (Test-Path -LiteralPath $taskResolvedBuildDir) { Remove-Item -LiteralPath $taskResolvedBuildDir -Recurse -Force }
}
