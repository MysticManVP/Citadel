# Builds and runs the end-to-end test lab.  -Filter is a regex over test names; -Quick is a shorter run.
# Child processes are confined to a kill-on-close job object that TestLab.exe creates for itself,
# so they die with it however it ends (including Ctrl+C or this script being stopped).
# -Slot 1 and -Slot 2 can run at the same time; tests that measure speed belong in a run of their own.
# all.ps1 runs everything that way.
param([string]$Filter, [switch]$Quick, [string]$Engine, [ValidateSet(0, 1, 2)][int]$Slot = 0)
$env:LAB_SLOT = $Slot
if (-not $env:LAB_ENGINE) { $env:LAB_ENGINE = Join-Path (Split-Path $PSScriptRoot) 'engine\bin\rclone.exe' }
$ErrorActionPreference = 'Stop'
$test = $PSScriptRoot
$src = Join-Path (Split-Path $test) 'src'
$tmp = Join-Path $test 'tmp'
New-Item -ItemType Directory -Force $tmp | Out-Null

$csc = Get-ChildItem "$env:ProgramFiles\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\Roslyn\csc.exe",
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\Roslyn\csc.exe" -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $csc) { throw 'Roslyn csc.exe not found' }
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$refs = 'mscorlib','Microsoft.CSharp','System','System.Core','System.Security','System.Web.Extensions','System.Net.Http','System.Windows.Forms','System.Drawing','System.Management' |
    ForEach-Object { "/r:$fw\$_.dll" }
if ($Engine) { $engineFiles = @(Get-ChildItem $Engine | ForEach-Object FullName) }
else { $engineFiles = @(Get-ChildItem "$src\Engine*.cs" -ErrorAction SilentlyContinue | ForEach-Object FullName) }
$lab = @("$test\TestLab.cs", "$test\Lab.cs", "$test\Security.cs", "$test\Streaming.cs", "$test\Records.cs", "$test\Trust.cs", "$src\Contracts.cs")
$exe = Join-Path $tmp "TestLab$(if ($Slot) { $Slot }).exe"
# Build like build.ps1 does, so engine code gets the same .NET behaviour (TLS defaults, path handling).
$attr = Join-Path $tmp "TargetFramework$Slot.cs"
'[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]' | Set-Content $attr -Encoding utf8
$lab += $attr
$manifest = Join-Path (Split-Path $test) 'assets\app.manifest'
if (Test-Path $manifest) { $refs += "/win32manifest:$manifest" }

function Invoke-Build($files) {
    $out = & $csc.FullName /nologo /noconfig /nostdlib+ /utf8output /codepage:65001 /platform:x64 /target:exe /warn:1 "/out:$exe" $refs $files
    $out | ForEach-Object { Write-Host $_ }
    return $LASTEXITCODE -eq 0
}

$note = $null
if ($engineFiles.Count -eq 0) { $note = 'engine: src/Engine*.cs not present; only harness tests can run' }
$ok = Invoke-Build ($lab + $engineFiles)
if (-not $ok -and $engineFiles.Count -gt 0) {
    $note = 'engine: src/Engine*.cs DOES NOT COMPILE (errors above); only harness tests can run'
    $ok = Invoke-Build $lab
}
if (-not $ok) { throw 'test lab failed to compile' }
if ($note) { Write-Warning $note }

$a = @('--testdir', $test)
if ($Filter) { $a += '--filter', $Filter }
if ($Quick) { $a += '--quick' }
$p = $null
try {
    $p = Start-Process $exe -ArgumentList (($a | ForEach-Object { '"' + $_ + '"' }) -join ' ') -NoNewWindow -PassThru
    $null = $p.Handle
    $p.WaitForExit()
    $code = $p.ExitCode
}
finally {
    # Killing TestLab closes its job, which takes every server and engine process with it.
    if ($p -and -not $p.HasExited) { $p.Kill(); $p.WaitForExit(10000) | Out-Null }
    # Remove the short-path junction (the link only, never its target).
    if ($p) {
        $link = Join-Path ([IO.Path]::GetTempPath()) "citadel-lab\$($p.Id)"
        if (Test-Path $link) { try { [IO.Directory]::Delete($link) } catch {} }
        Remove-Item "$link-sshd" -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($note) { Add-Content (Join-Path $test $(if ($Slot) { "results-slot$Slot.txt" } else { 'results.txt' })) $note -Encoding UTF8 }
# Keep logs, drop the large test data.
Get-ChildItem (Join-Path $tmp "run-$($p.Id)") -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -gt 1MB -and $_.Extension -ne '.log' } |
    Remove-Item -Force -ErrorAction SilentlyContinue
exit $code
