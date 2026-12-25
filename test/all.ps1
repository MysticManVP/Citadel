# Runs every test: two halves side by side, then the ones that measure speed or time on a quiet PC.
$ErrorActionPreference = 'Stop'
$alone = '^(harness\.proxy|throughput\.|busy_pc\.|limit\.|streaming\.|privacy\.(holding_file|no_download)|idle\.)'
$first = '^(rename_race\.|sshd\.|sftp\.|integrity\.|harness\.scanner)'
$second = "^(?!($($alone.Substring(1)))|($($first.Substring(1)))).*"
$run = Join-Path $PSScriptRoot 'run.ps1'
function Start-Lab($slot, $filter) {
    $i = New-Object Diagnostics.ProcessStartInfo 'powershell.exe', "-NoProfile -ExecutionPolicy Bypass -File `"$run`" -Slot $slot -Filter `"$filter`""
    $i.UseShellExecute = $false; $i.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($i); $null = $p.Handle; $p
}
$a = Start-Lab 1 $first; Start-Sleep 8; $b = Start-Lab 2 $second
$a.WaitForExit(); $b.WaitForExit()
$c = Start-Lab 0 $alone; $c.WaitForExit()
$lines = 'results-slot1.txt', 'results-slot2.txt', 'results.txt' | ForEach-Object { Get-Content (Join-Path $PSScriptRoot $_) -Encoding UTF8 }
$tests = $lines -match '^(PASS|FAIL|SKIP) '
$tests | Set-Content (Join-Path $PSScriptRoot 'results-all.txt') -Encoding UTF8
$tests -match '^(FAIL|SKIP)'
"ALL pass=$(@($tests -match '^PASS').Count) fail=$(@($tests -match '^FAIL').Count) skip=$(@($tests -match '^SKIP').Count)"
exit @($tests -match '^FAIL').Count
