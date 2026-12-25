# Drives the real Citadel.exe through its own windows, against throwaway servers on this PC.
# Uses drives S: and T: and a scratch data folder; stops only the processes it started.
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Work, [string]$Shots)
$ErrorActionPreference = 'Stop'
foreach ($l in 'S', 'T') { if (Test-Path "${l}:\") { throw "$l`: is in use" } }
if (Test-Path $Work) { throw 'work folder must be new' }
$data = "$Work\data"
New-Item -ItemType Directory $data, "$Work\srv" | Out-Null
$env:CITADEL_DATA = $data
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class W {
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
 public struct R { public int L, T, Rt, B; } }
'@
$A = [Windows.Automation.AutomationElement]; $script:fail = 0; $script:pass = 0
function Check($name, $ok, $info = '') { if ($ok) { $script:pass++; "PASS $name  $info" } else { $script:fail++; "FAIL $name  $info" } }
function Wait($sec, [scriptblock]$until) { $t = [Diagnostics.Stopwatch]::StartNew(); while ($t.Elapsed.TotalSeconds -lt $sec) { try { $r = & $until } catch { $r = $null }; if ($r) { return $r }; Start-Sleep -Milliseconds 150 }; $null }
function Cond($p, $v) { New-Object Windows.Automation.PropertyCondition($p, $v) }
function Find($prop, $value, $sec = 15) {
  Wait $sec { foreach ($w in $A::RootElement.FindAll('Children', (Cond $A::ProcessIdProperty $script:app.Id))) {
      $e = $w.FindFirst('Descendants', (Cond $prop $value)); if ($e) { return $e } } } }
function Id($id, $sec = 15) { $e = Find $A::AutomationIdProperty $id $sec; if (-not $e) { throw "no element $id" }; $e }
function Named($n, $sec = 15) { $e = Find $A::NameProperty $n $sec; if (-not $e) { throw "no element named $n" }; $e }
function Press($e) { [void](Wait 15 { $e.Current.IsEnabled }); $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); Start-Sleep -Milliseconds 350 }
function Text($id, $v) { (Id $id).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($v) }
function Pick($id, $item) {
  $c = Id $id; $x = $c.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern); $x.Expand(); Start-Sleep -Milliseconds 300
  $i = Wait 5 { $c.FindFirst('Descendants', (Cond $A::NameProperty $item)) }; if (-not $i) { throw "no item $item" }
  $i.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select(); $x.Collapse(); Start-Sleep -Milliseconds 200 }
function Shot($name) {
  if (-not $Shots) { return }
  $r = New-Object W+R; [void][W]::GetWindowRect($script:h, [ref]$r)
  $b = New-Object Drawing.Bitmap ($r.Rt - $r.L), ($r.B - $r.T); $g = [Drawing.Graphics]::FromImage($b); $dc = $g.GetHdc()
  [void][W]::PrintWindow($script:h, $dc, 2); $g.ReleaseHdc($dc); $g.Dispose(); $b.Save("$Shots\$name.png"); $b.Dispose() }
function Launch($arg) {
  $script:app = if ($arg) { Start-Process $Exe $arg -PassThru } else { Start-Process $Exe -PassThru }; $null = $script:app.Handle }
function Window { $w = Wait 30 { $A::RootElement.FindFirst('Children', (Cond $A::ProcessIdProperty $script:app.Id)) }; $script:h = [IntPtr]$w.Current.NativeWindowHandle }
function Rand($n) { $b = New-Object byte[] $n; (New-Object Random).NextBytes($b); , $b }
function Same($f, $b) { if (-not (Test-Path $f)) { return $false }; $x = [IO.File]::ReadAllBytes($f); $x.Length -eq $b.Length -and [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash($x)) -eq [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash($b)) }
function Kids { @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($script:app.Id)" | Where-Object Name -eq 'rclone.exe') }

# Throwaway servers. Names below are markers that must never be found in Citadel's own files.
$user = 'usrmarkq7'; $login = 'Pw' + [Guid]::NewGuid().ToString('N'); $secret = 'markerfile-q7'
$csc = Get-ChildItem "$env:ProgramFiles\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\Roslyn\csc.exe" | Select-Object -First 1
$lab = Split-Path $PSScriptRoot
& $csc.FullName /nologo /platform:x64 "/out:$Work\Servers.exe" /r:System.Management.dll "$PSScriptRoot\Servers.cs" "$lab\Lab.cs"
if ($LASTEXITCODE) { throw 'servers did not compile' }
$i = New-Object Diagnostics.ProcessStartInfo "$Work\Servers.exe", "`"$Work\srv`""
$i.UseShellExecute = $false; $i.CreateNoWindow = $true
$i.EnvironmentVariables['APPTEST_USER'] = $user; $i.EnvironmentVariables['APPTEST_LOGIN'] = $login
$servers = [Diagnostics.Process]::Start($i)
if (-not (Wait 30 { Test-Path "$Work\srv\ready" })) { throw 'servers did not start' }
Start-Sleep -Milliseconds 300
$sp, $rootS, $fp, $rootT = Get-Content "$Work\srv\ready"
$folder = @{ S = $rootS; T = $rootT }; foreach ($r in $rootS, $rootT) { New-Item -ItemType Directory "$r\docs" | Out-Null }
$runBefore = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').PSObject.Properties | Where-Object Name -match 'Citadel'
try {
  Start-Sleep 1
  $t = [Diagnostics.Stopwatch]::StartNew(); Launch; Window
  Press (Id 'EmptyAddButton'); Check 'start.first_window' $true ('{0:n1} s to a usable window' -f $t.Elapsed.TotalSeconds)
  Text 'HostBox' '127.0.0.1'; Text 'PortBox' "$sp"; Text 'UserBox' $user; Text 'PasswordBox' $login; Text 'NameBox' 'Lab SFTP'; Pick 'LetterBox' 'S:'
  Press (Id 'SaveButton'); $d = Id 'DetailBox'
  Check 'add.sftp_asks_trust' ($d.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).Current.Value -match 'SHA256') ''
  Press (Id 'YesButton'); $t.Restart()
  Check 'add.sftp_mounts' (Wait 25 { Test-Path 'S:\docs' }) ('{0:n1} s from trust to drive' -f $t.Elapsed.TotalSeconds)
  Check 'add.sftp_shows_connected' (Find $A::NameProperty 'Disconnect Lab SFTP' 10) ''
  $net = (New-Object IO.DriveInfo 'S').DriveType; Check 'drive.network_type' ($net -eq 'Network') "$net"

  Press (Id 'AddButton'); Pick 'TypeBox' 'FTPS'
  Text 'HostBox' '127.0.0.1'; Text 'PortBox' "$fp"; Text 'UserBox' $user; Text 'PasswordBox' $login; Text 'NameBox' 'Lab FTPS'; Pick 'LetterBox' 'T:'
  Press (Id 'SaveButton'); $null = Id 'YesButton' 20
  Check 'add.ftps_asks_certificate' (Find $A::NameProperty 'Windows does not trust this certificate' 5) ''
  Press (Id 'YesButton'); Check 'add.ftps_mounts' (Wait 25 { Test-Path 'T:\docs' }) ''
  $null = Wait 10 { Find $A::NameProperty 'Disconnect Lab FTPS' 1 }; Shot 'app-connected'

  foreach ($l in 'S', 'T') {
    $root = $folder[$l]; $b = Rand 5000000; $n = "$secret-$l.bin"
    [IO.File]::WriteAllBytes("${l}:\docs\$n", $b)
    Check "$l.write" (Wait 15 { Same "$root\docs\$n" $b }) ''
    Check "$l.read" (Same "${l}:\docs\$n" $b) ''
    $b[1234567] = $b[1234567] -bxor 255; $f = [IO.File]::Open("${l}:\docs\$n", 'Open', 'ReadWrite'); [void]$f.Seek(1234567, 'Begin'); $f.WriteByte($b[1234567]); $f.Close()
    Check "$l.edit_in_place" (Wait 15 { Same "$root\docs\$n" $b }) ''
    Rename-Item "${l}:\docs\$n" "r-$n"; Check "$l.rename" (Wait 10 { (Same "$root\docs\r-$n" $b) -and -not (Test-Path "$root\docs\$n") }) ''
    New-Item -ItemType Directory "${l}:\docs\dir-$l" | Out-Null; Check "$l.mkdir" (Wait 10 { Test-Path "$root\docs\dir-$l" }) ''
    Remove-Item "${l}:\docs\r-$n"; Check "$l.delete" (Wait 10 { -not (Test-Path "$root\docs\r-$n") }) ''
    $null = Get-ChildItem "${l}:\docs"; $t.Restart(); [IO.File]::WriteAllText("$root\docs\remote-$l.txt", 'hi')
    Check "$l.remote_change_appears" (Wait 15 { (Get-ChildItem "${l}:\docs").Name -contains "remote-$l.txt" }) ('{0:n1} s' -f $t.Elapsed.TotalSeconds)
  }

  # Limits set in the window apply to a drive that is already connected.
  [IO.File]::WriteAllBytes("$rootS\big.bin", (Rand 24000000)); $null = Wait 10 { Test-Path 'S:\big.bin' }
  Press (Named 'Speed limits for Lab SFTP'); Text 'DownBox' '2'; Press (Id 'ApplyButton'); Start-Sleep 1
  $t.Restart(); $f = [IO.File]::OpenRead('S:\big.bin'); $buf = New-Object byte[] 1000000; $n = 0; while ($n -lt 16000000 -and ($k = $f.Read($buf, 0, $buf.Length)) -gt 0) { $n += $k }; $f.Close()
  $mb = $n / 1e6 / $t.Elapsed.TotalSeconds; Check 'limit.applies_live' ($mb -gt 1.4 -and $mb -lt 3) ('{0:n2} MB/s with a limit of 2 (short read, so read-ahead counts)' -f $mb)
  Press (Named 'Speed limits for Lab SFTP'); Press (Id 'DownNone'); Press (Id 'ApplyButton')

  # Tray: closing keeps drives; opening again brings the same copy back.
  [void][W]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero); Start-Sleep 2
  Check 'tray.close_keeps_drives' (-not [W]::IsWindowVisible($h) -and (Test-Path 'S:\docs') -and (Test-Path 'T:\docs')) ''
  $q = Start-Process $Exe -PassThru; $null = $q.Handle; [void]$q.WaitForExit(15000); Check 'tray.reopen' ((Wait 5 { [W]::IsWindowVisible($h) }) -and $q.HasExited) ''

  # No records and no secrets in Citadel's folder or on command lines while in use.
  function Scan($why) {
    $hits = @(); $marks = $user, $login, $secret, 'remote-S', 'remote-T', 'big.bin', '127.0.0.1', 'Lab SFTP', 'dir-S'
    foreach ($f in Get-ChildItem $data -Recurse -File | Where-Object Name -ne 'rclone.exe') {
      foreach ($m in $marks) { if ($f.Name -match [regex]::Escape($m)) { $hits += "$m in a name" } }
      try { $s = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite,Delete'); $x = New-Object byte[] $s.Length; [void]$s.Read($x, 0, $x.Length); $s.Close() } catch { continue }
      $a8 = [Text.Encoding]::GetEncoding(28591).GetString($x); $a16 = [Text.Encoding]::Unicode.GetString($x)
      foreach ($m in $marks) { if ($a8.Contains($m) -or $a16.Contains($m)) { $hits += "$m in $($f.FullName.Substring($data.Length))" } } }
    foreach ($k in Kids) { foreach ($m in $user, $login, $secret, "$sp", "$fp") { if ($k.CommandLine.Contains($m)) { $hits += "$m on a command line" } } }
    Check "privacy.$why" ($hits.Count -eq 0) (($hits | Select-Object -Unique) -join '; ') }
  Start-Sleep 6; Scan 'while_connected'
  $wins = Get-Process -Id (Kids).ProcessId | Where-Object MainWindowHandle -ne 0; Check 'engine.no_windows' (-not $wins) "$((Kids).Count) engine process(es)"

  # Crash, then a start like the one at sign-in.
  $ids = (Kids).ProcessId; Stop-Process -Id $app.Id -Force
  Check 'crash.drives_and_engine_gone' (Wait 15 { -not (Test-Path 'S:\') -and -not (Test-Path 'T:\') -and -not (Get-Process -Id $ids -ErrorAction SilentlyContinue) }) ''
  $t.Restart(); Launch '--tray'
  Check 'signin.reconnects_by_itself' (Wait 40 { (Test-Path 'S:\docs') -and (Test-Path 'T:\docs') }) ('{0:n1} s to both drives' -f $t.Elapsed.TotalSeconds)
  $vis = $A::RootElement.FindFirst('Children', (Cond $A::ProcessIdProperty $app.Id)); Check 'signin.stays_hidden' (-not $vis) ''
  $q = Start-Process $Exe -PassThru; [void]$q.WaitForExit(15000); Window

  # Disconnect and connect with the button, then remove from the menu.
  Press (Named 'Disconnect Lab SFTP'); Check 'button.disconnect' (Wait 15 { -not (Test-Path 'S:\') }) ''
  Press (Named 'Connect Lab SFTP'); Check 'button.connect' (Wait 25 { Test-Path 'S:\docs' }) ''
  Press (Named 'More actions for Lab FTPS'); Press (Named 'Remove…'); Press (Id 'YesButton')
  Check 'remove.drive_gone' (Wait 20 { -not (Test-Path 'T:\') }) ''
  Check 'remove.files_untouched' (Test-Path "$rootT\docs\remote-T.txt") ''

  # Quit: with the tray option off, closing the window ends everything.
  Press (Id 'SettingsButton'); $c = Id 'TrayCheck'; $c.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle(); Press (Id 'SaveButton')
  $ids = (Kids).ProcessId; [void][W]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
  Check 'quit.exits' ($app.WaitForExit(25000)) "code $($app.ExitCode)"
  Check 'quit.nothing_left' (Wait 5 { -not (Test-Path 'S:\') -and -not (Get-Process -Id $ids -ErrorAction SilentlyContinue) }) ''
  Scan 'after_quit'
  $left = @(Get-ChildItem $data -Recurse -File | ForEach-Object { $_.FullName.Substring($data.Length + 1) }); "files left: $($left -join ', ')"
  $log = "$data\logs\app.log"; Check 'log.no_errors' (-not (Test-Path $log)) $(if (Test-Path $log) { Get-Content $log -Raw })
  $runAfter = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').PSObject.Properties | Where-Object Name -match 'Citadel'
  Check 'pc.no_autostart_added_by_test' ("$runBefore" -eq "$runAfter") ''
}
catch { $script:fail++; "FAIL stopped: $_ at line $($_.InvocationInfo.ScriptLineNumber)"; foreach ($l in 'S','T') { "  ${l}: shows [$((Get-ChildItem "${l}:\" -ErrorAction SilentlyContinue).Name -join ', ')], server has [$((Get-ChildItem $folder[$l]).Name -join ', ')]" }; try { Shot 'app-failed' } catch {} }
finally { foreach ($p in $app, $servers) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force } } }
"TOTAL pass=$pass fail=$fail"
exit $fail
