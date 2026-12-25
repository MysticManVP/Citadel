<#
Signs a release for Citadel's updater. It never uploads or publishes anything.

  Make a signing key (once), with a password-protected backup:
    .\release.ps1 -NewKey -KeyPath D:\keys\citadel.key -BackupPath E:\citadel-key.backup
  Export a backup later:
    .\release.ps1 -ExportBackup -KeyPath D:\keys\citadel.key -BackupPath E:\citadel-key.backup
  Restore it on another PC or Windows account:
    .\release.ps1 -RestoreBackup E:\citadel-key.backup -KeyPath D:\keys\citadel.key
  Print the public key to give to build.ps1:
    .\release.ps1 -ShowPublicKey -KeyPath D:\keys\citadel.key
  Sign dist\Citadel.exe:
    .\release.ps1 -KeyPath D:\keys\citadel.key -Notes "What changed"

The key file only opens for the Windows account that made it. Lose it and its backup, and installed
copies can never be updated again. Keys and backups may not be put inside this project.

Before signing, the project and the exe are searched for this PC's user name, profile folder, project
folder, computer name and git e-mail address. Any hit stops the release. Add other strings with
-AlsoForbid "name@example.com".
#>
param(
    [Parameter(Mandatory = $true)][string]$KeyPath,
    [switch]$NewKey,
    [switch]$ExportBackup,
    [switch]$ShowPublicKey,
    [string]$RestoreBackup = '',
    [string]$BackupPath = '',
    [System.Security.SecureString]$BackupPassword,
    [string]$Exe = '',
    [string]$OutDir = '',
    [string]$Notes = '',
    [string]$NotesFile = '',
    [string]$MinVersion = '0.0.0',
    [string[]]$AlsoForbid = @(),
    # Allow signing an exe that does not carry this key (only when deliberately changing keys).
    [switch]$AllowKeyChange
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
Add-Type -AssemblyName System.Security, System.Core, System.Web.Extensions
Add-Type -Namespace CitadelRelease -Name Native -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, System.IntPtr security, uint creation, uint flags, System.IntPtr template);
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
public static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle handle, System.Text.StringBuilder path, uint length, uint flags);
'@

$root = $PSScriptRoot
$dpapiEntropy = [Text.Encoding]::UTF8.GetBytes('Citadel.release.v1')

function Get-FullPath([string]$path) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
}

# The real location of a path, seeing through junctions, links, short names and subst drives.
function Get-FinalPath([string]$path) {
    $rest = @()
    $current = Get-FullPath $path
    while (-not (Test-Path -LiteralPath $current)) {
        $rest = @(Split-Path -Leaf $current) + $rest
        $current = Split-Path -Parent $current
        if (-not $current) { throw "That drive or folder does not exist: $path" }
    }
    $handle = [CitadelRelease.Native]::CreateFileW($current, 0, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
    if ($handle.IsInvalid) { throw "Cannot open $current to check where it is." }
    try {
        $buffer = New-Object System.Text.StringBuilder 32768
        if ([CitadelRelease.Native]::GetFinalPathNameByHandleW($handle, $buffer, 32768, 0) -eq 0) { throw "Cannot resolve $current." }
        $final = $buffer.ToString()
    } finally { $handle.Dispose() }
    foreach ($part in $rest) { $final = $final.TrimEnd('\') + '\' + $part }
    $final
}

function Assert-OutsideProject([string]$path, [string]$what) {
    $inside = (Get-FinalPath $root).TrimEnd('\') + '\'
    $target = (Get-FinalPath $path).TrimEnd('\') + '\'
    if ($target.StartsWith($inside, [StringComparison]::OrdinalIgnoreCase)) {
        throw "$what must be outside the project folder, so it can never be shared with the code."
    }
}

function Write-NewFile([string]$path, [string]$text) {
    $full = Get-FullPath $path
    $bytes = [Text.Encoding]::ASCII.GetBytes($text)
    $stream = New-Object IO.FileStream($full, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)   # never overwrites
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

function Get-Password([bool]$confirm) {
    if ($BackupPassword) { $secure = $BackupPassword }
    else {
        $secure = Read-Host -AsSecureString 'Backup password (at least 12 characters)'
        if ($confirm) {
            $again = Read-Host -AsSecureString 'Type it again'
            if ((New-Object Net.NetworkCredential('', $again)).Password -cne (New-Object Net.NetworkCredential('', $secure)).Password) {
                throw 'The passwords differ.'
            }
        }
    }
    $plain = (New-Object Net.NetworkCredential('', $secure)).Password
    if ($confirm -and $plain.Length -lt 12) { throw 'Use a backup password of at least 12 characters.' }
    $plain
}

function Get-BackupKeys([string]$password, [byte[]]$salt) {
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($password, $salt, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    try { , $kdf.GetBytes(64) } finally { $kdf.Dispose() }
}

function New-Aes([byte[]]$keys, [byte[]]$iv) {
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Key = [byte[]]$keys[0..31]
    $aes.IV = $iv
    $aes
}

function Get-Mac([byte[]]$keys, [byte[]]$data) {
    $hmac = New-Object Security.Cryptography.HMACSHA256(, [byte[]]$keys[32..63])
    try { , $hmac.ComputeHash($data) } finally { $hmac.Dispose() }
}

function Save-Key([byte[]]$private, [string]$path) {
    $sealed = [Security.Cryptography.ProtectedData]::Protect($private, $dpapiEntropy, 'CurrentUser')
    Write-NewFile $path ("citadel-signing-key-1`n" + [Convert]::ToBase64String($sealed))
}

function Read-Key([string]$path) {
    $lines = [IO.File]::ReadAllLines((Get-FullPath $path))
    if ($lines.Count -lt 2 -or $lines[0] -ne 'citadel-signing-key-1') { throw "Not a Citadel signing key: $path" }
    , [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($lines[1]), $dpapiEntropy, 'CurrentUser')
}

function Export-Backup([byte[]]$private, [string]$path) {
    $password = Get-Password $true
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $salt = New-Object byte[] 16; $rng.GetBytes($salt)
    $iv = New-Object byte[] 16; $rng.GetBytes($iv)
    $rng.Dispose()
    $keys = Get-BackupKeys $password $salt
    $aes = New-Aes $keys $iv
    $cipher = $aes.CreateEncryptor().TransformFinalBlock($private, 0, $private.Length)
    $aes.Dispose()
    [byte[]]$body = $salt + $iv + $cipher
    [byte[]]$all = $body + (Get-Mac $keys $body)
    Write-NewFile $path ("citadel-key-backup-1`n" + [Convert]::ToBase64String($all))
    Write-Host "Backup written: $(Get-FullPath $path)"
    Write-Host 'Keep it somewhere safe and separate from the key, and remember the password.'
}

function Import-Backup([string]$path) {
    $lines = [IO.File]::ReadAllLines((Get-FullPath $path))
    if ($lines.Count -lt 2 -or $lines[0] -ne 'citadel-key-backup-1') { throw "Not a Citadel key backup: $path" }
    $all = [Convert]::FromBase64String($lines[1])
    if ($all.Length -lt 80) { throw 'The backup is damaged.' }
    [byte[]]$body = $all[0..($all.Length - 33)]
    $keys = Get-BackupKeys (Get-Password $false) ([byte[]]$body[0..15])
    if ([Convert]::ToBase64String((Get-Mac $keys $body)) -ne [Convert]::ToBase64String($all, $all.Length - 32, 32)) {
        throw 'Wrong password, or the backup is damaged.'
    }
    $aes = New-Aes $keys ([byte[]]$body[16..31])
    try { , $aes.CreateDecryptor().TransformFinalBlock($body, 32, $body.Length - 32) } finally { $aes.Dispose() }
}

function Open-Key([byte[]]$private) {
    [Security.Cryptography.CngKey]::Import($private, [Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
}

function Get-PublicText($cngKey) {
    [Convert]::ToBase64String($cngKey.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
}

# ---------------------------------------------------------------- personal information scan

$latin1 = [Text.Encoding]::GetEncoding(28591)   # one character per byte, so binary files can be searched as text

function Get-Forbidden {
    $list = @()
    $add = { param($what, $text, $anywhere)
        if ($text -and $text.Length -ge 3) { New-Object psobject -Property @{ What = $what; Text = $text; Anywhere = $anywhere } } }
    $name = $env:USERNAME
    $list += & $add 'user profile folder' $env:USERPROFILE $true
    $list += & $add 'user folder path' "Users\$name" $true
    $list += & $add 'user folder path' "Users/$name" $true
    $list += & $add 'project folder path' $root $true
    $list += & $add 'computer name' $env:COMPUTERNAME $true
    $list += & $add 'user name' $name $false
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $mail = & git config --get user.email
        $list += & $add 'e-mail address' ([string]$mail) $true
    }
    foreach ($extra in $AlsoForbid) { $list += & $add 'forbidden text' $extra $true }
    $list | Where-Object { $_ }
}

function Find-Forbidden([string]$haystack, $items) {
    foreach ($item in $items) {
        foreach ($encoding in [Text.Encoding]::UTF8, [Text.Encoding]::Unicode) {
            $needle = $latin1.GetString($encoding.GetBytes($item.Text))
            if ($haystack.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $item.What; break }
        }
    }
}

function Assert-NoPersonalInfo([string]$exePath, [string]$notes) {
    $items = @(Get-Forbidden)
    $hits = @()
    # what a repository would hold: everything except build outputs and local test files (see .gitignore)
    $skip = '^(dist|\.git|assets\\bin|test\\tmp|test\\[^\\]*-scratch|test\\screenshots|test\\results\.txt)(\\|$)'
    $base = (Get-Item -LiteralPath $root).FullName.TrimEnd('\')
    foreach ($file in Get-ChildItem -LiteralPath $base -Recurse -File -Force) {
        $relative = $file.FullName.Substring($base.Length + 1)
        if ($relative -match $skip) { continue }
        foreach ($what in Find-Forbidden ($latin1.GetString([IO.File]::ReadAllBytes($file.FullName))) $items) { $hits += "${relative}: $what" }
    }

    $text = $latin1.GetString([IO.File]::ReadAllBytes($exePath))
    foreach ($what in Find-Forbidden $text @($items | Where-Object { $_.Anywhere })) { $hits += "exe: $what" }
    # A bare user name can occur by chance in the two third-party programs, so they are cut out for that search.
    foreach ($name in 'rclone.exe', 'winfsp.msi') {
        $path = Join-Path $root "assets\bin\$name"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $part = $latin1.GetString([IO.File]::ReadAllBytes($path))
        $at = $text.IndexOf($part.Substring(0, [Math]::Min(4096, $part.Length)), [StringComparison]::Ordinal)
        while ($at -ge 0) {
            if ($at + $part.Length -le $text.Length -and [string]::CompareOrdinal($text, $at, $part, 0, $part.Length) -eq 0) {
                $text = $text.Remove($at, $part.Length); break
            }
            $at = $text.IndexOf($part.Substring(0, [Math]::Min(4096, $part.Length)), $at + 1, [StringComparison]::Ordinal)
        }
    }
    foreach ($what in Find-Forbidden $text @($items | Where-Object { -not $_.Anywhere })) { $hits += "exe: $what" }
    foreach ($what in Find-Forbidden ($latin1.GetString([Text.Encoding]::UTF8.GetBytes($notes))) $items) { $hits += "release notes: $what" }

    if ($hits.Count -gt 0) {
        $hits | Sort-Object -Unique | ForEach-Object { Write-Host "  found  $_" }
        throw 'Personal information found (listed above). Nothing was signed.'
    }
    Write-Host 'No personal information found in the project, the exe or the notes.'
}

# ----------------------------------------------------------------

Assert-OutsideProject $KeyPath 'The signing key'
if ($BackupPath) { Assert-OutsideProject $BackupPath 'The key backup' }
if ($RestoreBackup) { Assert-OutsideProject $RestoreBackup 'The key backup' }

$private = $null
try {
    if ($NewKey) {
        if (Test-Path -LiteralPath $KeyPath) { throw "A file is already there, and keys are never overwritten: $KeyPath" }
        if ($BackupPath -and (Test-Path -LiteralPath $BackupPath)) { throw "A file is already there: $BackupPath" }
        $settings = New-Object Security.Cryptography.CngKeyCreationParameters
        $settings.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
        $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $settings)   # no name, so Windows stores nothing
        $private = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
        Save-Key $private $KeyPath
        Write-Host "Signing key written: $(Get-FullPath $KeyPath)"
        Write-Host "Public key (for build.ps1 -UpdatePublicKey):"
        Write-Host (Get-PublicText $key)
        $key.Dispose()
        if ($BackupPath) { Export-Backup $private $BackupPath }
        else { Write-Warning 'No backup yet. Run again with -ExportBackup -BackupPath. Losing this key ends updates.' }
        return
    }
    if ($RestoreBackup) {
        $private = Import-Backup $RestoreBackup
        (Open-Key $private).Dispose()
        Save-Key $private $KeyPath
        Write-Host "Signing key restored: $(Get-FullPath $KeyPath)"
        return
    }

    $private = Read-Key $KeyPath
    if ($ExportBackup) {
        if (-not $BackupPath) { throw 'Give -BackupPath.' }
        Export-Backup $private $BackupPath
        return
    }
    $key = Open-Key $private
    $public = Get-PublicText $key
    if ($ShowPublicKey) { Write-Host $public; return }

    if (-not $Exe) { $Exe = Join-Path $root 'dist\Citadel.exe' }
    if (-not $OutDir) { $OutDir = Join-Path $root 'dist\release' }
    $Exe = Get-FullPath $Exe
    $OutDir = Get-FullPath $OutDir
    if (-not (Test-Path -LiteralPath $Exe)) { throw "Build first; not found: $Exe" }
    if ($NotesFile) { $Notes = [IO.File]::ReadAllText((Get-FullPath $NotesFile)) }
    $Notes = [string]$Notes -replace "`r`n", "`n"
    if ($Notes.Length -gt 8000) { throw 'Release notes are limited to 8000 characters.' }
    if ($MinVersion -notmatch '^\d+\.\d+\.\d+$') { throw '-MinVersion must look like 1.2.3.' }

    $bytes = [IO.File]::ReadAllBytes($Exe)
    # .NET stores string literals as UTF-16; either alignment may occur.
    $carriesKey = [Text.Encoding]::Unicode.GetString($bytes).Contains($public) -or
        [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1).Contains($public)
    if (-not $carriesKey -and -not $AllowKeyChange) {
        throw 'This exe was not built with this key''s public half, so it could not update itself later. Rebuild with -UpdateUrl and -UpdatePublicKey.'
    }
    Assert-NoPersonalInfo $Exe $Notes
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Exe)
    $version = '{0}.{1}.{2}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart

    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $outExe = Join-Path $OutDir 'Citadel.exe'
    $outManifest = Join-Path $OutDir 'Citadel.update'
    [IO.File]::WriteAllBytes($outExe, $bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')

    $manifest = New-Object 'System.Collections.Generic.Dictionary[string,object]'
    $manifest['app'] = 'Citadel'
    $manifest['version'] = $version
    $manifest['size'] = [long]$bytes.Length
    $manifest['sha256'] = $hash
    $manifest['minVersion'] = $MinVersion
    $manifest['issued'] = [DateTime]::UtcNow.ToString('yyyy-MM-dd')
    $manifest['notes'] = [string]$Notes
    $body = [Text.Encoding]::UTF8.GetBytes((New-Object Web.Script.Serialization.JavaScriptSerializer).Serialize($manifest))
    $signer = New-Object Security.Cryptography.ECDsaCng($key)
    $signature = $signer.SignData($body, [Security.Cryptography.HashAlgorithmName]::SHA256)
    [byte[]]$file = [Text.Encoding]::ASCII.GetBytes("citadel-update-1`n" + [Convert]::ToBase64String($signature) + "`n") + $body
    if ($file.Length -gt 65536) { throw 'The update manifest is too large; shorten the notes.' }
    [IO.File]::WriteAllBytes($outManifest, $file)

    # Verify what is on disk the way the app will, using only the public key.
    $check = [IO.File]::ReadAllBytes($outManifest)
    $first = [Array]::IndexOf($check, [byte]10)
    $second = [Array]::IndexOf($check, [byte]10, $first + 1)
    $checkSig = [Convert]::FromBase64String([Text.Encoding]::ASCII.GetString($check, $first + 1, $second - $first - 1))
    [byte[]]$checkBody = $check[($second + 1)..($check.Length - 1)]
    $publicKey = [Security.Cryptography.CngKey]::Import([Convert]::FromBase64String($public), [Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $verifier = New-Object Security.Cryptography.ECDsaCng($publicKey)
    if (-not $verifier.VerifyData($checkBody, $checkSig, [Security.Cryptography.HashAlgorithmName]::SHA256)) { throw 'Self-check failed: signature.' }
    $parsed = (New-Object Web.Script.Serialization.JavaScriptSerializer).DeserializeObject([Text.Encoding]::UTF8.GetString($checkBody))
    if ((Get-Item -LiteralPath $outExe).Length -ne $parsed['size'] -or
        (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash -ne $parsed['sha256']) { throw 'Self-check failed: exe size or hash.' }
    $verifier.Dispose(); $publicKey.Dispose(); $signer.Dispose(); $key.Dispose(); $sha.Dispose()

    Write-Host "Signed and verified version $version. Nothing was uploaded."
    Write-Host "To publish, attach exactly these two files to one new release (tag v$version) and mark it latest:"
    Write-Host "  $outExe"
    Write-Host "  $outManifest"
}
finally {
    if ($private) { [Array]::Clear($private, 0, $private.Length) }
}
