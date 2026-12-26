# Citadel

Citadel makes SFTP and FTPS servers show up as drives in Windows File Explorer, under
"Network locations". Open files straight from the server, save them back, drag and drop.

It is one program, `Citadel.exe`, for 64-bit Windows 10 and 11.

## Using it

1. Run `Citadel.exe`. The first time, it installs itself for your account only (in
   `%LOCALAPPDATA%\Programs\Citadel`, with a Start menu shortcut).
2. If the WinFsp driver is missing, Citadel asks to install it. Windows asks for an
   administrator's approval once.
3. Add a server: choose SFTP, FTPS (explicit) or FTPS (implicit), then enter the address, port,
   user name and a password or key file. Test it, then connect.
4. The server appears as a drive in File Explorer.

For each server you can pick a drive letter and starting folder, connect automatically, make the
drive read-only, and cap the download and upload speed. A cap can be changed while connected.

To remove Citadel, use Windows Settings, Installed apps. It asks whether to keep your saved
servers. The WinFsp driver is left installed, because other programs may use it.

## Like a NAS, not a sync folder

Files stay on the server. Opening, playing, previewing or copying streams them through memory;
there is no copy kept on this PC to read from later, and no setting to turn one on.

Writing is the one exception. While a file is being written or edited, a temporary holding file
may exist on your disk, readable only by you (and Windows itself). It is removed once the upload
is confirmed. Content that has not reached the server yet is never thrown away: it is uploaded at
the next connect. Wait until no uploads are pending before you delete or rely on anything.

## Privacy and security

- No record of your activity is written: no file names, addresses or user names in any log. Citadel's
  own log holds only the time, version, kind of error and where in the program it happened.
- Passwords, key passphrases, server names, addresses, user names, paths and pinned keys are encrypted
  with Windows data protection (DPAPI) for your Windows account, in `%LOCALAPPDATA%\Citadel`. Port,
  protocol, drive letter, speed limits and similar choices are not. A server list copied to another PC
  or account loads with the encrypted fields empty. Removing a server also removes it from the backup copies.
- Connections are always encrypted and verified. There is no plain FTP.
- Citadel contacts only the servers you add and, if the build has one, the update address. No telemetry.

## Updates

A build made with an update address checks it at most once a day (you can turn that off) or when you
click. The check is a plain request that sends no identifiers, version or system details. Nothing is
installed without your click.

An update is accepted only if it is signed with the publisher's key, matches the signed size and
SHA-256, and is newer than the version you have. Citadel disconnects the drives, swaps the program and
starts it. If the new version does not start properly, the previous one is put back. The swap is a single
step, so a power cut leaves the old or the new version, never none. Files waiting to upload are not touched.

A build without an update address never makes an update request.

## Limits

- SFTP and FTPS only.
- A server is not a real disk. Some programs expect things servers cannot do, such as locking a
  file against other users. Two people saving the same file can overwrite each other.
- Changes made by other people appear after a short delay, not instantly.
- Speed depends on your connection and on the server, and anything you open again is fetched again.
- No offline use.
- Windows and other programs keep their own lists of files you open, such as Recent files, jump lists,
  search history and an editor's own history. While it runs, Citadel removes the shortcuts to its drives
  from Windows' and Office's Recent folders, but it cannot clear the others. To stop Windows from keeping
  them, turn off "Show recently opened items" in Settings, Personalisation, Start.

## Windows may warn you

`Citadel.exe` is not code signed, so Microsoft Defender SmartScreen may say it protected your
PC. Only choose "More info", then "Run anyway", if you built the file yourself or trust where you
got it. Compare its SHA-256 with the one the person who built it published.

## Building

You need Visual Studio 2019 or later (or its Build Tools) with C#, and WinFsp installed or its
official MSI. The engine is rclone 1.69.1 with a small change (`engine\citadel.patch`): files that a
program opens for writing but only reads, as Windows does to move one, are streamed instead of stored
on the PC first. Build it once with git and Go; that downloads rclone's source. `build.ps1` itself
downloads nothing.

```powershell
.\engine\build-engine.ps1
.\build.ps1
.\build.ps1 -WinFspMsi C:\tools\winfsp.msi
```

The result is `dist\Citadel.exe`. The build stops if the WinFsp MSI is not validly signed by
NAVIMATICS LLC. `assets\make-icon.ps1` redraws the icon.

## Releasing updates

Releases are published at https://github.com/MysticManVP/Citadel/releases. The signing key never
goes into this folder or the program.

1. Once: `.\release.ps1 -NewKey -KeyPath D:\keys\citadel.key -BackupPath E:\citadel-key.backup`
   Note the public key it prints. Lose the key and the backup, and installed copies cannot be updated.
2. Build with a higher version, the address and that public key:

   ```powershell
   .\build.ps1 -Version 1.1.0 -UpdateUrl https://github.com/MysticManVP/Citadel/releases/latest/download/ -UpdatePublicKey <key>
   ```

3. Sign: `.\release.ps1 -KeyPath D:\keys\citadel.key -Notes "What changed"`. It stops if it finds
   this PC's user name, folders, computer name or e-mail address in the project or the exe.
4. Attach `dist\release\Citadel.exe` and `dist\release\Citadel.update` to one new release and mark
   it latest. `release.ps1` uploads nothing.

The first version people install must already be built with the address and key; a build without them
never updates. Another static HTTPS host also works if it does not redirect to a different host.

## Credits and licences

Citadel is released under the MIT licence (see `LICENSE`).

It uses WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos,
https://github.com/winfsp/winfsp

It includes [rclone](https://rclone.org), Copyright (C) 2012 by Nick Craig-Wood, under the MIT
licence. Both notices are in `THIRD-PARTY.md`.
