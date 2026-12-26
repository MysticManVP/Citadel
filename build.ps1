<#
Builds dist\Citadel.exe. Windows PowerShell 5.1 or later. Downloads nothing.
  .\build.ps1
  .\build.ps1 -Rclone C:\tools\rclone.exe -WinFspMsi C:\tools\winfsp.msi
#>
param(
    [string]$Rclone = '',
    [string]$WinFspMsi = '',
    [string]$Version = '1.0.0',
    # Both or neither. The URL is the folder holding Citadel.update and Citadel.exe.
    # The public key is printed by release.ps1.
    [string]$UpdateUrl = '',
    [string]$UpdatePublicKey = '',
    [string]$SrcDir = '',
    [string]$OutDir = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$root = $PSScriptRoot
if (-not $SrcDir) { $SrcDir = Join-Path $root 'src' }
if (-not $OutDir) { $OutDir = Join-Path $root 'dist' }
$SrcDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SrcDir)
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
$assets = Join-Path $root 'assets'

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "-Version must look like 1.2.3, got '$Version'." }

if ([bool]$UpdateUrl -ne [bool]$UpdatePublicKey) { throw 'Give both -UpdateUrl and -UpdatePublicKey, or neither.' }
if ($UpdateUrl) {
    $uri = $null
    if (-not [Uri]::TryCreate($UpdateUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https' -or
        $uri.UserInfo -or $uri.Query -or $uri.Fragment) {
        throw '-UpdateUrl must be a plain https:// folder address.'
    }
    $UpdateUrl = $uri.AbsoluteUri.TrimEnd('/') + '/'
    foreach ($key in $UpdatePublicKey.Split(';')) {
        try { $blob = [Convert]::FromBase64String($key) } catch { throw '-UpdatePublicKey is not base64.' }
        # CNG ECDSA P-256 public blob: "ECS1", length 32, X, Y
        if ($blob.Length -ne 72 -or [Text.Encoding]::ASCII.GetString($blob, 0, 4) -ne 'ECS1') {
            throw '-UpdatePublicKey is not the P-256 public key printed by release.ps1.'
        }
    }
}

function Find-Csc {
    $known = @(
        "$env:ProgramFiles\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\Roslyn\csc.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\BuildTools\MSBuild\Current\Bin\Roslyn\csc.exe")
    foreach ($p in $known) { if (Test-Path -LiteralPath $p) { return $p } }
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $found = @(& $vswhere -latest -products * -find 'MSBuild\**\Bin\Roslyn\csc.exe')
        if ($found.Count -gt 0) { return $found[0] }
    }
    throw 'No Roslyn csc.exe found. Install Visual Studio or the Visual Studio Build Tools (C#).'
}

# The copy of the MSI that Windows Installer keeps for an installed WinFsp. Readable without admin.
function Find-WinFspMsi {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $products = $installer.GetType().InvokeMember('ProductsEx', 'GetProperty', $null, $installer, @('', '', 7))
    $best = $null
    foreach ($product in $products) {
        try {
            $get = { param($n) $product.GetType().InvokeMember('InstallProperty', 'GetProperty', $null, $product, @($n)) }
            $name = & $get 'InstalledProductName'
            if ($name -notlike 'WinFsp*') { continue }
            $package = & $get 'LocalPackage'
            $ver = [version](& $get 'VersionString')
        } catch { continue }   # products of other users cannot be queried
        if ($package -and (Test-Path -LiteralPath $package) -and ($null -eq $best -or $ver -gt $best.Version)) {
            $best = New-Object psobject -Property @{ Path = $package; Version = $ver; Name = $name }
        }
    }
    if ($null -eq $best) { throw 'No cached WinFsp package found. Pass -WinFspMsi with the official winfsp-*.msi.' }
    Write-Host "Using installed package: $($best.Name) $($best.Version)"
    $best.Path
}

function Assert-WinFspSignature([string]$path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid') { throw "WinFsp MSI signature is not valid ($($sig.Status)): $path" }
    $signer = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($signer -cne 'NAVIMATICS LLC') { throw "WinFsp MSI is signed by '$signer', expected 'NAVIMATICS LLC': $path" }
}

$csc = Find-Csc
Write-Host "Compiler: $csc"

if (-not $Rclone) { $Rclone = Join-Path $root 'engine\bin\rclone.exe' }
if (-not (Test-Path -LiteralPath $Rclone)) { throw "rclone.exe not found: $Rclone (run engine\build-engine.ps1 first)." }
# The ordinary rclone would work too, but store files on this PC while they are being moved off the drive.
if ((& $Rclone version | Select-Object -First 1) -ne 'rclone v1.69.1-citadel') { throw "$Rclone was not built by engine\build-engine.ps1." }
if (-not $WinFspMsi) { $WinFspMsi = Find-WinFspMsi }
if (-not (Test-Path -LiteralPath $WinFspMsi)) { throw "WinFsp MSI not found: $WinFspMsi" }

Assert-WinFspSignature $WinFspMsi   # before anything is copied into assets\bin
$bin = Join-Path $assets 'bin'
$obj = Join-Path $OutDir 'obj'
New-Item -ItemType Directory -Force -Path $bin, $obj | Out-Null
$rcloneCopy = Join-Path $bin 'rclone.exe'
$msiCopy = Join-Path $bin 'winfsp.msi'
Copy-Item -LiteralPath $Rclone -Destination $rcloneCopy -Force
Copy-Item -LiteralPath $WinFspMsi -Destination $msiCopy -Force
Assert-WinFspSignature $msiCopy

$engineHash = (Get-FileHash -LiteralPath $rcloneCopy -Algorithm SHA256).Hash
$msiHash = (Get-FileHash -LiteralPath $msiCopy -Algorithm SHA256).Hash

$generated = Join-Path $obj 'BuildInfo.g.cs'
@"
// Generated by build.ps1. Do not edit.
[assembly: System.Reflection.AssemblyTitle("Citadel")]
[assembly: System.Reflection.AssemblyProduct("Citadel")]
[assembly: System.Reflection.AssemblyCopyright("Citadel contributors")]
[assembly: System.Reflection.AssemblyVersion("$Version.0")]
[assembly: System.Reflection.AssemblyFileVersion("$Version.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]
namespace Citadel
{
    internal static partial class BuildInfo
    {
        static partial void Fill(ref string version, ref string engineSha256, ref string msiSha256)
        {
            version = "$Version";
            engineSha256 = "$engineHash";
            msiSha256 = "$msiHash";
        }
    }
    internal static partial class UpdateBuild
    {
        static partial void Fill(ref string url, ref string publicKeys)
        {
            url = "$UpdateUrl";
            publicKeys = "$UpdatePublicKey";
        }
    }
}
"@ | Set-Content -LiteralPath $generated -Encoding UTF8

$sources = @(Get-ChildItem -LiteralPath $SrcDir -Recurse -File | Where-Object { $_.Extension -eq '.cs' } | ForEach-Object { $_.FullName })
if ($sources.Count -eq 0) { throw "No .cs files under $SrcDir" }

# resource files are found by bare name at run time
$resources = @{}
function Add-Resource([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing file to embed: $path" }
    $name = Split-Path -Leaf $path
    if ($resources.ContainsKey($name)) { throw "Two embedded files are both named $name" }
    $resources[$name] = $path
}
Add-Resource $rcloneCopy
Add-Resource $msiCopy
Add-Resource (Join-Path $assets 'app.ico')
Add-Resource (Join-Path $root 'LICENSE')
Add-Resource (Join-Path $root 'THIRD-PARTY.md')
$ui = Join-Path $SrcDir 'ui'
if (Test-Path -LiteralPath $ui) {
    Get-ChildItem -LiteralPath $ui -File | Where-Object { $_.Extension -eq '.xaml' } | ForEach-Object { Add-Resource $_.FullName }
}

$framework = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$references = @('mscorlib.dll', 'System.dll', 'System.Core.dll', 'System.Xml.dll', 'System.Xaml.dll',
    'System.Windows.Forms.dll', 'System.Drawing.dll', 'System.Security.dll', 'System.Web.Extensions.dll',
    'System.Net.Http.dll', 'WPF\WindowsBase.dll', 'WPF\PresentationCore.dll', 'WPF\PresentationFramework.dll')

$exe = Join-Path $OutDir 'Citadel.exe'
if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }   # fails here if it is running

$cscArgs = @('/noconfig', '/nologo', '/nostdlib+', '/optimize', '/debug-', '/deterministic+', '/langversion:latest', '/platform:x64', '/target:winexe',
    "/out:$exe", "/win32icon:$(Join-Path $assets 'app.ico')", "/win32manifest:$(Join-Path $assets 'app.manifest')")
foreach ($r in $references) {
    $path = Join-Path $framework $r
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing framework assembly: $path" }
    $cscArgs += "/reference:$path"
}
foreach ($name in $resources.Keys) { $cscArgs += "/resource:$($resources[$name]),$name" }
# keep this PC's folder names (and with them the Windows user name) out of the exe
$cscArgs += "/pathmap:$SrcDir=src,$obj=obj,$root=."
$cscArgs += $sources
$cscArgs += $generated

& $csc $cscArgs
if ($LASTEXITCODE -ne 0) { throw "Compilation failed (csc exit code $LASTEXITCODE)." }
if (-not (Test-Path -LiteralPath $exe)) { throw 'Compiler reported success but produced no exe.' }

$item = Get-Item -LiteralPath $exe
Write-Host ''
Write-Host "Built   $exe"
Write-Host ("Size    {0:N1} MB ({1} bytes)" -f ($item.Length / 1MB), $item.Length)
Write-Host "SHA-256 $((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash)"
if ($UpdateUrl) { Write-Host "Updates $UpdateUrl" } else { Write-Host 'Updates not configured' }
