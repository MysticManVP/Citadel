<#
Builds engine\bin\rclone.exe: rclone 1.69.1 with citadel.patch. Needs git and Go.
Downloads rclone's source from its official repository and its libraries through Go, which checks them.
#>
param([string]$Work = (Join-Path $env:TEMP 'citadel-engine'), [switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$tag = 'v1.69.1'; $commit = '4e77a4ff73645f45873188de2683067d6756038e'
$bin = Join-Path $PSScriptRoot 'bin'; $src = Join-Path $Work 'src'
if (Test-Path -LiteralPath $src) { throw "$src already exists. Remove it, or pass another -Work folder." }
New-Item -ItemType Directory -Force $Work, $bin | Out-Null
function Invoke-Tool([string]$exe, [string[]]$arguments) { & $exe @arguments; if ($LASTEXITCODE -ne 0) { throw "$exe $($arguments[0]) failed" } }
Invoke-Tool git @('-c', 'core.autocrlf=false', '-c', 'advice.detachedHead=false', 'clone', '-q', '--depth', '1', '-b', $tag, 'https://github.com/rclone/rclone.git', $src)
Push-Location $src
try {
    Invoke-Tool git @('config', 'core.autocrlf', 'false')
    if ((git rev-parse HEAD) -ne $commit) { throw "rclone $tag is not the expected commit" }
    Invoke-Tool git @('apply', (Join-Path $PSScriptRoot 'citadel.patch'))
    $env:CGO_ENABLED = '0'; $env:GOFLAGS = '-mod=readonly'; $env:GOTOOLCHAIN = 'local'
    Invoke-Tool go @('mod', 'verify')
    if (-not $SkipTests) { Invoke-Tool go @('test', './vfs', './vfs/vfscache/...') }
    Invoke-Tool go @('build', '-trimpath', '-buildvcs=false', '-tags', 'cmount', '-ldflags', '-s -X github.com/rclone/rclone/fs.VersionSuffix=citadel', '-o', (Join-Path $bin 'rclone.exe'), '.')
}
finally { Pop-Location }
Get-FileHash (Join-Path $bin 'rclone.exe') | Select-Object Hash, Path
