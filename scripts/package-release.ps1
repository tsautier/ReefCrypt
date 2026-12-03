#Requires -Version 7
<#
.SYNOPSIS
    Packages a built ReefCrypt Release|Win32 tree for distribution.

.DESCRIPTION
    Expects mirc_fish_10.sln to have been built (Release, Win32) so that Release\ contains
    both ReefCrypt DLLs and the OpenSSL runtime DLLs. Produces, in -OutDir:
      - ReefCrypt-setup-<version>.exe   (Inno Setup installer, unless -SkipInstaller)
      - ReefCrypt-<version>-win32.zip   (DLLs, script and docs for manual installs)
      - SHA256SUMS.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$')]
    [string] $Version,

    [string] $OutDir = 'dist',

    [string] $Iscc,

    [switch] $SkipInstaller
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $root 'Release'
$OutDir = [IO.Path]::GetFullPath((Join-Path $root $OutDir))

$dlls = 'fish_10.dll', 'fish_inject.dll', 'libcrypto-3.dll', 'libssl-3.dll', 'libcrypto-legacy.dll'
$docs = 'fish_10.mrc', 'README.md', 'README.BLOWINI', 'blow.ini-EXAMPLE', 'SECURITY.md'

foreach ($name in $dlls) {
    if (-not (Test-Path -LiteralPath (Join-Path $releaseDir $name) -PathType Leaf)) {
        throw "Missing build output Release\$name. Build mirc_fish_10.sln (Release, Win32) first."
    }
}
foreach ($name in $docs) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $name) -PathType Leaf)) {
        throw "Missing $name at the repository root."
    }
}

if (Test-Path -LiteralPath $OutDir) {
    Remove-Item -LiteralPath $OutDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutDir | Out-Null

# Installer
if (-not $SkipInstaller) {
    if (-not $Iscc) {
        $Iscc = @(
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
        ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
    if (-not $Iscc) {
        throw 'Inno Setup 6 (ISCC.exe) was not found. Install it, pass -Iscc, or use -SkipInstaller.'
    }

    & $Iscc /Qp "/DReleaseVersion=$Version" (Join-Path $root 'installer\fish10-setup.iss')
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC failed with exit code $LASTEXITCODE."
    }

    $setup = Join-Path $releaseDir "ReefCrypt-setup-$Version.exe"
    if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) {
        throw "ISCC did not produce $setup."
    }
    Move-Item -LiteralPath $setup -Destination $OutDir
}

# Portable zip
$baseName = "ReefCrypt-$Version-win32"
$staging = Join-Path ([IO.Path]::GetTempPath()) ("reefcrypt-" + [Guid]::NewGuid().ToString('N'))
$content = Join-Path $staging $baseName
try {
    New-Item -ItemType Directory -Path $content | Out-Null
    foreach ($name in $dlls) {
        Copy-Item -LiteralPath (Join-Path $releaseDir $name) -Destination $content
    }
    foreach ($name in $docs) {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $content
    }
    Compress-Archive -Path $content -DestinationPath (Join-Path $OutDir "$baseName.zip") -CompressionLevel Optimal
}
finally {
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}

# Checksums (sha256sum format, so `sha256sum -c SHA256SUMS.txt` works)
$lines = Get-ChildItem -LiteralPath $OutDir -File | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
}
[IO.File]::WriteAllText((Join-Path $OutDir 'SHA256SUMS.txt'), ($lines -join "`n") + "`n")

Get-ChildItem -LiteralPath $OutDir -File | Format-Table Name, Length -AutoSize | Out-String | Write-Host
