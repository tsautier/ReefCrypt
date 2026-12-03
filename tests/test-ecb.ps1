$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation
$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "fish-ecb-$([Guid]::NewGuid())")
Push-Location $temp.FullName
try {
    & cl.exe /nologo /EHsc /std:c++20 /DUNICODE /D_UNICODE "/I$repo\src" "/I$repo\include" "/I$repo\fish_10\src" "/I$PSScriptRoot" `
        "$PSScriptRoot\ecb-vectors-test.cpp" "$repo\fish_10\src\blowfish.cpp" "$repo\fish_10\src\util.cpp" `
        /link "/LIBPATH:$repo\lib" libcrypto.lib wininet.lib
    if ($LASTEXITCODE) { throw 'The ECB known-answer test did not compile.' }
    Copy-Item -LiteralPath "$repo\lib\libcrypto-3.dll" -Destination $temp.FullName
    Copy-Item -LiteralPath "$repo\lib\libcrypto-legacy.dll" -Destination $temp.FullName
    & .\ecb-vectors-test.exe (Join-Path $temp.FullName 'libcrypto-legacy.dll')
    if ($LASTEXITCODE) { throw 'The ECB known-answer test failed.' }
}
finally {
    Pop-Location
    Get-ChildItem -LiteralPath $temp.FullName -File | Remove-Item
    Remove-Item -LiteralPath $temp.FullName
}
