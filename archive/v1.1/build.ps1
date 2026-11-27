# Development tool for Windows x64. The shipped PE has no toolchain dependency.
[CmdletBinding()]
param([string]$VisualStudioPath)
$ErrorActionPreference = 'Stop'

if (-not $VisualStudioPath) {
    $finder = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $finder)) { throw 'Supply -VisualStudioPath for an MSVC x64 installation.' }
    $VisualStudioPath = & $finder -latest -prerelease -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
}
if (-not $VisualStudioPath) { throw 'MSVC with the x64 tools and a Windows SDK is required for a source build.' }
$setup = Join-Path $VisualStudioPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $setup)) { throw "Missing $setup" }
$src = (Get-Item -LiteralPath $PSScriptRoot).FullName
$inputs = @(Get-ChildItem -LiteralPath $src -File -Filter '*.cpp' | Sort-Object Name)
if (-not (Test-Path -LiteralPath (Join-Path $src 'main.cpp'))) { throw 'Missing native CLI main.cpp' }

$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$scratchName = 'aura-v1-build-' + [guid]::NewGuid().ToString('N')
$scratch = [IO.Path]::GetFullPath((Join-Path $tempRoot $scratchName))
[void][IO.Directory]::CreateDirectory($scratch)
$utf8 = [Text.UTF8Encoding]::new($false)
try {
    $sourceList = @($inputs | ForEach-Object { '"' + $_.FullName + '"' })
    [IO.File]::WriteAllLines((Join-Path $scratch 'sources.rsp'), [string[]]$sourceList, [Text.Encoding]::Unicode)
    $batch = @"
@echo off
call "$setup" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /MT /O2 /W4 /utf-8 @sources.rsp /Fe:aura.exe /link /INCREMENTAL:NO /Brepro /MACHINE:X64 /SUBSYSTEM:CONSOLE bcrypt.lib
if errorlevel 1 exit /b 1
dumpbin /dependents aura.exe >imports.txt
if errorlevel 1 exit /b 1
cl 2>version.txt 1>nul
exit /b 0
"@
    [IO.File]::WriteAllText((Join-Path $scratch 'native.cmd'),$batch,[Text.Encoding]::Default)
    Push-Location -LiteralPath $scratch
    try {
        & .\native.cmd
        if ($LASTEXITCODE -ne 0) { throw 'Native build failed.' }
    } finally { Pop-Location }

    $binary = Join-Path $scratch 'aura.exe'
    $image = [IO.File]::ReadAllBytes($binary)
    $pe = [BitConverter]::ToUInt32($image, 60)
    if ([BitConverter]::ToUInt32($image,$pe) -ne 0x4550 -or [BitConverter]::ToUInt16($image, $pe + 4) -ne 0x8664) {
        throw 'Unexpected PE target.'
    }
    $count = [BitConverter]::ToUInt16($image, $pe + 6)
    $sectionTable = $pe + 24 + [BitConverter]::ToUInt16($image, $pe + 20)
    $sections = @(for ($i = 0; $i -lt $count; $i++) {
        $p = $sectionTable + 40 * $i
        [ordered]@{
            name = [Text.Encoding]::ASCII.GetString($image,$p,8).TrimEnd([char]0)
            offset = [BitConverter]::ToUInt32($image,$p + 20)
            rawBytes = [BitConverter]::ToUInt32($image,$p + 16)
            rva = [BitConverter]::ToUInt32($image,$p + 12)
            virtualBytes = [BitConverter]::ToUInt32($image,$p + 8)
        }
    })
    $blocks = @(for ($offset = 0; $offset -lt $image.Length; $offset += 4096) {
        $size = [Math]::Min(4096, $image.Length - $offset)
        [ordered]@{ offset = $offset; base64 = [Convert]::ToBase64String($image,$offset,$size) }
    })
    $imports = @(Get-Content -LiteralPath (Join-Path $scratch 'imports.txt') | ForEach-Object {
        if ($_ -match '^\s*([\w.-]+\.dll)\s*$') { $Matches[1] }
    })
    if (-not $imports) { throw 'Could not read PE import list.' }
    $compilerVersion = [regex]::Match([IO.File]::ReadAllText((Join-Path $scratch 'version.txt')),'\d+\.\d+\.\d+(?:\.\d+)?').Value
    $description = [ordered]@{
        format = 'AURA-V1-PE-BYTES-1'
        machine = 'Windows x86-64 PE32+'
        compilerVersion = $compilerVersion
        byteLength = $image.Length
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $binary).Hash
        imports = $imports
        sections = $sections
        blocks = $blocks
    }
    $map = Join-Path $scratch 'aura.map.json'
    [IO.File]::WriteAllText($map,($description | ConvertTo-Json -Depth 5),$utf8)
    $recovered = Join-Path $scratch 'restored.exe'
    & (Join-Path $src 'restore.ps1') -Map $map -Output $recovered
    $copy = [IO.File]::ReadAllBytes($recovered)
    if ($copy.Length -ne $image.Length) { throw 'Restored PE size mismatch.' }
    for ($i = 0; $i -lt $image.Length; $i++) {
        if ($copy[$i] -ne $image[$i]) { throw "Restored PE mismatch at $i." }
    }
    $bin = Join-Path $src 'bin'
    [void][IO.Directory]::CreateDirectory($bin)
    [IO.File]::Copy($binary,(Join-Path $bin 'aura.exe'),$true)
    [IO.File]::Copy($map,(Join-Path $bin 'aura.map.json'),$true)
    Write-Output ("Built Windows x64 PE: {0} bytes, SHA256 {1}, imports {2}. Byte-for-byte recovery passed." -f $image.Length,$description.sha256,($imports -join ', '))
} finally {
    $expected = [IO.Path]::GetFullPath((Join-Path $tempRoot $scratchName))
    if ($scratch -ne $expected -or [IO.Path]::GetFileName($scratch) -ne $scratchName -or $scratchName -notmatch '^aura-v1-build-[a-f0-9]{32}$') {
        throw 'Refusing to clean unrecognized temporary build path.'
    }
    [IO.Directory]::Delete($scratch,$true)
}
