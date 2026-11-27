[CmdletBinding()]
param([string]$VisualStudioPath)
$ErrorActionPreference = 'Stop'
if (-not $VisualStudioPath) {
    $finder = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    $VisualStudioPath = & $finder -latest -prerelease -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
}
if (-not $VisualStudioPath) { throw 'Supply -VisualStudioPath for an MSVC x64 installation.' }
$setup = Join-Path $VisualStudioPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $setup)) { throw "Missing $setup" }
$src = [IO.Directory]::GetParent($PSScriptRoot).FullName
$base = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$tag = 'aura14-engine-' + [guid]::NewGuid().ToString('N')
$work = [IO.Path]::GetFullPath((Join-Path $base $tag))
[void][IO.Directory]::CreateDirectory($work)
try {
    $batch = @"
@echo off
call "$setup" >nul
if errorlevel 1 exit /b 1
cd /d "$work"
cl /nologo /std:c++17 /utf-8 /O2 /EHsc /W4 /WX /MT "$src\value.cpp" "$src\model.cpp" "$src\execution.cpp" "$PSScriptRoot\engine.cpp" /Fe:engine-test.exe
if errorlevel 1 exit /b 1
engine-test.exe
exit /b %errorlevel%
"@
    $path = Join-Path $work 'test.cmd'
    [IO.File]::WriteAllText($path,$batch,[Text.Encoding]::Default)
    & $path
    if ($LASTEXITCODE -ne 0) { throw "Native engine checks failed (exit $LASTEXITCODE)." }
} finally {
    if ($work -ne [IO.Path]::GetFullPath((Join-Path $base $tag)) -or
        [IO.Path]::GetFileName($work) -ne $tag -or $tag -notmatch '^aura14-engine-[a-f0-9]{32}$') {
        throw 'Refusing to clean unexpected temporary path.'
    }
    Remove-Item -LiteralPath $work -Recurse -Force
}
