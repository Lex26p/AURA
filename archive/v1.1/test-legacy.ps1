# Run the original, unmodified V1.0 acceptance scenario against the V1.1 executable.
[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence/legacy'))
$ErrorActionPreference = 'Stop'
$previous = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../v1')).FullName
$destination = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
foreach ($name in 'challenge.txt','ai-response.txt') {
    Copy-Item -LiteralPath (Join-Path $previous "evidence/$name") -Destination (Join-Path $destination $name) -Force
}
& (Join-Path $previous 'test.ps1') -Exe (Join-Path $PSScriptRoot 'bin/aura.exe') -OutputDirectory $destination
