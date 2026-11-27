# Reconstructs a shipped PE byte map without a compiler. Never overwrites an existing file.
[CmdletBinding()]
param(
    [string]$Map = (Join-Path $PSScriptRoot 'bin\aura.map.json'),
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -Raw -Encoding UTF8 -LiteralPath $Map | ConvertFrom-Json
if ($manifest.format -cne 'AURA-V1-PE-BYTES-1' -or $manifest.byteLength -le 0 -or $manifest.byteLength -gt 32MB) {
    throw 'Invalid AURA bootstrap map.'
}
$bytes = [byte[]]::new([int]$manifest.byteLength)
$next = 0
foreach ($block in $manifest.blocks) {
    if ($block.offset -ne $next) { throw "Missing or overlapping block at $next." }
    $part = [Convert]::FromBase64String([string]$block.base64)
    if ($part.Length -eq 0 -or $part.Length -gt $bytes.Length - $next) { throw 'Invalid block length.' }
    [Buffer]::BlockCopy($part,0,$bytes,$next,$part.Length)
    $next += $part.Length
}
if ($next -ne $bytes.Length) { throw 'Incomplete bootstrap map.' }
$digest = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($digest.ComputeHash($bytes)).Replace('-','') }
finally { $digest.Dispose() }
if ($hash -cne $manifest.sha256) { throw 'Restored PE does not match the recorded SHA256.' }
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$file = [IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $file.Write($bytes,0,$bytes.Length) }
finally { $file.Dispose() }
Write-Output ("Restored {0} bytes, SHA256 {1}" -f $bytes.Length,$hash)
