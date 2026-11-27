[CmdletBinding()]
param([string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
      [string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence/regression'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exe = (Get-Item -LiteralPath $Exe).FullName
$old = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../v1')).FullName
$newer = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../v1.1')).FullName
$out = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$legacyOut = [IO.Directory]::CreateDirectory((Join-Path $out 'v10')).FullName
$semanticOut = [IO.Directory]::CreateDirectory((Join-Path $out 'v11')).FullName
$utf8 = [Text.UTF8Encoding]::new($false)
foreach ($name in 'challenge.txt','ai-response.txt') {
    Copy-Item -LiteralPath (Join-Path $old "evidence/$name") -Destination (Join-Path $legacyOut $name) -Force
}
& (Join-Path $old 'test.ps1') -Exe $exe -OutputDirectory $legacyOut
& (Join-Path $newer 'test-semantics.ps1') -Exe $exe -OutputDirectory $semanticOut
foreach ($check in @(@($legacyOut,8),@($semanticOut,7))) {
    $report = [IO.File]::ReadAllText((Join-Path $check[0] 'results.md'))
    if ([regex]::Matches($report,'(?m)^\| \d+ \| PASS \|').Count -ne $check[1]) {throw 'Original suite incomplete'}
}
$root = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$ticket = 'aura-regression-' + [guid]::NewGuid().ToString('N')
$temp = Join-Path $root $ticket
[void][IO.Directory]::CreateDirectory($temp)
$data = [Collections.Generic.List[string]]::new()
$encodingBefore = [Console]::OutputEncoding
[Console]::OutputEncoding = $utf8
try {
    # Each loader sees an image from the actual archived release in its own directory.
    foreach ($case in @(
        @{ title='V1.0'; image=(Join-Path $old 'evidence/warehouse/project.aura'); kernel=(Join-Path $old 'bin/aura.exe'); runs=@('reference','resume','revised') }
        @{ title='V1.1'; image=(Join-Path $newer 'evidence/semantics/warehouse/project.aura'); kernel=(Join-Path $newer 'bin/aura.exe'); runs=@('old','new') }
    )) {
        $dir = [IO.Directory]::CreateDirectory((Join-Path $temp $case.title)).FullName
        $copy = Join-Path $dir 'project.aura'
        Copy-Item -LiteralPath $case.image -Destination $copy
        $hashBefore = (Get-FileHash -LiteralPath $copy).Hash
        foreach ($run in $case.runs) {
            $prev = & $case.kernel $dir replay $run
            if ($LASTEXITCODE -ne 0) {throw "Historical replay failed: $run"}
            $now = & $exe $dir replay $run
            if ($LASTEXITCODE -ne 0 -or ($prev -join "\n") -cne ($now -join "\n") -or $now -notmatch 'match count=6') {
                throw "Archive mismatch: $run"
            }
            $data.Add("| $($case.title) | $run | $now |")
        }
        if ($hashBefore -cne (Get-FileHash -LiteralPath $copy).Hash -or $hashBefore -cne (Get-FileHash -LiteralPath $case.image).Hash) {throw 'Archive changed'}
    }
    $lines = @(
        '# Регрессия AURA V1.2'
        ''
        "Дата UTC — $([DateTime]::UtcNow.ToString('u')). SHA-256 ядра V1.2 — $((Get-FileHash -LiteralPath $exe).Hash)."
        ''
        'На указанном EXE выполнены [8 из 8 испытаний V1.0](v10/results.md) и [7 из 7 испытаний V1.1](v11/results.md). Оба сценария взяты из исходных поставок. Нижеследующие прогоны отдельно прочитаны из копий архивов V1.0 и V1.1 двумя поколениями ядра. Ответы попарно совпали, хеши образов сохранились.'
        ''
        '| Архив | Имя прогона | Ответ обоих ядер |'
        '| --- | --- | --- |'
    ) + $data.ToArray()
    [IO.File]::WriteAllLines((Join-Path $out 'results.md'),[string[]]$lines,$utf8)
    Write-Output "Archive replay passed for $($data.Count) runs"
} finally {
    [Console]::OutputEncoding = $encodingBefore
    $resolved = [IO.Path]::GetFullPath($temp)
    if ($ticket -match '^aura-regression-[a-f0-9]{32}$' -and [IO.Path]::GetFileName($resolved) -ceq $ticket -and
        [IO.Path]::GetDirectoryName($resolved).TrimEnd('\','/') -eq $root.TrimEnd('\','/')) {
        [IO.Directory]::Delete($resolved,$true)
    }
}
