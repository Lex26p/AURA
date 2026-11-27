# Exercise the published V1.0 image with both generations of the native kernel.
[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$legacy = (Get-Item (Join-Path $PSScriptRoot '../v1')).FullName
$old = Join-Path $legacy 'bin/aura.exe'
$new = Join-Path $PSScriptRoot 'bin/aura.exe'
$archive = Join-Path $legacy 'evidence/warehouse/project.aura'
$inputs = Join-Path $legacy 'fixtures/inputs.txt'
$c2 = Join-Path $legacy 'fixtures/warehouse-c2.aurc'
$ticket = 'aura-archive-' + [guid]::NewGuid().ToString('N')
$root = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temp = Join-Path $root $ticket
[void][IO.Directory]::CreateDirectory($temp)
$encodingBefore = [Console]::OutputEncoding
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$log = [Collections.Generic.List[string]]::new()
$checks = [Collections.Generic.List[string]]::new()

function Assert-True([bool]$condition,[string]$message) {
    if (-not $condition) { throw $message }
}

function Copy-Archive([string]$name) {
    $path = Join-Path $temp $name
    [void][IO.Directory]::CreateDirectory($path)
    [IO.File]::Copy($archive,(Join-Path $path 'project.aura'))
    return $path
}

function Run([string]$exe,[string]$project,[string[]]$commands,[int]$exitExpected = 0) {
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $lines = @(& $exe $project @commands 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $body = $lines -join [char]10
    $ver = if ($exe -eq $old) {'1.0'} else {'1.1'}
    $log.Add("V$ver $(Split-Path $project -Leaf) $($commands -join ' ')  [exit=$code]")
    $log.Add($body)
    Assert-True ($code -eq $exitExpected) "Unexpected exit $code for $commands. $body"
    return $body
}

function Hash([string]$path) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash }

# Add declarations to the existing R2 table, retaining the exact numeric strategy
# published by the old kernel. The model format puts the semantic records after S.
function Write-AnnotatedR2([string]$inspection,[string]$outputPath) {
    $template = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'fixtures/warehouse.aurm'))
    $legacyLength = (Get-Item (Join-Path $legacy 'fixtures/warehouse-r1.aurm')).Length
    $rows = [regex]::Matches($inspection,'(?m)^S (\d+) (\d+) (\d+) (\d+)$')
    Assert-True ($rows.Count -eq 9) 'Expected nine Warehouse pairs in R2'
    $i = [int]($legacyLength - 4*$rows.Count)
    foreach ($r in $rows) {
        Assert-True ($template[$i] -eq [int]$r.Groups[1].Value -and $template[$i+1] -eq [int]$r.Groups[2].Value) 'Unexpected Warehouse keys'
        $template[$i+2] = [byte]$r.Groups[3].Value
        $template[$i+3] = [byte]$r.Groups[4].Value
        $i += 4
    }
    [IO.File]::WriteAllBytes($outputPath,$template)
}

try {
    $archiveHash = Hash $archive
    $oldHash = Hash $old
    $newHash = Hash $new
    Assert-True ($archiveHash -ceq '858E44F41D4BA4A9F40472A777DBAF058C245FD28055415B9FF6A3C42B8D8C2A') 'Expected the signed-off 007 archive'
    Assert-True ($oldHash -ceq 'A577FBA468551D49AAC31F02F598D2551FE3ED9F2AEDABA30EA2B264C18DD43D') 'Expected the published V1.0 kernel'
    $left = Copy-Archive 'v10'
    $right = Copy-Archive 'v11'
    $saved = @{}
    foreach ($runName in 'reference','resume','revised') {
        $a = Run $old $left @('replay',$runName)
        $b = Run $new $right @('replay',$runName)
        Assert-True ($a -ceq $b -and $a -match '^match count=6 ') "Legacy replay changed for $runName"
        $saved[$runName] = $a
    }
    $oldCompare = Run $old $left @('compare','R1','R2',$inputs)
    $newCompare = Run $new $right @('compare','R1','R2',$inputs)
    Assert-True ($newCompare -ceq ("comparison=legacy-lineage meanings=undeclared" + [char]10 + $oldCompare)) 'Legacy comparison changed'
    foreach ($copy in $left,$right) {
        Assert-True ((Hash (Join-Path $copy 'project.aura')) -ceq $archiveHash) 'Read changed an archived project image'
    }
    $checks.Add('Два ядра дали одинаковые ответы повтора reference, resume и revised, по шесть шагов каждого прогона. Совпали все шесть пар наблюдений при сравнении R1 и R2. V1.1 дополнительно указала происхождение числовой границы. SHA-256 обеих прочитанных копий совпал с архивом.')

    $stepArgs = @('step','resume','R1','7','0')
    $a = Run $old $left $stepArgs
    $b = Run $new $right $stepArgs
    Assert-True ($a -ceq $b -and $a -ceq 'position=7 event=0 output=1 state=1') 'Unexpected appended step'
    $changed = Hash (Join-Path $right 'project.aura')
    Assert-True ($changed -cne $archiveHash -and (Hash (Join-Path $left 'project.aura')) -ceq $changed) 'Legacy bytes differ after the same write'
    $after = Run $old $right @('replay','resume')
    Assert-True ($after -ceq 'match count=7 revision=R1 profile=1') 'Old kernel cannot replay new save'
    $checks.Add("После одинакового седьмого шага движки записали побайтно одинаковые староформатные образы с SHA-256 $changed. Ядро V1.0 затем пересчитало все семь шагов именно из образа, записанного V1.1.")

    $annotated = Copy-Archive 'annotated'
    $before = Run $old $annotated @('inspect','R2')
    $target = Join-Path $temp 'warehouse-r2-declared.aurm'
    Write-AnnotatedR2 $before $target
    $params = @('R2','Declared',$target,$c2)
    $review = Run $new $annotated (@('boundary-review') + $params)
    $approval = [regex]::Match($review,'(?m)^approval=([0-9a-f]{64})$')
    Assert-True $approval.Success 'Review omitted approval token'
    Assert-True ((Hash (Join-Path $annotated 'project.aura')) -ceq $archiveHash) 'Review modified the legacy archive'
    [void](Run $new $annotated (@('boundary-approve') + $params + $approval.Groups[1].Value))
    $head = Run $new $annotated @('head')
    Assert-True ($head -ceq 'head=Declared') 'Expected separate annotated revision'
    foreach ($runName in 'reference','resume','revised') {
        $b = Run $new $annotated @('replay',$runName)
        Assert-True ($b -ceq $saved[$runName]) 'Migration changed a historical replay'
    }
    $changedHash = Hash (Join-Path $annotated 'project.aura')
    $refusal = Run $old $annotated @('head') 1
    Assert-True ($refusal -match 'unknown project image format') 'Expected an explicit format error in V1.0'
    Assert-True ((Hash (Join-Path $annotated 'project.aura')) -ceq $changedHash) 'Old kernel changed an unsupported file'
    Assert-True ((Hash $archive) -ceq $archiveHash) 'Source archive changed'
    $checks.Add('Просмотр аннотации R2 сохранил исходный образ. Явное согласование создало дочернюю ревизию Declared. Старое ядро отклонило образ с новым заголовком, оставив его байты целыми. Новое ядро повторило прежние reference, resume и revised по исходным R1/R2.')

    [void][IO.Directory]::CreateDirectory($OutputDirectory)
    $lines = @('# Совместимость с поставкой AURA V1.0','',('Дата UTC — ' + [DateTime]::UtcNow.ToString('u')))
    $lines += "Образ проекта Warehouse из задания № 007 имеет SHA-256 $archiveHash."
    $lines += "Ядро V1.0 имеет SHA-256 $oldHash. Ядро V1.1 имеет SHA-256 $newHash."
    $lines += @('','## Проверенные свойства','')
    $n=0
    foreach ($check in $checks) { $n++; $lines += "$n. $check" }
    $lines += @('','## Фактические команды и ответы','','Имена v10, v11 и annotated обозначают три независимые рабочие копии исходного образа.','', '~~~text')
    foreach ($entry in $log) { $lines += $entry.Replace($temp,'<temp>').Replace($legacy,'<v1>') }
    $lines += '~~~'
    [IO.File]::WriteAllLines((Join-Path $OutputDirectory 'compatibility.md'),[string[]]$lines,[Text.UTF8Encoding]::new($false))
    Write-Output "Archive compatibility passed. Report: $(Join-Path $OutputDirectory 'compatibility.md')"
} finally {
    [Console]::OutputEncoding = $encodingBefore
    $real = [IO.Path]::GetFullPath($temp)
    if ([IO.Path]::GetFileName($real) -ne $ticket -or $ticket -notmatch '^aura-archive-[a-f0-9]{32}$' -or
        [IO.Path]::GetDirectoryName($real).TrimEnd('\') -ne $root.TrimEnd('\')) { throw 'Unexpected temporary directory.' }
    [IO.Directory]::Delete($real,$true)
}
