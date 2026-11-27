[CmdletBinding()]
param(
    [string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence/semantics'),
    [string]$AIResponse = (Join-Path $PSScriptRoot 'evidence/semantics/ai-response.txt'),
    [switch]$PrepareAI
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exePath = (Resolve-Path -LiteralPath $Exe).Path
$legacy = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../v1')).Path
$fx = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'fixtures')).Path
$output = [IO.Path]::GetFullPath($OutputDirectory)
[void][IO.Directory]::CreateDirectory($output)
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$oldEncoding = [Console]::OutputEncoding
[Console]::OutputEncoding = $utf8
$oldCrash = [Environment]::GetEnvironmentVariable('AURA_CRASH')
[Environment]::SetEnvironmentVariable('AURA_CRASH',$null)
$rootTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$ticket = 'aura-semantics-' + [Guid]::NewGuid().ToString('N')
$work = Join-Path $rootTemp $ticket
[void][IO.Directory]::CreateDirectory($work)
$log = [Collections.Generic.List[string]]::new()
$checks = [Collections.Generic.List[string]]::new()
$c1 = Join-Path $legacy 'fixtures/warehouse-c1.aurc'
$c2 = Join-Path $legacy 'fixtures/warehouse-c2.aurc'
$events = Join-Path $legacy 'fixtures/inputs.txt'
$model = Join-Path $fx 'warehouse.aurm'
$main = Join-Path $work 'main'
$archived = Join-Path $PSScriptRoot 'evidence/semantics/brief.txt'
$ok = $false

function InvokeCore([string]$project,[string[]]$tokens,[int]$code = 0) {
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $lines = @(& $exePath $project @tokens 2>&1)
    $actual = $LASTEXITCODE
    $result = ($lines | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
    $cmd = ($tokens -join ' ').Replace($fx,'<fixtures>').Replace($output,'<out>').Replace($legacy + '\','<v1>\').Replace($work,'<work>')
    $log.Add("[$([IO.Path]::GetFileName($project))] $cmd | exit=$actual")
    $log.Add($result)
    if (($code -eq -1 -and $actual -eq 0) -or ($code -ge 0 -and $actual -ne $code)) {
        throw "Unexpected exit $actual for $cmd. $result"
    }
    return $result
}
function Contains([string]$actual,[string]$expected) {
    if (!$actual.Contains($expected)) { throw "Missing [$expected] in [$actual]" }
}
function Field([string]$data,[string]$name) {
    $m = [regex]::Match($data, "(?<![\w-])$name=([a-f0-9]{64})(?![a-f0-9])")
    if (!$m.Success) { throw "Cannot read $name from [$data]" }
    return $m.Groups[1].Value
}
function Equal([string]$left,[string]$right,[string]$why) {
    if ($left -cne $right) { throw $why }
}
function Pass([string]$description) {
    $checks.Add("| $($checks.Count+1) | PASS | $description |")
    Write-Host "PASS $($checks.Count)"
}
function Hash([string]$path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
function Save([string]$name,[string]$value) {
    [IO.File]::WriteAllText((Join-Path $output $name), $value + [Environment]::NewLine, $utf8)
}
function InspectMeanings([string]$text) {
    foreach ($fragment in @(
        'warehouse.stock.empty', 'Склад пуст.',
        'warehouse.stock.one', 'На складе 1 единица товара',
        'warehouse.stock.full', 'Склад заполнен.',
        'warehouse.restock.one', 'Поступление: принять на склад одну единицу товара',
        'warehouse.withdraw.one', 'Заявка на выдачу одной единицы товара',
        'warehouse.withdraw.two', 'Заявка на выдачу двух единиц товара',
        'warehouse.processed.zero', 'Фактически принято или выдано 0 единиц товара',
        'warehouse.processed.one', 'Фактически принята или выдана 1 единица товара',
        'warehouse.processed.two', 'Фактически приняты или выданы 2 единицы товара'
    )) { Contains $text $fragment }
}
function SetField([byte[]]$modelBytes,[int]$firstField,[int]$index,[byte[]]$replacement) {
    $offset = $firstField
    for ($i = 0; $i -le $index; $i++) {
        $n = [int]$modelBytes[$offset] * 16777216 + [int]$modelBytes[$offset+1] * 65536 + [int]$modelBytes[$offset+2] * 256 + [int]$modelBytes[$offset+3]
        if ($i -eq $index) { break }
        $offset += 4 + $n
    }
    $stream = [IO.MemoryStream]::new()
    try {
        $stream.Write($modelBytes,0,$offset)
        foreach ($shift in 24,16,8,0) { $stream.WriteByte([byte](($replacement.Length -shr $shift) -band 255)) }
        $stream.Write($replacement,0,$replacement.Length)
        $tail = $offset + 4 + $n
        $stream.Write($modelBytes,$tail,$modelBytes.Length-$tail)
        return ,$stream.ToArray()
    } finally { $stream.Dispose() }
}
function RunWarehouse([string]$rev,[string]$id,[int[]]$counts,[int[]]$states) {
    [void](InvokeCore $main @('start',$id,$rev))
    $inputEvents = 0,2,0,0,2,1
    for ($i=0; $i -lt $inputEvents.Length; $i++) {
        $line = InvokeCore $main @('step',$id,$rev,"$($i+1)","$($inputEvents[$i])")
        Contains $line "position=$($i+1) event=$($inputEvents[$i]) output=$($counts[$i]) state=$($states[$i])"
    }
}
try {
    [void](InvokeCore $main @('init',$model,$c1))
    [void](InvokeCore $main @('task','fill','R1',$c2,'1','2'))
    $brief = InvokeCore $main @('brief','fill')
    InspectMeanings $brief
    $boundary = Field $brief 'boundary'
    if ($PrepareAI) {
        Save 'brief.txt' $brief
        Write-Host "Native brief: $(Join-Path $output 'brief.txt')"
        $ok = $true
        return
    }

    Equal ($brief -replace '\r\n',[string][char]10).TrimEnd() (([IO.File]::ReadAllText($archived) -replace '\r\n',[string][char]10).TrimEnd()) 'The native brief differs from the archived AI input.'
    $original = InvokeCore $main @('inspect','R1')
    Contains $original 'model-format=2'
    Equal (Field $original 'boundary') $boundary 'Brief and stored boundary differ'
    InspectMeanings $original
    Pass 'В R1 и в задании ИИ прочитаны ключи и предметные описания всех трёх состояний, трёх входов и трёх результатов.'

    $bytes = [IO.File]::ReadAllBytes($model)
    $firstField = (Get-Item (Join-Path $legacy 'fixtures/warehouse-r1.aurm')).Length
    $broken = [ordered]@{
        'missing-field' = [byte[]]$bytes[0..($bytes.Length-2)]
        'bad-utf8' = SetField $bytes $firstField 1 ([byte[]](0xc0,0xaf))
        'duplicate-key' = SetField $bytes $firstField 2 ($utf8.GetBytes('warehouse.stock.empty'))
        'bad-key' = SetField $bytes $firstField 0 ($utf8.GetBytes('Warehouse.Stock'))
        'empty-meaning' = SetField $bytes $firstField 1 ([byte[]]@())
        'trailing' = [byte[]]($bytes + 0)
    }
    foreach ($name in $broken.Keys) {
        $invalid = Join-Path $work "$name.aurm"
        [IO.File]::WriteAllBytes($invalid,$broken[$name])
        [void](InvokeCore $main @('verify',$invalid,$c1) -code -1)
    }
    Pass 'До проверки C отвергнуты шесть повреждённых форматов, включая неполные описания, повтор ключа и некорректный UTF-8.'

    $before = Hash (Join-Path $main 'project.aura')
    $prefix = "AURA-PATCH 2 task fill base R1 boundary $boundary "
    $labels = [ordered]@{
        'old' = 'AURA-PATCH 1 task fill base R1 replace 1 2 0 1 1 0'
        'wrong-boundary' = ('AURA-PATCH 2 task fill base R1 boundary ' + ('0' * 64) + ' replace 1 2 0 1 1 0')
        'try-contract' = ($prefix + 'contract C2')
        'try-boundary' = ($prefix + 'meaning Q 1 extra')
    }
    foreach ($label in $labels.Keys) {
        $badPatch = Join-Path $work "$label.patch"
        [IO.File]::WriteAllText($badPatch,$labels[$label],$utf8)
        [void](InvokeCore $main @('propose',$label,$badPatch) -code -1)
    }
    Equal $before (Hash (Join-Path $main 'project.aura')) 'Rejected proposals modified the image'
    $bad = Join-Path $work 'bad.patch'
    [IO.File]::WriteAllText($bad,$prefix+'replace 1 2 0 1 2 0',$utf8)
    [void](InvokeCore $main @('propose','bad',$bad))
    $badVerdict = InvokeCore $main @('check','bad') -code 2
    Contains $badVerdict 'witness=0,2'
    Contains $badVerdict ("contract=" + (Hash $c2).ToLowerInvariant())
    [void](InvokeCore $main @('admit','bad','Incorrect') -code -1)
    InspectMeanings (InvokeCore $main @('challenge','bad'))
    Pass 'ИИ может заменить строку S с правильной идентичностью B. Четыре сообщения с неверными полномочиями или привязкой отклонены. Независимый C2 отверг формально допустимую выдачу двух единиц из одной.'

    [void](InvokeCore $main @('propose','good',$AIResponse))
    $good = InvokeCore $main @('check','good')
    Contains $good 'valid states=3 edges=9'
    Contains $good ("contract=" + (Hash $c2).ToLowerInvariant())
    Contains (InvokeCore $main @('admit','good','R2')) 'accepted revision=R2 parent=R1'
    $r2 = InvokeCore $main @('inspect','R2')
    InspectMeanings $r2
    Equal (Field $r2 'boundary') $boundary 'Accepted S-only repair changed boundary identity'
    Equal (InvokeCore $main @('inspect','R1')) $original 'R1 changed after creating R2'
    RunWarehouse 'R1' 'old' @(1,0,1,0,2,0) @(1,1,2,2,0,0)
    RunWarehouse 'R2' 'new' @(1,1,1,1,2,0) @(1,0,1,2,0,0)
    $snapshot = Hash (Join-Path $main 'project.aura')
    Contains (InvokeCore $main @('replay','old')) 'match count=6'
    Contains (InvokeCore $main @('replay','new')) 'match count=6'
    Contains (InvokeCore $main @('compare','R1','R2',$events)) 'differences=3 first=2 final=0,0'
    Equal $snapshot (Hash (Join-Path $main 'project.aura')) 'Replay changed the semantic project'
    Pass 'Ответ ИИ принят как R2 только после проверки девяти переходов. Полная граница B сохранилась. Для каждой ревизии совпали шесть ожидаемых шагов и повтор. Различия сравнительной трассы начинаются на позиции 2.'


    # Fresh projects isolate each one-field semantic difference.
    foreach ($domain in 'state','input','result') {
        $p = Join-Path $work "variant-$domain"
        $variant = Join-Path $fx "changed-$domain.aurm"
        $other = Join-Path $fx $(if ($domain -eq 'state') {'changed-input.aurm'} else {'changed-state.aurm'})
        [void](InvokeCore $p @('init',$model,$c1))
        $img = Join-Path $p 'project.aura'
        $oldImage = Hash $img
        $preview = InvokeCore $p @('boundary-review','R1','Renamed',$variant,$c1)
        Equal (Field $preview 'old-boundary') $boundary 'Wrong review base'
        $newBoundary = Field $preview 'new-boundary'
        if ($newBoundary -ceq $boundary) { throw "Lost $domain meaning change" }
        $token = Field $preview 'approval'
        [void](InvokeCore $p @('boundary-approve','R1','Renamed',$variant,$c1,('0' * 64)) -code -1)
        [void](InvokeCore $p @('boundary-approve','R1','Renamed',$other,$c1,$token) -code -1)
        [void](InvokeCore $p @('boundary-approve','R1','DifferentName',$variant,$c1,$token) -code -1)
        [void](InvokeCore $p @('boundary-approve','R1','Renamed',$variant,$c2,$token) -code -1)
        Equal (Hash $img) $oldImage 'Preview or mismatched approval changed project'
        $accepted = InvokeCore $p @('boundary-approve','R1','Renamed',$variant,$c1,$token)
        Contains $accepted 'accepted revision=Renamed parent=R1'
        $after = InvokeCore $p @('inspect','Renamed')
        Equal (Field $after 'boundary') $newBoundary 'Wrong boundary after owner approval'
        Equal (Field $after 'approval') $token 'The reopened revision lost the owner decision'
        Contains (InvokeCore $p @('compare','R1','Renamed',$events) -code -1) 'incompatible boundary semantics'
        Contains (InvokeCore $p @('compare','Renamed','Renamed',$events)) 'differences=0'
        [void](InvokeCore $p @('boundary-approve','R1','Renamed',$variant,$c1,$token) -code -1)
        Equal (InvokeCore $p @('head')) 'head=Renamed' 'Late approval overwrote the head'
    }
    $foreign = Join-Path $work 'same-ids-other-boundary'
    [void](InvokeCore $foreign @('init',(Join-Path $fx 'changed-result.aurm'),$c1))
    [void](InvokeCore $foreign @('task','fill','R1',$c2,'1','2'))
    [void](InvokeCore $foreign @('propose','foreign-proposal',$AIResponse) -code -1)
    Contains (InvokeCore $foreign @('head')) 'head=R1'
    Pass 'Три модели с теми же числами и S несовместимы с базовой по смыслу. В каждой заменено одно описание Q, E или O при прежнем ключе. Ядро отклонило неверные подтверждения, подмену файла, имени, C и устаревшую базу.'

    $reject = Join-Path $work 'owner-gate'
    [void](InvokeCore $reject @('init',$model,$c1))
    $badTarget = Join-Path $fx 'changed-input.aurm'
    $mix = InvokeCore $main @('boundary-review','R2','Mix',$badTarget,$c2) -code 1
    Contains $mix 'cannot change strategy'
    if ($mix.Contains('approval=')) { throw 'A combined S/B change received an approval token' }
    [void](InvokeCore $reject @('boundary-review','R1','Noop',$model,$c1) -code -1)
    $review = InvokeCore $reject @('boundary-review','R1','Invalid',$badTarget,$c2) -code 2
    Contains $review 'witness=0,2'
    if ($review.Contains('approval=')) { throw 'Rejected C2 issued an approval token' }
    # Even an owner supplying the correct content digest cannot override Validation.
    $lines = @($review -split '\r?\n')
    $invalidLine = 0
    while ($invalidLine -lt $lines.Length -and !$lines[$invalidLine].StartsWith('invalid states=')) { $invalidLine++ }
    if ($invalidLine -lt 1 -or $invalidLine -eq $lines.Length) { throw 'Cannot identify rejected plan bytes' }
    $planBytes = $utf8.GetBytes(($lines[0..($invalidLine-1)] -join [char]10) + [char]10)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $correctDigest = [BitConverter]::ToString($sha.ComputeHash($planBytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $refusal = InvokeCore $reject @('boundary-approve','R1','Invalid',$badTarget,$c2,$correctDigest) -code 2
    Contains $refusal 'witness=0,2'
    Contains (InvokeCore $reject @('head')) 'head=R1'
    Pass 'Путь владельца отклонил попытку одновременно заменить B и S и сохранил R1 после независимого отказа C2. Уже существующая B не требует нового утверждения.'

    # Both readers operate on a copy. No CLI opens the shipped V1 archive directly.
    $oldExe = Join-Path $legacy 'bin/aura.exe'
    $oldImageFile = Join-Path $legacy 'evidence/warehouse/project.aura'
    $compat = Join-Path $work 'legacy-archive'
    [void][IO.Directory]::CreateDirectory($compat)
    $copied = Join-Path $compat 'project.aura'
    Copy-Item -LiteralPath $oldImageFile -Destination $copied
    $originalHash = Hash $copied
    foreach ($run in 'resume','revised') {
        $ver = $exePath
        try {
            $exePath = $oldExe
            $oldReplay = InvokeCore $compat @('replay',$run)
        } finally { $exePath = $ver }
        Equal (InvokeCore $compat @('replay',$run)) $oldReplay "Legacy replay differed for $run"
        Contains $oldReplay 'match count=6'
    }
    Contains (InvokeCore $compat @('compare','R1','R2',$events)) 'differences=3 first=2 final=0,0'
    Equal (Hash $copied) $originalHash 'Legacy image changed on read'
    Equal (Hash $oldImageFile) $originalHash 'Shipped legacy archive changed'
    $upgrade = Join-Path $work 'legacy-approval'
    $oldModel = Join-Path $legacy 'fixtures/warehouse-r1.aurm'
    [void](InvokeCore $upgrade @('init',$oldModel,$c1))
    [void](InvokeCore $upgrade @('start','older','R1'))
    Contains (InvokeCore $upgrade @('step','older','R1','1','0')) 'output=1 state=1'
    $plan = InvokeCore $upgrade @('boundary-review','R1','Described',$model,$c1)
    Contains $plan 'legacy-meanings=undeclared'
    $t = Field $plan 'approval'
    [void](InvokeCore $upgrade @('boundary-approve','R1','Described',$model,$c1,$t))
    Contains (InvokeCore $upgrade @('compare','R1','Described',$events) -code -1) 'incompatible boundary semantics'
    [void](InvokeCore $upgrade @('boundary-review','Described','Erased',$oldModel,$c1) -code -1)
    Contains (InvokeCore $upgrade @('replay','older')) 'match count=1'
    Contains (InvokeCore $upgrade @('step','older','R1','2','2')) 'output=0 state=1'
    $mixedHash = Hash (Join-Path $upgrade 'project.aura')
    $ver = $exePath
    try {
        $exePath = $oldExe
        [void](InvokeCore $upgrade @('head') -code -1)
    } finally { $exePath = $ver }
    Equal $mixedHash (Hash (Join-Path $upgrade 'project.aura')) 'V1.0 rewrote a mixed project'
    Pass 'Оба нативных ядра воспроизвели архивные прогоны R1 и R2 из копии V1.0. Хеш образа сохранился. Явное описание старой границы создало отдельную ревизию. Сравнение неизвестного смысла с объявленным и обратное стирание отклонены.'

    $stored = Join-Path $output 'warehouse'
    [void][IO.Directory]::CreateDirectory($stored)
    Copy-Item -LiteralPath (Join-Path $main 'project.aura') -Destination (Join-Path $stored 'project.aura') -Force
    Save 'transcript.txt' ($log -join [Environment]::NewLine)
    $report = @(
        '# AURA V1.1 — проверка семантики B'
        ''
        "Завершено $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')) UTC, Windows $([Environment]::OSVersion.Version)."
        ''
        "SHA-256 проверенного ядра — $(Hash $exePath)."
        "SHA-256 итогового образа Warehouse — $(Hash (Join-Path $stored 'project.aura'))."
        ''
        '| № | Итог | Проверенное свойство |'
        '| --- | --- | --- |'
    ) + $checks.ToArray() + @(
        ''
        'Каждую команду выполнял отдельный процесс. Вывод и коды завершения сохранены в [протоколе](transcript.txt). Текущий запрос сопоставлен с сохранённым заданием ИИ.'
        "SHA-256 предложения, поданного на вход, — $(Hash $AIResponse)."
    )
    Save 'results.md' ($report -join [Environment]::NewLine)
    $ok = $true
    Write-Host "$($checks.Count)/$($checks.Count) PASS. $(Join-Path $output 'results.md')"
} finally {
    [Console]::OutputEncoding = $oldEncoding
    [Environment]::SetEnvironmentVariable('AURA_CRASH',$oldCrash)
    if ($ok) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if ([IO.Path]::GetFileName($resolved) -ceq $ticket -and [IO.Path]::GetFullPath((Split-Path -Parent $resolved)).TrimEnd('\','/') -ceq $rootTemp.TrimEnd('\','/')) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    } else {
        [IO.File]::WriteAllLines((Join-Path $work 'failed-transcript.txt'),$log,$utf8)
        Write-Warning "Diagnostic project retained at $work"
    }
}
