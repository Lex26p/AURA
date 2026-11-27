[CmdletBinding()]
param(
    [string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence'),
    [string]$WorkDirectory = [IO.Path]::GetTempPath(),
    [switch]$PrepareAI
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exePath = (Resolve-Path -LiteralPath $Exe).Path
$fixtures = Join-Path $PSScriptRoot 'fixtures'
$output = [IO.Path]::GetFullPath($OutputDirectory)
$parentDir = [IO.Path]::GetFullPath($WorkDirectory)
$ticket = 'aura-v1-' + [Guid]::NewGuid().ToString('N')
$work = Join-Path $parentDir $ticket
[void][IO.Directory]::CreateDirectory($work)
[void][IO.Directory]::CreateDirectory($output)
$main = Join-Path $work 'warehouse'
$log = [Collections.Generic.List[string]]::new()
$rows = [Collections.Generic.List[string]]::new()
$utf8 = [Text.UTF8Encoding]::new($false)

function Native([string]$project, [string[]]$commands, [int]$code = 0, [string]$crash = '') {
    $prior = [Environment]::GetEnvironmentVariable('AURA_CRASH')
    try {
        [Environment]::SetEnvironmentVariable('AURA_CRASH', $(if ($crash) { $crash } else { $null }))
        $ErrorActionPreference = 'Continue'
        $PSNativeCommandUseErrorActionPreference = $false
        $lines = @(& $exePath $project @commands 2>&1)
        $actual = $LASTEXITCODE
    } finally { [Environment]::SetEnvironmentVariable('AURA_CRASH', $prior) }
    $result = ($lines | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
    $display = ($commands -join ' ').Replace($fixtures, '<fixtures>').Replace($output, '<evidence>').Replace($work, '<work>')
    $log.Add("[$([IO.Path]::GetFileName($project))] $display | crash=$crash exit=$actual")
    $log.Add($result.Replace($work, '<work>'))
    if (($code -eq -1 -and $actual -eq 0) -or ($code -ne -1 -and $actual -ne $code)) {
        throw "Unexpected exit $actual (expected $code): $display | $result"
    }
    return $result
}

function Has([string]$result, [string]$pattern) {
    if ($result -cnotmatch $pattern) { throw "Missing [$pattern] in [$result]" }
}
function Pass([int]$number, [string]$description) {
    $rows.Add("| $number | PASS | $description |")
    Write-Host "PASS $number"
}
function Fixture([string]$name) { return (Join-Path $fixtures $name) }
function ModelProject([string]$project, [string]$model, [string]$contract) {
    $line = Native $project @('init', (Fixture $model), (Fixture $contract))
    Has $line 'accepted revision=R1'
}
function Step([string]$project, [string]$run, [string]$revision, [int]$pos, [int]$event, [int]$count, [int]$state) {
    $out = Native $project @('step', $run, $revision, "$pos", "$event")
    Has $out "position=$pos event=$event output=$count state=$state\b"
}
function MakeBadCandidate {
    [void](Native $main @('task','fill','R1',(Fixture 'warehouse-c2.aurc'),'1','2'))
    [void](Native $main @('propose','bad',(Fixture 'bad.patch')))
    $bad = Native $main @('check','bad') -code -1
    Has $bad 'witness=0,2\b'
    Has $bad 'q=1 event=2 output=2 state=0\b'
    $expectedContract = (Hash (Fixture 'warehouse-c2.aurc')).ToLowerInvariant()
    Has $bad "contract=$expectedContract\b"
    return $bad
}
function SaveText([string]$name, [string]$value) {
    [IO.File]::WriteAllText((Join-Path $output $name), $value, $utf8)
}
function Hash([string]$file) { return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
function ReferenceEdges([string]$revision) {
    foreach ($q in 0..2) {
        foreach ($e in 0..2) {
            $run = "edges-$revision-$q-$e"
            [void](Native $main @('start',$run,$revision))
            for ($i = 1; $i -le $q; $i++) { Step $main $run $revision $i 0 1 $i }
            if ($e -eq 0) {
                $count = [int]($q -lt 2)
                $next = $q + $count
            } else {
                $count = [Math]::Min($q,$e)
                if ($revision -eq 'R1' -and $q -eq 1 -and $e -eq 2) { $count = 0 }
                $next = $q - $count
            }
            Step $main $run $revision ($q + 1) $e $count $next
        }
    }
}

$finished = $false
try {
    ModelProject $main 'warehouse-r1.aurm' 'warehouse-c1.aurc'
    if ($PrepareAI) {
        [void](MakeBadCandidate)
        $request = Native $main @('challenge','bad')
        Has $request 'witness=0,2'
        SaveText 'challenge.txt' ($request + [Environment]::NewLine)
        $finished = $true
        Write-Host "Native challenge: $(Join-Path $output 'challenge.txt')"
        return
    }

    # 1. The initial committed revision and two different malformed transition tables.
    $info = Native $main @('inspect','R1')
    Has $info 'profile=1'
    Has $info 'initial=0'
    foreach ($fixtureName in 'hole','duplicate') {
        $invalidProject = Join-Path $work $fixtureName
        [void](Native $invalidProject @('init',(Fixture "$fixtureName.aurm"),(Fixture 'warehouse-c1.aurc')) -code -1)
        [void](Native $invalidProject @('head') -code -1)
    }
    Pass 1 'B/S/C1 и q₀=0 загружены. Неполная таблица и повторяющийся ключ отклонены до создания R1.'

    # 2. Uninterrupted reference run and an unrelated data-only model.
    $events = @(0,2,0,0,2,1)
    $counts1 = @(1,0,1,0,2,0)
    $states1 = @(1,1,2,2,0,0)
    $counts2 = @(1,1,1,1,2,0)
    $states2 = @(1,0,1,2,0,0)
    [void](Native $main @('start','reference','R1'))
    for ($i=0; $i -lt 6; $i++) { Step $main 'reference' 'R1' ($i+1) $events[$i] $counts1[$i] $states1[$i] }
    $switcher = Join-Path $work 'switcher'
    ModelProject $switcher 'toggle.aurm' 'toggle.aurc'
    [void](Native $switcher @('start','toggle','R1'))
    foreach ($i in 1..3) { Step $switcher 'toggle' 'R1' $i 0 ($i % 2) ($i % 2) }
    ReferenceEdges 'R1'
    Pass 2 'Шесть пар R1 совпали с эталоном. Переключатель прошёл 1, 0, 1. Исполнитель проверен на всех девяти парах R1.'

    # 3. Every invocation is a fresh native process. The two fault points are hard exits.
    [void](Native $main @('start','resume','R1'))
    foreach ($i in 0..2) { Step $main 'resume' 'R1' ($i+1) $events[$i] $counts1[$i] $states1[$i] }
    Has (Native $main @('status','resume')) 'revision=R1 position=3 state=2\b'
    [void](Native $main @('start','checkpoint','R1'))
    foreach ($i in 0..2) { Step $main 'checkpoint' 'R1' ($i+1) $events[$i] $counts1[$i] $states1[$i] }
    Step $main 'resume' 'R1' 3 0 1 2
    [void](Native $main @('step','resume','R1','3','1') -code -1)
    [void](Native $main @('step','resume','R1','5','2') -code -1)
    $before = Native $main @('step','resume','R1','4','0') -code 81 -crash 'before'
    Has (Native $main @('status','resume')) 'revision=R1 position=3 state=2\b'
    $after = Native $main @('step','resume','R1','4','0') -code 82 -crash 'after'
    if ("$before $after" -match 'position=4 event=0 output=') { throw 'The failed process returned a reply before termination' }
    Has (Native $main @('status','resume')) 'revision=R1 position=4 state=2\b'
    foreach ($i in 3..5) { Step $main 'resume' 'R1' ($i+1) $events[$i] $counts1[$i] $states1[$i] }
    Has (Native $main @('status','resume')) 'revision=R1 position=6 state=0\b'
    Pass 3 'После открытия в новом процессе восстановлены позиция 3 и остаток 2. Жёсткие остановки до/после публикации дали позиции 3/4. Повторы, конфликт и пропуск проверены. Суффикс (0,2), (2,0), (0,0).'

    # 4. A validly encoded expected trace differs at its second record.
    $image = Join-Path $main 'project.aura'
    $imageHash = Hash $image
    Has (Native $main @('replay','resume')) 'match count=6'
    $mismatch = Native $main @('replay','resume',(Fixture 'wrong-trace.txt')) -code -1
    Has $mismatch 'position[= ]2\b'
    Has (Native $main @('replay','resume')) 'match count=6'
    if ((Hash $image) -ne $imageHash) { throw 'Replay modified the original project image' }
    Pass 4 'Повтор R1 совпал на шести позициях. Для корректно записанной, но неверной трассы первое расхождение на позиции 2. SHA-256 исходного образа сохранился.'

    # 5. Verify both a bad edge and a forbidden initial state.
    $badVerdict = MakeBadCandidate
    [void](Native $main @('admit','bad','Rbad') -code -1)
    Has (Native $main @('head')) 'head=R1\b'
    $badInitial = Native $main @('verify',(Fixture 'initial-two.aurm'),(Fixture 'warehouse-c1.aurc')) -code -1
    Has $badInitial 'witness=epsilon'
    Pass 5 'Validation вернула П → В2, прежний остаток 1 и запрещённый результат (2,0) по C2. Голова R1 сохранена. Для начального остатка 2 по C1 получен пустой путь.'

    # 6. Replay the authentic archived producer response through the untrusted patch entry point.
    $request = Native $main @('challenge','bad')
    $archivedRequest = [IO.File]::ReadAllText((Join-Path $output 'challenge.txt'))
    if ($request.TrimEnd().Replace([string][char]13,'') -cne $archivedRequest.TrimEnd().Replace([string][char]13,'')) {
        throw 'Recorded AI request differs from the request of the running native kernel'
    }
    $response = Join-Path $output 'ai-response.txt'
    $malformed = Join-Path $work 'invalid-response.txt'
    $proposalPrefix = 'AURA-PATCH 1 task fill base R1 '
    foreach ($invalidEdit in 'contract changed', 'replace 0 2 0 0 0 0', 'replace 1 2 2 0 1 0') {
        [IO.File]::WriteAllText($malformed, $proposalPrefix + $invalidEdit, $utf8)
        [void](Native $main @('propose','illegal',$malformed) -code -1)
    }
    [void](Native $main @('propose','good',$response))
    Has (Native $main @('head')) 'head=R1\b'
    Pass 6 'Воспроизведён исходный запрос к ИИ. Архивированный ответ реального ИИ принят как правка к R1. Подмена контракта через тот же вход отклонена.'

    # 7. Independent bounded reachability, unchanged-base admission and deliberate stale admission.
    $goodVerdict = Native $main @('check','good')
    Has $goodVerdict 'valid states=3 edges=9'
    Has $goodVerdict 'model=[0-9a-f]{64}\b'
    $badContract = [regex]::Match($badVerdict,'contract=([0-9a-f]{64})').Groups[1].Value
    Has $goodVerdict "contract=$badContract"
    $stale = Join-Path $work 'stale'
    [void][IO.Directory]::CreateDirectory($stale)
    Copy-Item -LiteralPath $image -Destination (Join-Path $stale 'project.aura')
    [void](Native $stale @('propose','other',$response))
    Has (Native $stale @('check','good')) 'valid states=3 edges=9'
    [void](Native $stale @('admit','other','Other') -code -1)
    Has (Native $stale @('check','other')) 'valid states=3 edges=9'
    Has (Native $stale @('admit','other','Other')) 'accepted revision=Other parent=R1'
    Has (Native $stale @('admit','good','R2') -code -1) 'stale base'
    Has (Native $stale @('head')) 'head=Other\b'
    Has (Native $main @('admit','good','R2')) 'accepted revision=R2 parent=R1'
    Has (Native $main @('head')) 'head=R2\b'
    ReferenceEdges 'R2'
    Pass 7 'Проверены три состояния и девять пар по C2. После конкурирующего принятия смена базы обнаружена. На актуальной базе принята R2. Проверены все девять переходов исполнителя R2.'

    # 8. Compute each trace anew and check every row, both final states and boundary of the snapshot.
    [void](Native $main @('start','revised','R2'))
    foreach ($i in 0..5) { Step $main 'revised' 'R2' ($i+1) $events[$i] $counts2[$i] $states2[$i] }
    Has (Native $main @('replay','revised')) 'match count=6'
    $diff = Native $main @('compare','R1','R2',(Fixture 'inputs.txt'))
    foreach ($i in 0..5) {
        $different = [int](($counts1[$i] -ne $counts2[$i]) -or ($states1[$i] -ne $states2[$i]))
        Has $diff "position=$($i+1) left=$($counts1[$i]),$($states1[$i]) right=$($counts2[$i]),$($states2[$i]) different=$different\b"
    }
    Has $diff 'differences=3 first=2\b'
    Has (Native $main @('status','checkpoint')) 'revision=R1 position=3 state=2\b'
    Has (Native $main @('step','checkpoint','R2','4','0') -code -1) 'revision mismatch'
    Has (Native $main @('status','checkpoint')) 'revision=R1 position=3 state=2\b'
    Step $main 'checkpoint' 'R1' 4 0 0 2
    Has (Native $main @('replay','resume')) 'match count=6'
    Pass 8 'Ревизии расходятся на позициях 2, 3, 4. Итоговый остаток обеих равен 0. Попытка продолжить снимок R1 как R2 отклонена. Продолжение по R1 успешно.'

    $published = Join-Path $output 'warehouse'
    [void][IO.Directory]::CreateDirectory($published)
    Copy-Item -LiteralPath $image -Destination (Join-Path $published 'project.aura') -Force
    SaveText 'transcript.txt' (($log -join [Environment]::NewLine) + [Environment]::NewLine)
    $report = @(
        '# AURA V1 — результаты приёмки'
        ''
        "Фактический прогон завершён $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')) UTC. Платформа $([Environment]::OSVersion.VersionString), 64-битная ОС $([Environment]::Is64BitOperatingSystem)."
        ''
        "SHA-256 исполняемого файла: $(Hash $exePath)."
        "SHA-256 образа после приёмки: $(Hash $image)."
        ''
        '| № | Результат | Наблюдение |'
        '| --- | --- | --- |'
    ) + $rows.ToArray() + @(
        ''
        'Каждый вызов ядра выполнен в отдельном процессе. Команды, ответы, коды завершения и точки прерывания сохранены в [протоколе](transcript.txt).'
        ''
        'Проверка 6 повторно подаёт сохранённый ответ ИИ. Запрос сформирован нативным ядром после независимого отказа. Материалы сеанса находятся в [запросе](challenge.txt) и [ответе](ai-response.txt).'
    )
    SaveText 'results.md' (($report -join [Environment]::NewLine) + [Environment]::NewLine)
    $finished = $true
    Write-Host "8/8 PASS. $(Join-Path $output 'results.md')"
} finally {
    if ($finished) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if ([IO.Path]::GetFileName($resolved) -ceq $ticket -and [IO.Path]::GetFullPath((Split-Path -Parent $resolved)).TrimEnd('\','/') -eq $parentDir.TrimEnd('\','/')) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    } else {
        $log | Out-File -Encoding utf8 -LiteralPath (Join-Path $work 'failed-transcript.txt')
        Write-Warning "Diagnostic project retained at $work"
    }
}
