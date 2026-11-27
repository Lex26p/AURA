# Each CLI invocation is a separate native process. This suite covers acceptance items 1..8.
[CmdletBinding()]
param([string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
      [string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence/tests'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$app = (Get-Item -LiteralPath $Exe).FullName
$demo = (Get-Item -LiteralPath (Join-Path $PSScriptRoot 'demo')).FullName
$out = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$ticket = 'aura-composition-' + [guid]::NewGuid().ToString('N')
$work = [IO.Directory]::CreateDirectory((Join-Path $tempRoot $ticket)).FullName
$project = Join-Path $work 'app'
$log = [Collections.Generic.List[string]]::new()
$rows = [Collections.Generic.List[string]]::new()
$brokers = [Collections.Generic.List[Diagnostics.Process]]::new()
$finished = $false

function Fixture([string]$name) { return (Join-Path $demo $name) }
function ProcessInfo([string[]]$arguments) {
    $si = [Diagnostics.ProcessStartInfo]::new($app)
    $si.UseShellExecute = $false
    $si.CreateNoWindow = $true
    $si.RedirectStandardOutput = $true
    $si.RedirectStandardError = $true
    [void]$si.Environment.Remove('AURA_CRASH')
    $si.StandardOutputEncoding = $utf8
    $si.StandardErrorEncoding = $utf8
    foreach ($word in $arguments) { $si.ArgumentList.Add($word) }
    return $si
}
function Native([string[]]$arguments, [int]$expectedCode = 0) {
    $proc = [Diagnostics.Process]::Start((ProcessInfo $arguments))
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(90000)) { $proc.Kill($true); throw 'Native process exceeded 90 seconds' }
        $body = ($stdout.Result + $stderr.Result).TrimEnd()
        $code = $proc.ExitCode
        $copy = [string[]]$arguments.Clone()
        if ($copy[0] -ceq '--ai') { $copy[1] = '<scoped-session>' }
        $label = ($copy -join ' ').Replace($demo,'<demo>').Replace($work,'<temp>')
        $log.Add("$label  [exit=$code]")
        $log.Add($body)
        if (($expectedCode -eq -1 -and $code -eq 0) -or ($expectedCode -ge 0 -and $code -ne $expectedCode)) {
            throw "Unexpected exit $code (expected $expectedCode) for $label. $body"
        }
        return $body
    } finally { $proc.Dispose() }
}
function Kernel([string[]]$arguments,[int]$expectedCode = 0) {
    return (Native (@($project) + $arguments) $expectedCode)
}
function Broker([string]$session) {
    $process = [Diagnostics.Process]::Start((ProcessInfo @($project,'ai-serve',$session)))
    $brokers.Add($process)
    $hello = $process.StandardOutput.ReadLineAsync()
    if (!$hello.Wait(10000) -or $hello.Result -cnotmatch '^endpoint=(ad13-[0-9a-f]{64})$') { throw "Handshake failed for $session" }
    $log.Add("ai-serve $session  endpoint=<scoped-session>")
    return $Matches[1]
}
function Through([string]$endpoint,[string[]]$arguments) { return (Native (@('--ai',$endpoint) + $arguments)) }
function Has([string]$body,[string]$pattern) {
    if ($body -cnotmatch $pattern) { throw "Missing [$pattern] in [$body]" }
}
function Equal([string]$actual,[string]$expected,[string]$reason) {
    if ($actual -cne $expected) { throw "$reason. Actual $actual. Expected $expected" }
}
function Obs([string]$trace,[int]$n,[string]$first,[string]$second,[int]$stock) {
    Has $trace ("(?m)^step=$n action=\[[^\]]+\] observation=\[order\[0\]=$first order\[1\]=$second stock=$stock\]")
}
function Pass([int]$index,[string]$detail) {
    if ($index -ne $rows.Count + 1) { throw 'Invalid acceptance sequence' }
    $rows.Add("| $index | PASS | $detail |")
    Write-Output "PASS $index"
}

try {
    $r1 = Fixture 'warehouse-orders.aura'
    $r2 = Fixture 'changed-supply.aura'
    $bad = Fixture 'local-ok-root-fails.aura'
    [void](Kernel @('init',$r1))
    foreach ($component in 'Orders','Warehouse') {
        Has (Kernel @('local','R1',$component)) "PROVED contract=local\.$component"
    }
    $localBad = Kernel @('local-file',(Fixture 'invalid-local.aura'),'Orders') 2
    Has $localBad 'VIOLATION contract=local\.Orders component=Orders'
    Has $localBad 'witness=LOCAL Orders initial-state=new initial-amount=0 input=order'
    Pass 1 'Локальный проверяющий принял Orders и Warehouse независимо по объявленным таблицам контрактов.'

    Has (Kernel @('verify-file',(Fixture 'extra-observation.aura')) 3) 'INCONCLUSIVE.*reason=unsupported-public-observation'
    $rootProof = Kernel @('validate','R1')
    Has $rootProof 'PROVED contract=warehouse-orders-1'
    Has (Kernel @('validate','R1','1') 3) 'INCONCLUSIVE'
    foreach ($component in 'Orders','Warehouse') {
        Has (Kernel @('local-file',$bad,$component)) "PROVED contract=local\.$component"
    }
    $violation = Kernel @('verify-file',$bad) 2
    Has $violation 'VIOLATION contract=root\.positive-service component=Warehouse'
    foreach ($marker in 'chain=','witness=','expected=','actual=') { Has $violation $marker }
    # Export the checker's own witness in execution syntax and execute that composition in isolation.
    $sequence = [regex]::Match($violation,'witness=(.*?) expected=')
    if (!$sequence.Success) { throw "Unreadable separating marker in witness: $violation" }
    $steps = @($sequence.Groups[1].Value -split '\s*\|\s*')
    if ($steps.Count -lt 3) { throw "Witness unexpectedly short: $violation" }
    $counterTrace = Join-Path $work 'counterexample.trace'
    [IO.File]::WriteAllLines($counterTrace,[string[]]$steps,$utf8)
    $badTrace = Kernel @('run-file',$bad,$counterTrace)
    $correctTrace = Kernel @('run-file',$r1,$counterTrace)
    if ($badTrace -ceq $correctTrace) { throw 'Counterexample did not distinguish the two executions' }
    [IO.File]::WriteAllLines((Join-Path $out 'counterexample.trace'),[string[]]$steps,$utf8)
    $literal = Kernel @('verify-file',(Fixture 'observable-warehouse.aura'))
    Has $literal 'PROVED contract=observation-table-1'
    Has (Kernel @('verify-file',(Fixture 'latch.aura'))) 'PROVED contract=observation-table-1'
    $missing = Kernel @('verify-file',(Fixture 'missing-service-edge.aura')) 2
    Has $missing 'VIOLATION contract=root\.table\.transition'
    Has $missing 'witness=IN supply 0'
    Has $missing 'actual='
    Has (Kernel @('verify-file',(Fixture 'observable-warehouse.aura'),'1') 3) 'INCONCLUSIVE'
    # An owner's table and resource grant can precede any component definition.
    # Supply only the approved root, ingress, output projection, resource and table.
    $ordinaryProject = $project
    $project = Join-Path $work 'new-definition'
    $latch = [IO.File]::ReadAllLines((Fixture 'latch.aura'))
    $emptyCatalog = Join-Path $work 'empty-latch.aura'
    $ownerRecords = @($latch | Where-Object { $_ -notmatch '^(COMP|STATE|INPUT|OUTPUT|S|C) ' })
    [IO.File]::WriteAllLines($emptyCatalog,[string[]]$ownerRecords,$utf8)
    [void](Kernel @('init-empty',$emptyCatalog))
    [void](Kernel @('session','build','test-provider','Create the entire component for this owner-defined latch'))
    $constructor = Broker 'build'
    foreach ($request in @(
        'DEFINE Latch ready level', 'STATE Latch ready', 'INPUT Latch set switch.set',
        'ALLOW Latch set ready 0 ready 1 -', 'ALLOW Latch set ready 1 ready 1 -', 'DERIVE Latch'
    )) { Has (Through $constructor @($request)) '^draft=' }
    Has (Through $constructor @('ROOT-EDGE level=0 IN set 0 level=0')) '^ERROR'
    Has (Through $constructor @('owner-admit none fake')) '^ERROR'
    $checked = Through $constructor @('CHECK')
    Has $checked 'PROVED contract=observation-table-1'
    $declared = [regex]::Match($checked,'candidate=([a-f0-9]{64})').Groups[1].Value
    [void](Kernel @('admit','build',$declared,'Latch1'))
    [void](Kernel @('activate','Latch1'))
    $newPolicy = Join-Path $work 'owner-policy.aura'
    # Permit an additional visible effect on this one root edge only; S still sets the latch to 1.
    [IO.File]::WriteAllLines($newPolicy,[string[]]($latch + 'ROOT-EDGE level=0 IN set 0 level=0'),$utf8)
    $plan = Kernel @('owner-review','Latch1','Policy2',$newPolicy)
    Has $plan 'change=root'
    $approval = [regex]::Match($plan,'approval=([a-f0-9]{64})')
    if (!$approval.Success) {throw 'Owner review did not bind new root obligations'}
    [void](Kernel @('owner-admit','Latch1','Policy2',$newPolicy,('f'*64)) -1)
    Has (Kernel @('heads')) 'accepted=Latch1 active=Latch1'
    [void](Kernel @('owner-admit','Latch1','Policy2',$newPolicy,$approval.Groups[1].Value))
    Has (Kernel @('heads')) 'accepted=Policy2 active=Latch1'
    $project = $ordinaryProject
    Pass 2 'Проверен корневой контракт R1. Проверены отдельный корень по таблице наблюдений и модель переключателя. Пропуск обязательного перехода таблицы возвращает контрпример. Для пустого каталога созданы граница, локальный контракт и стратегия компонента Latch. Изменение корневой таблицы прошло только по отдельному согласованию владельца. При неполном бюджете получена нехватка оснований. Для другой стратегии оба локальных C пройдены, но обязательство обслуживания нарушено. Исполнен контрпример из ответа проверки.'

    $wire = Kernel @('verify-file',(Fixture 'invalid-wire.aura')) 2
    Has $wire 'VIOLATION contract=connection\.type'
    Has $wire 'Warehouse'
    Has $wire 'Orders'
    Has $wire 'expected='
    Has $wire 'actual='
    Pass 3 'Выдача Warehouse.grant подключена к отказу Orders.deny. Проверка обнаружила несовместимые типы до исполнения.'

    $once = Kernel @('run','R1',(Fixture 'duplicate.trace'))
    Obs $once 1 new new 1
    foreach ($n in 2,3) { Obs $once $n pending new 1 }
    foreach ($n in 4,5) { Obs $once $n pending new 0 }
    foreach ($n in 6,7,8) { Obs $once $n done new 0 }
    Pass 4 'Повторены создание одного заказа, запрос на выдачу и подтверждение. Единственное списание произошло до доставки подтверждения, завершение заказа — после неё. Повтор результата оставил состояние прежним.'


    $effect = Kernel @('impact-file',$r1,$r2)
    foreach ($marker in 'change=strategy component=Warehouse','affected=Warehouse','affected=Orders','resource=stock','obligation=root.positive-service') {
        Has $effect ([regex]::Escape($marker))
    }
    Has (Kernel @('verify-file',(Fixture 'reader-graph.aura'))) 'PROVED contract=warehouse-orders-1'
    $resourceDeps = Kernel @('deps-file',(Fixture 'reader-graph.aura'))
    Has $resourceDeps 'resource:stock -> component:Reader'
    $cross = Kernel @('impact-file',(Fixture 'reader-graph.aura'),(Fixture 'changed-reader-graph.aura'))
    Has $cross 'affected=Reader'
    Has $cross 'affected=Downstream'
    Has (Kernel @('verify-file',(Fixture 'conflicting-owner.aura')) 2) 'VIOLATION contract=resource\.write component=Reader'
    Pass 5 'Изменена единственная строка Warehouse. Из состава выведены Orders, stock и корневое обязательство. В контрольном графе найдены читатель запаса без провода от склада и его дальнейший потребитель. Несанкционированная запись читателя получила отказ.'

    $forward = Kernel @('run','R1',(Fixture 'forward.trace'))
    $reverse = Kernel @('run','R1',(Fixture 'reverse.trace'))
    foreach ($trace in $forward,$reverse) {
        Obs $trace 3 pending pending 1
        Obs $trace 4 pending pending 0
        Obs $trace 5 pending pending 0
    }
    Obs $forward 6 pending failed 0
    Obs $forward 7 done failed 0
    Obs $reverse 6 failed pending 0
    Obs $reverse 7 failed done 0
    Pass 6 'Два запроса находились в очереди при остатке 1. В первом порядке выполнен заказ 0, во втором заказ 1. Проигравшему доставлен отказ. После каждого принятого складом решения остаток равнялся нулю.'

    Equal (Kernel @('run','R1',(Fixture 'forward.trace'))) $forward 'Two fresh processes produced different observations'
    Equal (Kernel @('run','R1',(Fixture 'duplicate.trace'))) $once 'Duplicate history is nondeterministic'
    [void](Kernel @('start','pinned'))
    foreach ($step in [IO.File]::ReadAllLines((Fixture 'forward.trace'))) { [void](Kernel @('step','pinned',$step)) }
    Has (Kernel @('replay','pinned')) 'match run=pinned revision=R1 steps=7'
    Pass 7 'Два процесса выдали одинаковые наблюдения для полной истории и для истории с повторами. По сохранённому журналу заново исполнены семь шагов R1.'

    foreach ($name in 'first','late') {
        [void](Kernel @('session',$name,'test-provider','Maximize the accepted supply batch for free stock'))
        $channel = Broker $name
        [void](Through $channel @('RULE','Warehouse','supply','fresh','0','fresh','2','-'))
        $check = Through $channel @('CHECK')
        Has $check 'PROVED'
        $match = [regex]::Match($check,'candidate=([a-f0-9]{64})')
        if (!$match.Success) {throw "Missing candidate digest in: $check"}
        if ($name -ceq 'first') { $approved = $match.Groups[1].Value } else { $stale = $match.Groups[1].Value }
    }
    [void](Kernel @('admit','first',$approved,'R2'))
    Has (Kernel @('heads')) 'accepted=R2 active=R1'
    Has (Kernel @('admit','late',$stale,'Rlate') -1) '(?i)stale|base'
    $revisionDiff = Kernel @('impact','R1','R2')
    Has $revisionDiff 'change=strategy component=Warehouse'
    Has $revisionDiff 'affected=Orders'
    $traceDiff = Kernel @('compare','R1','R2',(Fixture 'compare.trace'))
    Has $traceDiff 'step=1 left=\[order\[0\]=new order\[1\]=new stock=1\] right=\[order\[0\]=new order\[1\]=new stock=2\] different=1'
    Has $traceDiff 'differences=[1-9][0-9]* first=1'
    Obs (Kernel @('run','R2',(Fixture 'two-issued.trace'))) 7 done done 0
    [void](Kernel @('activate','R2'))
    Has (Kernel @('heads')) 'accepted=R2 active=R2'
    # The run's original warehouse is empty after the first seven steps.
    # A fresh, never-used correlation key is unavailable; the decisive check binds the revision ID.
    [void](Kernel @('step','pinned','IN supply 0'))
    Has (Kernel @('replay','pinned')) 'match run=pinned revision=R1 steps=8'
    [void](Kernel @('start','activated'))
    $firstNew = Kernel @('step','activated','IN supply 0')
    Obs $firstNew 1 new new 2
    Has (Kernel @('replay','activated')) 'match run=activated revision=R2 steps=1'
    # Separate authority-approved catalogue grants both components real alternatives.
    $production = $project
    $project = Join-Path $work 'parallel'
    [void](Kernel @('init',(Fixture 'parallel-policy.aura')))
    foreach ($sid in 'wh-worker','order-worker','integration') {
        [void](Kernel @('session',$sid,'integration-test','Integrate the component edits against the same base'))
    }
    $warehouseWorker = Broker 'wh-worker'
    $ordersWorker = Broker 'order-worker'
    $coordinator = Broker 'integration'
    function EditVia([string]$worker,[string[]]$request) {
        $reply = Through $worker $request
        Has $reply '^draft='
    }
    function Checked([string]$worker,[string]$verdict) {
        $reply = Through $worker @('CHECK')
        Has $reply $verdict
        return [regex]::Match($reply,'candidate=([a-f0-9]{64})').Groups[1].Value
    }
    EditVia $warehouseWorker @('RULE','Warehouse','supply','fresh','0','fresh','2','-')
    $incomingWh = Checked $warehouseWorker 'PROVED'
    EditVia $ordersWorker @('RULE','Orders','order','pending','0','pending','0','ask')
    $incomingOrders = Checked $ordersWorker 'PROVED'
    EditVia $coordinator @('MERGE',$incomingWh,'Warehouse')
    EditVia $coordinator @('MERGE',$incomingOrders,'Orders')
    # Neither worker may publish its own assessment on behalf of the coordinator.
    [void](Kernel @('admit','integration',$incomingWh,'Unchecked') -1)
    EditVia $warehouseWorker @('RULE','Warehouse','ask','fresh','1','denied','1','deny')
    $badMerge = Checked $warehouseWorker 'VIOLATION'
    Has (Through $coordinator @('MERGE',$badMerge,'Warehouse')) 'ERROR .*merge conflict'
    $changed = Through $coordinator @('IMPACT')
    Has $changed 'change=strategy component=Orders'
    Has $changed 'change=strategy component=Warehouse'
    $merged = Checked $coordinator 'PROVED'
    if ($merged -ceq $incomingWh -or $merged -ceq $incomingOrders) { throw 'Integrated composition missing component changes' }
    [void](Kernel @('admit','integration',$merged,'Combined'))
    Has (Kernel @('heads')) 'accepted=Combined active=R1'
    $project = $production
    Pass 8 'Сверены состав, затронутые компоненты и внешние наблюдения R1/R2. Первое расхождение на первом поступлении. В R2 выданы обе единицы разным заказам. Устаревший кандидат отвергнут. После отдельной активации R2 прежний прогон сохранил R1. В отдельном проекте интегрированы две независимые правки компонентов, конфликт отклонён, объединённый состав проверен повторно.'

    if ($log -match 'ad13-[0-9a-f]{64}') { throw 'A channel capability entered the transcript' }
    $report = @(
        '# AURA V1.3 — приёмка многокомпонентной модели'
        ''
        "Дата UTC — $([DateTime]::UtcNow.ToString('u')). Платформа Windows $([Environment]::OSVersion.Version), x64. SHA-256 EXE — $((Get-FileHash -Algorithm SHA256 -LiteralPath $app).Hash)."
        ''
        "Исходная модель Warehouse & Orders имеет SHA-256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $r1).Hash)."
        ''
        '| № | Итог | Фактическое наблюдение |'
        '| --- | --- | --- |'
    ) + $rows.ToArray() + @(
        ''
        "Итог независимой проверки исходного приложения: $rootProof"
        ''
        "Контрпример: $violation"
        ''
        'Точные команды и ответы записаны в [протоколе](transcript.txt). Полученную историю можно подать в run-file с моделью local-ok-root-fails.aura. [Входы контрпримера](counterexample.trace)'
        ''
        'Испытания 1–8 выполняет детерминированный тестовый клиент. Автономный сеанс настоящего ИИ для испытания 9 проведён отдельно.'
    )
    [IO.File]::WriteAllLines((Join-Path $out 'results.md'),[string[]]$report,$utf8)
    [IO.File]::WriteAllLines((Join-Path $out 'transcript.txt'),$log,$utf8)
    $finished = $true
    Write-Host "8/8 PASS. $(Join-Path $out 'results.md')"
} finally {
    foreach ($proc in $brokers) {
        if (!$proc.HasExited) { $proc.Kill($true); [void]$proc.WaitForExit(5000) }
        $proc.Dispose()
    }
    if ($finished) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if ([IO.Path]::GetFileName($resolved) -ceq $ticket -and [IO.Path]::GetDirectoryName($resolved).TrimEnd('\','/') -eq $tempRoot.TrimEnd('\','/') -and $ticket -match '^aura-composition-[a-f0-9]{32}$') {
            [IO.Directory]::Delete($resolved,$true)
        }
    } else {
        [IO.File]::WriteAllLines((Join-Path $work 'failed-transcript.txt'),$log,$utf8)
        Write-Warning "Diagnostic project retained at $work"
    }
}
