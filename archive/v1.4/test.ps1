#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
    [string]$EvidenceDirectory = (Join-Path $PSScriptRoot 'evidence/tests'),
    [ValidateRange(2,512)][int]$RecordCount = 128
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$encoding = [Text.UTF8Encoding]::new($false,$true)
$exePath = (Get-Item -LiteralPath $Exe).FullName
$modelFile = (Get-Item -LiteralPath (Join-Path $PSScriptRoot 'demo/warehouse.json')).FullName
$tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
$ticket = 'aura14-test-' + [guid]::NewGuid().ToString('N')
$work = [IO.Directory]::CreateDirectory((Join-Path $tempParent $ticket)).FullName
$project = Join-Path $work 'project'
$report = [Collections.Generic.List[string]]::new()
$trace = [Collections.Generic.List[string]]::new()
$broker = $null
$completed = $false
$inputPath = Join-Path $work 'input.json'

function JsonText($value) { ConvertTo-Json -InputObject $value -Depth 100 -Compress }
function WriteJson([string]$path, $value) {
    [IO.File]::WriteAllText($path,(JsonText $value),$encoding)
}
function Sha([string]$s) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($encoding.GetBytes($s)))
}
function Check([bool]$condition,[string]$why) {
    if (!$condition) { throw $why }
}
function MatchText([string]$body,[string]$pattern) {
    if ($body -cnotmatch $pattern) { throw "Missing '$pattern' in $body" }
}
function Pass([int]$number,[string]$what) {
    $report.Add("| $number | PASS | $what |")
    Write-Host "$number PASS  $what"
}
function Info([string[]]$words, [string]$crashPoint = '') {
    $p = [Diagnostics.ProcessStartInfo]::new($exePath)
    $p.UseShellExecute = $false
    $p.CreateNoWindow = $true
    [void]$p.Environment.Remove('AURA_CRASH')
    if ($crashPoint) { $p.Environment['AURA_CRASH'] = $crashPoint }
    $p.RedirectStandardOutput = $true
    $p.RedirectStandardError = $true
    $p.StandardOutputEncoding = $encoding
    $p.StandardErrorEncoding = $encoding
    foreach ($word in $words) { $p.ArgumentList.Add($word) }
    return $p
}
function InvokeNative([string[]]$words, [int]$expectedCode = 0, [string]$crashPoint = '') {
    $proc = [Diagnostics.Process]::Start((Info $words $crashPoint))
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(90000)) { $proc.Kill($true); throw 'Истёк таймаут 90 секунд' }
        $s = ($stdout.Result + $stderr.Result).TrimEnd()
        $actualCode = $proc.ExitCode
        $safe = [string[]]$words.Clone()
        if ($safe[0] -ceq '--ai') { $safe[1] = '<session>' }
        $label = ($safe -join ' ').Replace($work,'<temp>').Replace($modelFile,'<demo>/warehouse.json')
        $trace.Add("$label [exit=$actualCode; crash=$crashPoint]")
        if ($s.Length -gt 5000) { $trace.Add("UTF8 chars=$($s.Length) SHA256=$(Sha $s)") }
        else { $trace.Add($s) }
        Check ($actualCode -eq $expectedCode) "Exit $actualCode instead of $expectedCode for $label. $s"
        return $s
    } finally { $proc.Dispose() }
}
function Core([string[]]$words, [int]$expectedCode = 0) {
    InvokeNative (@($project) + $words) $expectedCode
}
function Step([string]$run,[int]$position,[string]$eventName,$value) {
    WriteJson $inputPath $value
    $trace.Add("input " + (JsonText $value))
    Core @('step',$run,$position,$eventName,$inputPath)
}
function Result([string]$response) {
    MatchText $response 'status=ok output=(.+) state-sha256=[0-9a-fA-F]{64}'
    if ($response -cmatch 'status=ok output=(.+) state-sha256=') { return $Matches[1] }
}
function EventRow([string]$name,$value) { @{event=$name; input=$value} }
function Item([string]$id,[int]$qty) { @{id=$id;qty=$qty} }
function AI([string]$line) { InvokeNative @('--ai',$endpoint,$line) }

try {
    $model = Get-Content -Raw -Encoding UTF8 -LiteralPath $modelFile | ConvertFrom-Json -AsHashtable
    $verdict = Core @('verify',$modelFile)
    MatchText $verdict 'STRUCTURE=PASS'
    MatchText $verdict 'TYPES=PASS'
    MatchText $verdict 'SCENARIOS=PASS cases=5 steps=37'
    MatchText $verdict 'PROVED preserves event="score" field="products"'
    MatchText $verdict 'UNKNOWN business correctness'
    [void](Core @('init',$modelFile))
    $inspected = Core @('inspect','R1')
    [void](Core @('start','shop','R1'))
    $prefix = [guid]::NewGuid().ToString('N')
    $sku = "sku-$prefix"
    $order = "order-$prefix"
    $card = @{id=$sku;name='Tea first';price=9;category='tea'}
    Check ((Result (Step shop 1 create $card)) -ceq 'true') 'Create result'
    $card.name = 'Tea edited'
    $card.price = 13
    Check ((Result (Step shop 2 edit $card)) -ceq 'true') 'Edit result'
    $found = (Result (Step shop 3 find 'tea')) | ConvertFrom-Json -AsHashtable -NoEnumerate
    Check ($found.Count -eq 1 -and $found[0].id -ceq $sku -and $found[0].price -eq 13 -and $found[0].name -ceq 'Tea edited') 'Find returned wrong product'
    Pass 1 "Новая карточка $sku создана, отредактирована и найдена по категории с ценой 13."

    [void](Core @('start','bulk','R1'))
    $bulk = [Collections.Generic.List[object]]::new()
    $sum = 0
    foreach ($i in 1..$RecordCount) {
        $id = "$prefix/$i"
        $bulk.Add((EventRow create @{id=$id;name="item-$i";category='many';price=($i*3)}))
        $bulk.Add((EventRow receive (Item $id $i)))
        $sum += $i
    }
    $eventsPath = Join-Path $work 'bulk.json'
    WriteJson $eventsPath $bulk
    [void](Core @('batch','bulk',$eventsPath))
    $bulkState = (Core @('state','bulk')) | ConvertFrom-Json -AsHashtable
    Check ($bulkState.products.Count -eq $RecordCount) 'Expected a distinct record per ID'
    foreach ($i in 1..$RecordCount) {
        $product = $bulkState.products["$prefix/$i"]
        Check ($product.stock -eq $i -and $product.price -eq (3*$i)) "Wrong product $i"
    }
    Check ((Result (Step bulk ($RecordCount*2+1) total 0)) -ceq "$sum") 'Total over runtime collection'
    Pass 2 "После загрузки модели сгенерированы $RecordCount идентификаторов. Проверены каждый остаток и сумма $sum."

    [void](Result (Step shop 4 receive (Item $sku 7)))
    [void](Result (Step shop 5 issue (Item $sku 1)))
    $request = @{id=$order;lines=@((Item $sku 4),(Item $sku 3))}
    Check ((Result (Step shop 6 open $request)) -ceq '"pending"') 'Open order'
    $before = Core @('state','shop')
    $refusal = Step shop 7 fulfil $order
    MatchText $refusal 'status=error error=reject:no-stock'
    Check ((Core @('state','shop')) -ceq $before) 'Rejected order changed state'
    [void](Result (Step shop 8 receive (Item $sku 2)))
    Check ((Result (Step shop 9 fulfil $order)) -ceq '91') 'Wrong extended order price'
    MatchText (Step shop 10 fulfil $order) 'status=error error=reject:already-fulfilled'
    $orderState = (Core @('state','shop')) | ConvertFrom-Json -AsHashtable
    Check ($orderState.products[$sku].stock -eq 1 -and $orderState.orders[$order].status -ceq 'fulfilled') 'Wrong final inventory/order'
    $factor = 21 + ([int]::Parse($prefix.Substring(0,2),[Globalization.NumberStyles]::HexNumber))
    $numbers = @(-2,0,$factor,3)
    $expected = $factor*$factor+9
    Check ((Result (Step shop 11 score $numbers)) -ceq "$expected") 'Wrong positive square sum'
    Check ((Result (Step shop 12 available (Item 'absent-id' 1))) -ceq 'false') 'Unknown SKU should be unavailable'
    $demoDir = [IO.Path]::GetDirectoryName($modelFile)
    foreach ($example in @(@('inventory',8),@('orders',170),@('numbers',1010))) {
        $name = $example[0]
        [void](Core @('start',$name,'R1'))
        $lastOutput = Result (Core @('batch',$name,(Join-Path $demoDir "$name.json")))
        Check ($lastOutput -ceq "$($example[1])") "Wrong result for bundled $name example"
    }
    Check ((Result (Step numbers 3 magnitudes @(-17,0,6))) -ceq '[17,0,6]') 'Conditional vector transformation'
    $overflow = Step numbers 4 score @(3037000500)
    MatchText $overflow 'status=error error=overflow'
    Pass 3 "Две строки одного товара проверены совместно. Отказ сохранил заказ и запас. После поставки сумма 91, остаток 1. Для [-2,0,$factor,3] расчёт дал $expected."

    # This repeatable client supplies strategy proposals. The separate live AI run records authorship.
    [void](Core @('session','tests','acceptance-client','Refactor the positive-square sum'))
    $broker = [Diagnostics.Process]::Start((Info @($project,'ai-serve','tests')))
    $hello = $broker.StandardOutput.ReadLineAsync()
    Check ($hello.Wait(10000) -and $hello.Result -cmatch '^endpoint=(ad14-[0-9a-fA-F]{64})$') 'AI channel did not open'
    $endpoint = $hello.Result.Substring('endpoint='.Length)
    $view = AI 'GET'
    MatchText $view 'Analytics.score'
    MatchText $view 'positive-square-reduction'
    $signature = '{"params":[["y","Int"]],"returns":"Int"}'
    $newScore = '["fold",["map",["filter",["var","xs"],"x",["lt",["lit","Int",0],["var","x"]]],"x",["call","Analytics.square",["var","x"]]],"v","acc",["lit","Int",0],["add",["var","acc"],["var","v"]]]'
    [void](AI "DEFINE Analytics.square $signature")
    [void](AI 'BODY Analytics.square ["add",["var","y"],["var","y"]]')
    [void](AI "BODY Analytics.score $newScore")
    $counterexample = AI 'CHECK'
    MatchText $counterexample 'REJECTED'
    MatchText $counterexample 'positive-square-reduction'
    MatchText $counterexample '29'
    MatchText $counterexample '14'
    Pass 4 "Клиент AI Development Core добавил Analytics.square и включил вызов в Analytics.score через открытый сеанс. Исходная ревизия осталась доступна."
    Pass 5 "Контракт отверг сложение y+y. Контрпример [-3,0,2,5] дал 14 при требовании 29."

    [void](AI 'BODY Analytics.square ["mul",["var","y"],["var","y"]]')
    $checked = AI 'CHECK'
    MatchText $checked 'READY candidate=[a-f0-9]{64}'
    $hash = [regex]::Match($checked,'READY candidate=([a-f0-9]{64})').Groups[1].Value
    [void](Core @('admit','tests',$hash,'R2'))
    Check ((Core @('inspect','R1')) -ceq $inspected) 'Candidate changed R1'
    $r2 = (Core @('inspect','R2')) | ConvertFrom-Json -AsHashtable
    $r1 = $inspected | ConvertFrom-Json -AsHashtable
    Check ($r2.functions.Contains('Analytics.square') -and !$r1.functions.Contains('Analytics.square')) 'Wrong R2 strategy'
    Check ((JsonText $r2.contract) -ceq (JsonText $r1.contract)) 'Strategy changed the owner contract'
    [void](Core @('start','new','R2'))
    Check ((Result (Step new 1 score $numbers)) -ceq "$expected") 'Unexpected R2 result on fresh data'

    $invalid = Join-Path $work 'invalid.json'
    $model.functions['Analytics.score'].body = @('lit','Text','not a number')
    WriteJson $invalid $model
    $invalidType = Core @('verify',$invalid) 2
    MatchText $invalidType 'TYPES=FAIL'
    $model.Remove('events')
    WriteJson $invalid $model
    $invalidStructure = Core @('verify',$invalid) 2
    MatchText $invalidStructure 'STRUCTURE=FAIL'
    Pass 6 "Независимая Validation проверила исправление до допуска R2. Отдельно отклонены неверный тип результата и отсутствие каталога событий."

    $replayed = Core @('replay','shop')
    MatchText $replayed 'match run=shop revision=R1 steps=12'
    $bulkReplay = Core @('replay','bulk')
    MatchText $bulkReplay "match run=bulk revision=R1 steps=$($RecordCount*2+1)"
    [void](Core @('start','mirror','R1'))
    [void](Core @('batch','mirror',$eventsPath))
    Check ((Result (Step mirror ($RecordCount*2+1) total 0)) -ceq "$sum") 'Re-execution returned another total'
    Check ((Core @('state','bulk')) -ceq (Core @('state','mirror'))) 'Distinct runs disagree on canonical state'
    Pass 7 "Повтор воспроизвёл 12 событий, включая оба отказа и ответы. Два отдельных запуска одинаковой серии из $($RecordCount*2+1) событий дали побайтно одинаковое состояние."

    # Start, every step, state and replay above each ran in a fresh native process.
    $saved = Core @('state','shop')
    Check ($saved -ceq (Core @('state','shop'))) 'New process read a different snapshot'
    Check ((Result (Step shop 13 issue (Item $sku 1))) -ceq 'true') 'Continuation after restart'
    Check ((Result (Step shop 14 total 0)) -ceq '0') 'Restart lost the order or its inventory change'
    $continued = (Core @('state','shop')) | ConvertFrom-Json -AsHashtable
    Check ($continued.orders[$order].total -eq 91 -and $continued.products[$sku].stock -eq 0) 'Wrong restored model state'
    MatchText (Core @('replay','shop')) 'match run=shop revision=R1 steps=14'
    WriteJson $inputPath (Item $sku 5)
    $cmd = @($project,'step','shop','15','receive',$inputPath)
    $checkpoint = Core @('state','shop')
    [void](InvokeNative $cmd 81 'before')
    Check ((Core @('state','shop')) -ceq $checkpoint) 'Interrupted publish changed state'
    [void](InvokeNative $cmd 82 'after')
    Check ((Result (InvokeNative $cmd)) -ceq 'true') 'Retry after lost acknowledgement'
    $recovered = (Core @('state','shop')) | ConvertFrom-Json -AsHashtable
    Check ($recovered.products[$sku].stock -eq 5) 'Committed receive was lost or duplicated'
    MatchText (Core @('replay','shop')) 'match run=shop revision=R1 steps=15'
    Pass 8 "Новый процесс считал сохранённый заказ на 91 и остаток 1, выдал последнюю единицу. При остановке процесса до и после публикации повтор команды провёл поступление пяти единиц ровно один раз. В журнале 15 событий."

    $out = [IO.Directory]::CreateDirectory($EvidenceDirectory).FullName
    $lines = @(
        '# AURA V1.4 — результаты приёмки'
        ''
        "Фактический запуск в UTC $([DateTime]::UtcNow.ToString('u')). Система $([Environment]::OSVersion), $([Runtime.InteropServices.RuntimeInformation]::OSArchitecture). PowerShell $($PSVersionTable.PSVersion)."
        ''
        "SHA-256 ядра — $((Get-FileHash -Algorithm SHA256 -LiteralPath $exePath).Hash)."
        "SHA-256 приложения — $((Get-FileHash -Algorithm SHA256 -LiteralPath $modelFile).Hash)."
        ''
        '| Критерий | Итог | Наблюдение |'
        '| --- | --- | --- |'
    ) + $report.ToArray() + @(
        ''
        'Тест 4 проверяет возможности интерфейса программируемым клиентом. Для фактического сеанса ИИ сохранено отдельное свидетельство.'
        ''
        '## Вердикт исходной модели'
        ''
        '~~~text'
        $verdict
        '~~~'
        ''
        '## Первый расходящийся шаг кандидата'
        ''
        '~~~text'
        $counterexample
        '~~~'
        ''
        'Полный журнал коротких ответов и хеши больших выдач доступны в [протоколе испытаний](transcript.txt).'
    )
    if (($trace -join '') -match 'ad14-[0-9a-f]{64}') { throw 'Secret session endpoint in evidence' }
    [IO.File]::WriteAllLines((Join-Path $out 'results.md'),[string[]]$lines,$encoding)
    [IO.File]::WriteAllLines((Join-Path $out 'transcript.txt'),$trace,$encoding)
    $completed = $true
    Write-Host "8/8 PASS. $out"
} finally {
    if ($broker) {
        if (!$broker.HasExited) { $broker.Kill($true); [void]$broker.WaitForExit(5000) }
        $broker.Dispose()
    }
    if ($completed) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if ([IO.Path]::GetDirectoryName($resolved) -eq $tempParent -and [IO.Path]::GetFileName($resolved) -ceq $ticket -and $ticket -cmatch '^aura14-test-[a-f0-9]{32}$') {
            [IO.Directory]::Delete($resolved,$true)
        }
    } else {
        [IO.File]::WriteAllLines((Join-Path $work 'failed-transcript.txt'),$trace,$encoding)
        Write-Warning "Журнал неуспешного запуска: $work"
    }
}
