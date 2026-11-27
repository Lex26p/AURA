# Native channel acceptance. The producer here is a deterministic test client.
# A separate, recorded live AI session exercises the same public channel.
[CmdletBinding()]
param([string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
      [string]$OutputDirectory = (Join-Path $PSScriptRoot 'evidence/tests'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exe = (Get-Item -LiteralPath $Exe).FullName
$out = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$old = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../v1')).FullName
$semantic = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../v1.1')).FullName
$root = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$ticket = 'aura-development-' + [guid]::NewGuid().ToString('N')
$temp = [IO.Directory]::CreateDirectory((Join-Path $root $ticket)).FullName
$project = Join-Path $temp 'warehouse'
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$rows = [Collections.Generic.List[string]]::new()
$log = [Collections.Generic.List[string]]::new()
$servers = [Collections.Generic.List[Diagnostics.Process]]::new()
$success = $false
function ProcessInfo([string[]]$tokens, [string]$crashPoint='') {
    $si = [Diagnostics.ProcessStartInfo]::new($exe)
    $si.UseShellExecute = $false
    $si.CreateNoWindow = $true
    $si.RedirectStandardOutput = $true
    $si.RedirectStandardError = $true
    $si.StandardOutputEncoding = $utf8
    $si.StandardErrorEncoding = $utf8
    [void]$si.Environment.Remove('AURA_CRASH')
    if ($crashPoint) { $si.Environment['AURA_CRASH'] = $crashPoint }
    foreach ($token in $tokens) { $si.ArgumentList.Add($token) }
    return $si
}
function StopBroker($broker) {
    if (!$broker.Process.HasExited) {
        $broker.Process.Kill($true)
        if (!$broker.Process.WaitForExit(5000)) {throw 'Test broker did not stop'}
    }
}
function Broker([string]$dir,[string]$name,[string]$crashPoint='') {
    $si = ProcessInfo @($dir,'ai-serve',$name) $crashPoint
    $p = [Diagnostics.Process]::Start($si)
    $servers.Add($p)
    $read = $p.StandardOutput.ReadLineAsync()
    if (!$read.Wait(10000)) { throw "No ready handshake for session $name" }
    $line = $read.Result
    if (!$line -or $line -cnotmatch '^endpoint=(ad12-[a-f0-9]{64})$') { throw "Invalid startup handshake in session $name" }
    $capability = $Matches[1]
    $log.Add("owner ai-serve $name  endpoint=<redacted>  crash=$crashPoint")
    return @{ Process=$p; Endpoint=$capability }
}
function Native([string[]]$tokens,[int]$code=0) {
    $si = ProcessInfo $tokens
    $p = [Diagnostics.Process]::Start($si)
    try {
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        if (!$p.WaitForExit(20000)) {
            $p.Kill($true)
            throw 'Native request timed out'
        }
        $actual = $p.ExitCode
        $body = ($stdout.Result + $stderr.Result).TrimEnd()
        $display = [string[]]$tokens.Clone()
        if ($display[0] -ceq '--ai') { $display[1] = '<scoped-channel>' }
        $label = ($display -join ' ').Replace($temp,'<work>').Replace($semantic,'<v1.1>').Replace($old,'<v1>')
        $log.Add("$label  [exit=$actual]")
        $log.Add($body)
        if (($code -lt 0 -and $actual -eq 0) -or ($code -ge 0 -and $actual -ne $code)) {
            throw "Unexpected exit $actual (expected $code) for $label. $body"
        }
        return $body
    } finally { $p.Dispose() }
}
function Owner([string[]]$argsList,[int]$code=0) { return (Native (@($project) + $argsList) $code) }
function AI($broker,[string[]]$argsList,[int]$code=0) { return (Native (@('--ai',$broker.Endpoint) + $argsList) $code) }
function Has([string]$body,[string]$pattern) {
    if ($body -cnotmatch $pattern) { throw "Missing [$pattern] from [$body]" }
}
function Equal([string]$a,[string]$b,[string]$reason) {
    if ($a -cne $b) {throw $reason}
}
function Candidate([string]$verdict,[string]$status) {
    if ($verdict -cnotmatch ("(?m)^VERDICT status="+$status+" candidate=([A-Za-z0-9_-]+)\b")) {throw "Unexpected automatic verdict: $verdict"}
    return $Matches[1]
}
function Pass([string]$detail) {
    $rows.Add("| $($rows.Count+1) | PASS | $detail |")
    Write-Host "PASS $($rows.Count)"
}
try {
    $c1 = Join-Path $old 'fixtures/warehouse-c1.aurc'
    $c2 = Join-Path $old 'fixtures/warehouse-c2.aurc'
    $model = Join-Path $semantic 'fixtures/warehouse.aurm'
    [void](Owner @('init',$model,$c1))
    [void](Owner @('start','inflight','R1'))
    [void](Owner @('step','inflight','R1','1','0'))
    $baseBefore = Owner @('inspect','R1')
    foreach ($name in 'fill','other') { [void](Owner @('task',$name,'R1',$c2,'1','2')) }
    [void](Owner @('ai-open','alpha','fill','test-provider-a'))
    [void](Owner @('ai-open','beta','other','test-provider-b'))
    $a = Broker $project 'alpha'
    $b = Broker $project 'beta'
    $brief = AI $a @('GET')
    Has $brief '(?m)^TASK session=alpha task=fill base=R1 provider=test-provider-a'
    foreach ($section in '[B/S]','[base C]','[target C]','warehouse.stock.one','warehouse.withdraw.two','warehouse.processed.one','Склад пуст') {Has $brief ([regex]::Escape($section))}
    Has $brief '(?m)^scope q=1 event=2'
    if ($brief -cnotmatch '(?m)^boundary=([a-f0-9]{64})\b') {throw 'Missing boundary binding'}
    $bound = $Matches[1]
    $baseC = ($brief -split '\[base C\]')[1] -split '\[target C\]'
    Has $baseC[0] '(?m)^C 1 2 0 1'
    Has $baseC[1] '(?m)^C 1 2 1 0'
    Pass 'GET по каналу сессии передал полную базовую B/S/C, русские определения, узкую область правки и закреплённый владельцем C2.'

    foreach ($forbidden in 'ADMIT a R2','boundary-approve a b c d e','task fill R1 x 1 2','VALID true','SET-CONTRACT x','SET-BOUNDARY x','GET beta') {
        Has (AI $a @($forbidden)) '(?m)^ERROR '
    }
    $oldWire = @('PROPOSE','wrong',('f'*64),'1','2','0','1','1','0')
    Has (AI $a $oldWire) '(?m)^ERROR '
    Has (AI $a @('PROPOSE','wrongScope',$bound,'1','1','1','0','0','0')) '(?m)^ERROR '
    Equal (Owner @('head')) 'head=R1' 'Unauthorized request published a head'
    Pass 'Операции владельца, присвоение вердикта, выбор чужой задачи, неверный хеш B и запись вне области S получили отказ.'

    $wrong = @('PROPOSE','first',$bound,'1','2','0','1','2','0')
    $right = @('PROPOSE','second',$bound,'1','2','0','1','1','0')
    # Use separate copies of the same session image. Terminate the broker inside Store::save
    # while the PROPOSE request is in flight. The producer has sent the request but has no reply.
    foreach ($cut in @(@('before',81),@('after',82))) {
        $fork = [IO.Directory]::CreateDirectory((Join-Path $temp ("cut-" + $cut[0]))).FullName
        $forkImage = Join-Path $fork 'project.aura'
        Copy-Item -LiteralPath (Join-Path $project 'project.aura') -Destination $forkImage
        $hashBefore = (Get-FileHash -LiteralPath $forkImage).Hash
        $fault = Broker $fork 'alpha' $cut[0]
        [void](AI $fault $wrong -1)
        if (!$fault.Process.WaitForExit(5000) -or $fault.Process.ExitCode -ne $cut[1]) {
            throw "Expected the broker to die at $($cut[0])"
        }
        $hashAfter = (Get-FileHash -LiteralPath $forkImage).Hash
        if (($cut[0] -eq 'before') -ne ($hashBefore -ceq $hashAfter)) {throw 'Broken publication boundary'}
        $fresh = Broker $fork 'alpha'
        $state = AI $fresh @('STATUS')
        if ($cut[0] -eq 'before') {Has $state 'last-candidate=none\b'}
        $again = AI $fresh $wrong
        $id = Candidate $again 'invalid'
        if ($cut[0] -eq 'after') {Has $state ("last-candidate=" + [regex]::Escape($id) + '\b')}
        Equal (AI $fresh $wrong) $again 'Retry after lost reply generated another transition'
        Has (Native @($fork,'ai-replay','alpha')) 'replay=match'
        StopBroker $fresh
    }
    Pass 'Брокер принудительно завершился в ходе PROPOSE до публикации и сразу после неё. Клиент потерял ответ в обоих случаях. Восстановление различило две границы фиксации, повтор вернул единственного кандидата.'

    $badReply = AI $a $wrong
    $badId = Candidate $badReply 'invalid'
    Has $badReply 'witness=0,2'
    Has $badReply 'q=1 event=2 output=2 state=0'
    $c2hash = (Get-FileHash -LiteralPath $c2).Hash.ToLowerInvariant()
    Has $badReply "contract=$c2hash"
    [void](Owner @('ai-admit','alpha',$badId,'Unsafe') -1)
    Equal (Owner @('head')) 'head=R1' 'Failed candidate changed accepted revision'
    Pass 'Первое предложение автоматически создало кандидата. Независимый C2 вернул П → В2 и запретил принятие ошибочной выдачи.'

    StopBroker $a
    $a = Broker $project 'alpha'
    Equal (AI $a $wrong) $badReply 'Identical request did not recover the same response after broker restart'
    $conflict = @('PROPOSE','first',$bound,'1','2','0','1','1','0')
    Has (AI $a $conflict) '(?m)^ERROR '
    $checkedBad = AI $a @('CHECK',$badId)
    Equal (Candidate $checkedBad 'invalid') $badId 'Rechecking changed candidate identity'
    $goodReply = AI $a $right
    $goodId = Candidate $goodReply 'valid'
    Has $goodReply 'valid states=3 edges=9'
    if ($goodId -ceq $badId) {throw 'Two attempts overwrote the same candidate'}
    Has (AI $b @('CHECK',$goodId)) '(?m)^ERROR '
    $otherValid = AI $b @('PROPOSE','also',$bound,'1','2','0','1','1','0')
    $otherId = Candidate $otherValid 'valid'
    if ($otherId -ceq $goodId) {throw 'Candidates from two sessions shared an ID'}
    Has (AI $a @('CHECK',$otherId)) '(?m)^ERROR '
    [void](Owner @('ai-admit','beta',$goodId,'WrongOwnerSession') -1)
    [void](Owner @('admit',$goodId,'Bypass') -1)
    Equal (Owner @('head')) 'head=R1' 'Candidate accepted outside the controlled owner gate'
    Pass 'При перезапуске брокера повтор того же запроса вернул прежнего кандидата и ответ. Конфликт номера и доступ другой сессии отклонены. Исправление прошло все девять достижимых переходов.'

    $accepted = Owner @('ai-admit','alpha',$goodId,'R2')
    Has $accepted 'accepted revision=R2 parent=R1'
    [void](Owner @('ai-admit','beta',$otherId,'Stale') -1)
    Equal (Owner @('head')) 'head=R2' 'Stale decision changed current head'
    Equal (Owner @('inspect','R1')) $baseBefore 'Initial revision was mutated'
    Has (Owner @('replay','inflight')) 'match count=1 revision=R1'
    Has (Owner @('compare','R1','R2',(Join-Path $old 'fixtures/inputs.txt'))) 'differences=3 first=2 final=0,0'
    Pass 'Владелец принял R2 через ai-admit. Другой проверенный кандидат с устаревшей базой получил отказ. R1 и её прогон сохранились, наблюдения изменились на трёх позициях.'

    $history = Owner @('ai-history','alpha')
    foreach ($value in ('actor=owner','provider=test-provider-a','actor=provider','first','second','witness=0,2','R2',$badId,$goodId)) {
        Has $history ([regex]::Escape($value))
    }
    if ($history.Contains($a.Endpoint) -or $history.Contains($b.Endpoint)) {throw 'A pipe capability leaked to history'}
    $imageFile = Join-Path $project 'project.aura'
    $hash = (Get-FileHash -LiteralPath $imageFile).Hash
    Has (Owner @('ai-replay','alpha')) 'replay=match'
    Equal (Get-FileHash -LiteralPath $imageFile).Hash $hash 'Session replay mutated the project image'
    Pass 'История сохранила участников, запросы, отрицательный и положительный вердикты и опубликованную R2. ai-replay воспроизвёл историю без изменения SHA-256 проекта.'
    foreach ($prior in $old,$semantic) {
        $legacyExe = Join-Path $prior 'bin/aura.exe'
        $priorExe = $exe
        try { $exe = $legacyExe; [void](Owner @('head') -1) } finally { $exe = $priorExe }
    }
    Equal (Get-FileHash -LiteralPath $imageFile).Hash $hash 'Prior reader modified an image containing AI history'
    Pass 'Оба прежних ядра отклонили образ с историей сессий и сохранили его байты.'

    $logPath = Join-Path $out 'transcript.txt'
    [IO.File]::WriteAllLines($logPath,$log,$utf8)
    $report = @(
        '# Испытания канала AI Development Core'
        ''
        "Дата UTC — $([DateTime]::UtcNow.ToString('u')). SHA-256 нативного ядра — $((Get-FileHash -LiteralPath $exe).Hash)."
        ''
        'Клиент этого сценария подаёт детерминированные запросы через реальный локальный канал. Полный сеанс реального ИИ проводится отдельно.'
        ''
        '| № | Итог | Наблюдение |'
        '| --- | --- | --- |'
    ) + $rows.ToArray() + @('','В [протоколе](transcript.txt) сохранены запросы, ответы и коды завершения. Сессионные секреты скрыты.')
    [IO.File]::WriteAllLines((Join-Path $out 'results.md'),$report,$utf8)
    $success = $true
    Write-Output "$($rows.Count)/$($rows.Count) native channel checks passed"
} finally {
    foreach ($proc in $servers) {
        if (!$proc.HasExited) { $proc.Kill($true); [void]$proc.WaitForExit(5000) }
        $proc.Dispose()
    }
    if ($success) {
        $resolved = [IO.Path]::GetFullPath($temp)
        if ($ticket -match '^aura-development-[a-f0-9]{32}$' -and [IO.Path]::GetFileName($resolved) -ceq $ticket -and
            [IO.Path]::GetDirectoryName($resolved).TrimEnd('\','/') -eq $root.TrimEnd('\','/')) {
            [IO.Directory]::Delete($resolved,$true)
        }
    } else {
        [IO.File]::WriteAllLines((Join-Path $temp 'failed-transcript.txt'),$log,$utf8)
        Write-Warning "Diagnostic project retained at $temp"
    }
}
