# Generate finite tables from the agreed local policies. Does not call the engine.
[CmdletBinding()]
param([string]$Destination = $PSScriptRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$folder = [IO.Directory]::CreateDirectory($Destination).FullName
$utf8 = [Text.UTF8Encoding]::new($false)
$lines = [Collections.Generic.List[string]]::new()
foreach ($line in @(
    'AURA-APP 1', 'ROOT warehouse-orders-1',
    'ROLE warehouse Warehouse', 'ROLE orders Orders', 'ROLE stock stock',
    'RESOURCE stock Warehouse 0 2',
    'COMP Warehouse fresh stock', 'STATE Warehouse fresh', 'STATE Warehouse granted', 'STATE Warehouse denied',
    'INPUT Warehouse supply stock.supply2', 'INPUT Warehouse ask stock.request1',
    'OUTPUT Warehouse grant stock.issued1', 'OUTPUT Warehouse deny stock.refused',
    'COMP Orders new -', 'STATE Orders new', 'STATE Orders pending', 'STATE Orders done', 'STATE Orders failed',
    'INPUT Orders order order.create', 'INPUT Orders grant stock.issued1', 'INPUT Orders deny stock.refused',
    'OUTPUT Orders ask stock.request1',
    'WIRE Orders ask Warehouse ask', 'WIRE Warehouse grant Orders grant', 'WIRE Warehouse deny Orders deny',
    'IN supply Warehouse supply', 'IN order Orders order', 'SHOWSTATE order Orders', 'SHOWRESOURCE stock stock'
)) { $lines.Add($line) }

foreach ($state in 'fresh','granted','denied') {
    foreach ($n in 0..2) {
        # Opening a fresh supply accepts one, bounded by remaining capacity.
        $low = [Math]::Min(2,$n + 1)
        $high = [Math]::Min(2,$n + 2)
        $lines.Add("S Warehouse supply $state $n $state $low -")
        foreach ($m in $low..$high) { $lines.Add("C Warehouse supply $state $n $state $m -") }

        # The local warehouse contract grants discretion to refuse a fresh request.
        # Stock is decremented only on the first grant of this order key.
        if ($state -eq 'fresh') {
            $lines.Add("C Warehouse ask fresh $n denied $n deny")
            if ($n -gt 0) {
                $after = $n - 1
                $lines.Add("C Warehouse ask fresh $n granted $after grant")
                $lines.Add("S Warehouse ask fresh $n granted $after grant")
            } else {
                $lines.Add('S Warehouse ask fresh 0 denied 0 deny')
            }
        } else {
            $port = if ($state -eq 'granted') { 'grant' } else { 'deny' }
            $lines.Add("C Warehouse ask $state $n $state $n $port")
            $lines.Add("S Warehouse ask $state $n $state $n $port")
        }
    }
}
foreach ($state in 'new','pending','done','failed') {
    foreach ($inputPort in 'order','grant','deny') {
        $next = $state
        $send = '-'
        if ($state -eq 'new' -and $inputPort -eq 'order') { $next = 'pending'; $send = 'ask' }
        if ($state -eq 'pending' -and $inputPort -eq 'grant') { $next = 'done' }
        if ($state -eq 'pending' -and $inputPort -eq 'deny') { $next = 'failed' }
        $lines.Add("C Orders $inputPort $state 0 $next 0 $send")
        $lines.Add("S Orders $inputPort $state 0 $next 0 $send")
    }
}

function Save([string]$file,[string[]]$records) {
    [IO.File]::WriteAllText((Join-Path $folder $file),(($records -join [char]10) + [char]10),$utf8)
}
function ReplaceRow([string]$from,[string]$to) {
    if (!$lines.Contains($from)) { throw "Unknown fixture row: $from" }
    return @($lines | ForEach-Object {if ($_ -ceq $from) {$to} else {$_}})
}
Save 'warehouse-orders.aura' $lines.ToArray()
Save 'invalid-local.aura' (ReplaceRow 'S Orders order new 0 pending 0 ask' 'S Orders order new 0 done 0 -')
Save 'extra-observation.aura' (@($lines.ToArray()) + 'SHOWSTATE warehouse-status Warehouse')
Save 'invalid-wire.aura' (ReplaceRow 'WIRE Warehouse grant Orders grant' 'WIRE Warehouse grant Orders deny')
Save 'local-ok-root-fails.aura' (ReplaceRow 'S Warehouse ask fresh 1 granted 0 grant' 'S Warehouse ask fresh 1 denied 1 deny')
Save 'changed-supply.aura' (ReplaceRow 'S Warehouse supply fresh 0 fresh 1 -' 'S Warehouse supply fresh 0 fresh 2 -')
# Two extra peers are test instruments only. Their isolated branch has no wires
# to Warehouse or Orders. One observes the shared stock and feeds the other.
$extra = @(
    'COMP Reader idle stock', 'STATE Reader idle',
    'INPUT Reader sample sample.command', 'OUTPUT Reader seen sample.result',
    'COMP Downstream idle -', 'STATE Downstream idle', 'INPUT Downstream seen sample.result',
    'WIRE Reader seen Downstream seen', 'IN sample Reader sample',
    'S Downstream seen idle 0 idle 0 -', 'C Downstream seen idle 0 idle 0 -'
)
foreach ($n in 0..2) {
    $extra += "C Reader sample idle $n idle $n seen"
    $extra += "S Reader sample idle $n idle $n seen"
}
Save 'reader-graph.aura' (@($lines.ToArray()) + $extra)
Save 'changed-reader-graph.aura' (@(ReplaceRow 'S Warehouse supply fresh 0 fresh 1 -' 'S Warehouse supply fresh 0 fresh 2 -') + $extra)
$illegal = $extra | ForEach-Object { $_.Replace('Reader sample idle 1 idle 1 seen','Reader sample idle 1 idle 0 seen') }
Save 'conflicting-owner.aura' (@($lines.ToArray()) + $illegal)
Save 'forward.trace' @(
    'IN supply 0', 'IN order 0', 'IN order 1',
    'DELIVER Orders ask 0', 'DELIVER Orders ask 1',
    'DELIVER Warehouse deny 1', 'DELIVER Warehouse grant 0'
)
Save 'reverse.trace' @(
    'IN supply 0', 'IN order 0', 'IN order 1',
    'DELIVER Orders ask 1', 'DELIVER Orders ask 0',
    'DELIVER Warehouse deny 0', 'DELIVER Warehouse grant 1'
)
Save 'duplicate.trace' @(
    'IN supply 0', 'IN order 0', 'IN order 0', 'DELIVER Orders ask 0',
    'DELIVER Orders ask 0', 'DELIVER Warehouse grant 0', 'DELIVER Warehouse grant 0',
    'IN order 0'
)
Save 'compare.trace' @(
    'IN supply 0', 'IN order 0', 'IN order 1',
    'DELIVER Orders ask 0', 'DELIVER Orders ask 1', 'DELIVER Warehouse grant 0'
)
Save 'two-issued.trace' @(
    'IN supply 0', 'IN order 0', 'IN order 1',
    'DELIVER Orders ask 0', 'DELIVER Orders ask 1',
    'DELIVER Warehouse grant 0', 'DELIVER Warehouse grant 1'
)

# A second, independent finite observer contract checks only public stock.
# The owner gives its alphabet and allowed successor observations directly.
$observer = @($lines | Where-Object { $_ -cne 'SHOWSTATE order Orders' } |
    ForEach-Object { if ($_ -ceq 'ROOT warehouse-orders-1') {'ROOT observation-table-1'} else {$_} })
$oracle = [Collections.Generic.List[string]]::new()
$oracle.Add('ROOT-INITIAL stock=0')
foreach ($stock in 0..2) {
    foreach ($key in 0,1) {
        foreach ($n in ([Math]::Min(2,$stock+1))..([Math]::Min(2,$stock+2))) {
            $oracle.Add("ROOT-EDGE stock=$stock IN supply $key stock=$n")
        }
        $oracle.Add("ROOT-EDGE stock=$stock IN order $key stock=$stock")
        foreach ($port in 'grant','deny') {
            $oracle.Add("ROOT-EDGE stock=$stock DELIVER Warehouse $port $key stock=$stock")
        }
        foreach ($n in ([Math]::Max(0,$stock-1))..$stock) {
            $oracle.Add("ROOT-EDGE stock=$stock DELIVER Orders ask $key stock=$n")
        }
    }
}
Save 'observable-warehouse.aura' ($observer + $oracle.ToArray())
Save 'missing-service-edge.aura' ($observer + @($oracle | Where-Object { $_ -notlike 'ROOT-EDGE stock=0 IN supply 0 *' }))

# Small standalone data-only root example. Each Set raises the shared level to 1.
Save 'latch.aura' @(
    'AURA-APP 1', 'ROOT observation-table-1', 'RESOURCE level Latch 0 1',
    'COMP Latch ready level', 'STATE Latch ready', 'INPUT Latch set switch.set',
    'S Latch set ready 0 ready 1 -', 'S Latch set ready 1 ready 1 -',
    'C Latch set ready 0 ready 1 -', 'C Latch set ready 1 ready 1 -',
    'IN set Latch set', 'SHOWRESOURCE level level', 'ROOT-INITIAL level=0',
    'ROOT-EDGE level=0 IN set 0 level=1', 'ROOT-EDGE level=0 IN set 1 level=1',
    'ROOT-EDGE level=1 IN set 0 level=1', 'ROOT-EDGE level=1 IN set 1 level=1'
)
# Separate merge experiment. An already emitted durable ask may be reasserted by
# a duplicate order while pending; the same message identity remains enabled.
Save 'parallel-policy.aura' (@($lines.ToArray()) + 'C Orders order pending 0 pending 0 ask')
