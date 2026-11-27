# Regenerate the portable input tables. This script is a development tool.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Put-Count([System.IO.Stream]$stream, [int]$count) {
    foreach ($shift in 24, 16, 8, 0) {
        $stream.WriteByte([byte](($count -shr $shift) -band 255))
    }
}

function Put-Ids([System.IO.Stream]$stream, [int[]]$ids) {
    Put-Count $stream $ids.Length
    foreach ($id in $ids) { $stream.WriteByte([byte]$id) }
}

function New-Table([string]$name, [string]$magic, [int[]]$q, [int[]]$e, [int[]]$o,
                   [int[]]$initial, [string[]]$rows) {
    $stream = [System.IO.MemoryStream]::new()
    try {
        $tag = [System.Text.Encoding]::ASCII.GetBytes($magic)
        $stream.Write($tag, 0, $tag.Length)
        $stream.WriteByte(1)
        if ($magic -eq 'AURM') {
            Put-Ids $stream $q
            Put-Ids $stream $e
            Put-Ids $stream $o
            $stream.WriteByte([byte]$initial[0])
        } else {
            Put-Ids $stream $initial
        }
        Put-Count $stream $rows.Length
        foreach ($row in $rows) {
            foreach ($value in ($row -split ' ')) { $stream.WriteByte([byte]$value) }
        }
        [System.IO.File]::WriteAllBytes((Join-Path $root $name), $stream.ToArray())
    }
    finally { $stream.Dispose() }
}

# By position: previous stock, event (0=restock, 1/2=withdraw), count, new stock.
$warehouse = @(
    '0 0 1 1'
    '0 1 0 0'
    '0 2 0 0'
    '1 0 1 2'
    '1 1 1 0'
    '1 2 0 1'
    '2 0 0 2'
    '2 1 1 1'
    '2 2 2 0'
)
$ids = 0, 1, 2
New-Table 'warehouse-r1.aurm' 'AURM' $ids $ids $ids @(0) $warehouse
New-Table 'initial-two.aurm' 'AURM' $ids $ids $ids @(2) $warehouse
New-Table 'hole.aurm' 'AURM' $ids $ids $ids @(0) $warehouse[0..7]
$duplicate = @($warehouse[0]) + $warehouse[0..7]
New-Table 'duplicate.aurm' 'AURM' $ids $ids $ids @(0) $duplicate

# Contracts are specified by the owner's rules, independently of the strategy above.
$c1 = @()
$c2 = @()
foreach ($stock in $ids) {
    foreach ($event in $ids) {
        if ($event -eq 0) {
            $count = [int]($stock -lt 2)
            $row = "$stock $event $count $($stock + $count)"
            $c1 += $row
            $c2 += $row
        } else {
            $max = [Math]::Min($stock, $event)
            foreach ($count in 0..$max) {
                if ($stock -ge $event -and $count -ne $event) { continue }
                $row = "$stock $event $count $($stock - $count)"
                $c1 += $row
                if ($count -eq $max) { $c2 += $row }
            }
        }
    }
}
New-Table 'warehouse-c1.aurc' 'AURC' @() @() @() @(0) $c1
New-Table 'warehouse-c2.aurc' 'AURC' @() @() @() @(0) $c2
$toggle = '0 0 1 1', '1 0 0 0'
New-Table 'toggle.aurm' 'AURM' @(0,1) @(0) @(0,1) @(0) $toggle
New-Table 'toggle.aurc' 'AURC' @() @() @() @(0) $toggle
