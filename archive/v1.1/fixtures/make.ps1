# Warehouse data writer for AURM 02; run with PowerShell.
[CmdletBinding()]
param([string]$OutputDirectory = $PSScriptRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$legacy = Join-Path $PSScriptRoot '../../v1/fixtures/warehouse-r1.aurm'
$base = [IO.File]::ReadAllBytes($legacy)
if ($base[4] -ne 1) { throw 'Expected an AURM 01 Warehouse input' }
$base[4] = 2
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$output = [IO.Path]::GetFullPath($OutputDirectory)
[void][IO.Directory]::CreateDirectory($output)
$keys = @(
    'warehouse.stock.empty', 'warehouse.stock.one', 'warehouse.stock.full',
    'warehouse.restock.one', 'warehouse.withdraw.one', 'warehouse.withdraw.two',
    'warehouse.processed.zero', 'warehouse.processed.one', 'warehouse.processed.two'
)
$meaning = @(
    'Склад пуст. Остаток — 0 единиц товара при вместимости 2 единицы.'
    'На складе 1 единица товара из 2 возможных.'
    'Склад заполнен. Остаток — 2 единицы товара.'
    'Поступление: принять на склад одну единицу товара при наличии места.'
    'Заявка на выдачу одной единицы товара со склада.'
    'Заявка на выдачу двух единиц товара со склада.'
    'Фактически принято или выдано 0 единиц товара по текущей операции.'
    'Фактически принята или выдана 1 единица товара по текущей операции.'
    'Фактически приняты или выданы 2 единицы товара по текущей операции.'
)

function PutBytes([IO.Stream]$stream,[byte[]]$data) {
    foreach ($shift in 24,16,8,0) { $stream.WriteByte([byte](($data.Length -shr $shift) -band 255)) }
    $stream.Write($data,0,$data.Length)
}
function WriteModel([string]$name,[string[]]$semanticKeys,[string[]]$descriptions) {
    $buffer = [IO.MemoryStream]::new()
    try {
        $buffer.Write($base,0,$base.Length)
        for ($i = 0; $i -lt $semanticKeys.Length; $i++) {
            PutBytes $buffer ($utf8.GetBytes($semanticKeys[$i]))
            PutBytes $buffer ($utf8.GetBytes($descriptions[$i]))
        }
        [IO.File]::WriteAllBytes((Join-Path $output "$name.aurm"), $buffer.ToArray())
    } finally { $buffer.Dispose() }
}

WriteModel 'warehouse' $keys $meaning
# Each variant changes exactly one field and keeps ALL numeric bytes of Q/E/O/S.
$cases = @(
    @{ name='changed-state'; index=1; text='На складе одна коробка из десяти единиц товара.' }
    @{ name='changed-input'; index=5; text='Заявка на списание двух единиц бракованного товара.' }
    @{ name='changed-result'; index=7; text='Одна единица товара зарезервирована до следующей операции.' }
)
foreach ($case in $cases) {
    $descriptions = [string[]]$meaning.Clone()
    $descriptions[$case.index] = $case.text
    WriteModel $case.name $keys $descriptions
}
