#Requires -Version 7.0
[CmdletBinding()]
param([string]$Exe=(Join-Path $PSScriptRoot '../bin/aura.exe'))
$ErrorActionPreference='Stop'
$exePath=(Get-Item -LiteralPath $Exe).FullName
$work=Join-Path ([IO.Path]::GetTempPath()) ('aura14-recovery-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$project=Join-Path $work 'project'
$utf8=[Text.UTF8Encoding]::new($false)
function InvokeCore([string[]]$Arguments,[int]$Code=0,[string]$Crash=''){
    $info=[Diagnostics.ProcessStartInfo]::new($exePath)
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    [void]$info.Environment.Remove('AURA_CRASH')
    if($Crash){$info.Environment['AURA_CRASH']=$Crash}
    foreach($arg in @($project)+$Arguments){$info.ArgumentList.Add($arg)}
    $child=[Diagnostics.Process]::Start($info)
    try{
        $out=$child.StandardOutput.ReadToEndAsync()
        $err=$child.StandardError.ReadToEndAsync()
        $child.WaitForExit()
        $result=$out.Result.Trim()
        if($child.ExitCode -ne $Code){throw "Expected exit $Code, got $($child.ExitCode) $result $($err.Result)"}
        return $result
    }finally{$child.Dispose()}
}
function Check([bool]$Condition,[string]$Reason){if(!$Condition){throw $Reason}}
try{
    $model=(Get-Item (Join-Path $PSScriptRoot '../demo/warehouse.json')).FullName
    $inputFile=Join-Path $work 'create.json'
    [IO.File]::WriteAllText($inputFile,'{"id":"new-8","name":"Resistor","category":"parts","price":24}',$utf8)
    [void](InvokeCore @('init',$model))
    [void](InvokeCore @('start','durable','R1'))
    $before=InvokeCore @('state','durable')
    $step=@('step','durable','1','create',$inputFile)
    [void](InvokeCore $step 81 'before')
    Check ((InvokeCore @('state','durable')) -ceq $before) 'A pending change leaked after interruption before publication.'
    Check ((InvokeCore @('replay','durable')) -match 'steps=0 ') 'Journal changed before publication.'
    [void](InvokeCore $step 82 'after')
    $after=InvokeCore @('state','durable')
    Check (($after|ConvertFrom-Json -AsHashtable).products['new-8'].price -eq 24) 'The published state was not recovered.'
    $receipt=InvokeCore $step
    Check ($receipt -match '^position=1 status=ok ') 'Missing receipt for retry.'
    Check ((InvokeCore @('state','durable')) -ceq $after) 'Retry changed state.'
    [IO.File]::WriteAllText($inputFile,'{"id":"different","name":"Resistor","category":"parts","price":42}',$utf8)
    [void](InvokeCore $step 1)
    [void](InvokeCore @('step','durable','3','create',$inputFile) 1)
    $final=InvokeCore @('replay','durable')
    Check ($final -match 'steps=1 ') 'Conflicting retry or position gap changed journal.'
    [void](InvokeCore @('batch','durable',(Join-Path $PSScriptRoot '../demo/numbers.json'),'2'))
    $once=InvokeCore @('replay','durable')
    [void](InvokeCore @('batch','durable',(Join-Path $PSScriptRoot '../demo/numbers.json'),'2'))
    Check ((InvokeCore @('replay','durable')) -ceq $once) 'Retry duplicated a batch.'
    "PASS process termination before publish (exit 81), recovered initial checkpoint and zero events"
    "PASS process termination after publish (exit 82), recovered new product and original receipt"
    "PASS conflicting input and position gap refused; $final"
    "PASS positioned batch retry; $once"
}finally{
    $root=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
    $resolved=[IO.Path]::GetFullPath($work)
    if([IO.Path]::GetDirectoryName($resolved) -eq $root -and [IO.Path]::GetFileName($resolved) -match '^aura14-recovery-[0-9a-f]{32}$'){
        [IO.Directory]::Delete($resolved,$true)
    }
}
