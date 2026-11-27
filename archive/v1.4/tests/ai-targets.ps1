#Requires -Version 7.0
[CmdletBinding()]
param([string]$Exe = (Join-Path $PSScriptRoot '..\bin\aura.exe'))
$ErrorActionPreference='Stop'
$exePath=(Resolve-Path -LiteralPath $Exe).Path
$tempBase=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
$ticket='aura14-targets-'+[guid]::NewGuid().ToString('N')
$work=[IO.Directory]::CreateDirectory((Join-Path $tempBase $ticket)).FullName
$project=Join-Path $work 'project'
$encoding=[Text.UTF8Encoding]::new($false,$true)
$broker=$null

function Start-Native([string[]]$words) {
    $info=[Diagnostics.ProcessStartInfo]::new($exePath)
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $info.StandardOutputEncoding=$encoding
    $info.StandardErrorEncoding=$encoding
    [void]$info.Environment.Remove('AURA_CRASH')
    foreach($word in $words) { $info.ArgumentList.Add($word) }
    return [Diagnostics.Process]::Start($info)
}
function Invoke-Native([string[]]$words) {
    $p=Start-Native $words
    try {
        $stdout=$p.StandardOutput.ReadToEndAsync()
        $stderr=$p.StandardError.ReadToEndAsync()
        if (!$p.WaitForExit(30000)) { $p.Kill($true); throw 'test process timed out' }
        if ($p.ExitCode -ne 0) { throw "native error $($p.ExitCode): $($stderr.Result)" }
        return $stdout.Result.TrimEnd()
    } finally { $p.Dispose() }
}
function AI([string]$s) { Invoke-Native @('--ai',$endpoint,$s) }
function Has([string]$s,[string]$part) {
    if (!$s.Contains($part)) { throw "Expected [$part] in [$s]" }
}
try {
    # The wire stays printable ASCII. These names include spaces, a quoted word,
    # a backslash, Cyrillic, a supplementary character and a key over 64 bytes.
    $event='"Stock \uD83D\uDCE6 \"now\"\\sum"'
    $fn='"\u0421\u0447\u0451\u0442 '+('x'*70)+' / \"n\"\\end"'
    $model='{"format":"AURA14","types":{},"stateType":"Int","initial":0,"functions":{},'+
        '"events":{'+$event+':{"input":"Int","result":"Int"}},'+
        '"contract":{"properties":[],"cases":[{"name":"unicode-key","steps":[{"event":'+
        $event+',"input":7,"expect":14}]}]}}'
    $modelFile=Join-Path $work 'model.json'
    [IO.File]::WriteAllText($modelFile,$model,$encoding)
    [void](Invoke-Native @($project,'init-empty',$modelFile))
    [void](Invoke-Native @($project,'session','s','test-adapter','Edit named nodes'))
    $broker=Start-Native @($project,'ai-serve','s')
    $line=$broker.StandardOutput.ReadLineAsync()
    if (!$line.Wait(10000) -or $line.Result -cnotmatch '^endpoint=(ad14-[a-f0-9]{64})$') {
        throw 'Broker did not publish endpoint'
    }
    $endpoint=$Matches[1]
    Has (AI ('DEFINE '+$fn+' {"params":[["z","Int"]],"returns":"Int"}')) 'status=DRAFT'
    Has (AI ('BODY '+$fn+' ["add",["var","z"],["var","z"]]')) 'status=DRAFT'
    Has (AI ('NEXT '+$event+' ["var","state"]')) 'status=DRAFT'
    Has (AI ('OUT '+$event+' ["call",'+$fn+',["var","input"]]')) 'status=DRAFT'
    $check=AI 'CHECK'
    Has $check 'SCENARIOS=PASS cases=1 steps=1'
    if ($check -cnotmatch 'READY candidate=([0-9a-f]{64})') { throw "Expected verified candidate: $check" }
    $hash=$Matches[1]
    Has (AI 'BODY "\uD800" ["lit","Int",0]') 'DENIED'
    Has (AI ('BODY '+$fn+'["lit","Int",0]')) 'DENIED'
    Has (AI 'STATUS') "status=READY candidate=$hash"
    [void](Invoke-Native @($project,'admit','s',$hash,'R1'))
    $accepted=(Invoke-Native @($project,'inspect','R1')) | ConvertFrom-Json -AsHashtable
    $eventName=$event | ConvertFrom-Json
    $fnName=$fn | ConvertFrom-Json
    if (!$accepted.functions.Contains($fnName) -or !$accepted.events.Contains($eventName)) {
        throw 'Accepted revision lacks the exact supplied model keys'
    }
    'PASS named-pipe DEFINE/BODY/NEXT/OUT with Unicode, spaces, quotation marks, backslash and long key'
    'PASS two malformed addresses leave the verified candidate unchanged'
    'PASS owner admission preserves exact event and function names'
} finally {
    if ($broker) {
        if (!$broker.HasExited) { $broker.Kill($true); [void]$broker.WaitForExit(5000) }
        $broker.Dispose()
    }
    $resolved=(Resolve-Path -LiteralPath $work).Path
    if ([IO.Path]::GetDirectoryName($resolved) -ceq $tempBase -and
        [IO.Path]::GetFileName($resolved) -ceq $ticket -and $ticket -cmatch '^aura14-targets-[a-f0-9]{32}$') {
        [IO.Directory]::Delete($resolved,$true)
    }
}
