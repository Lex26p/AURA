#Requires -Version 7.4
[CmdletBinding()]
param(
    [string]$Exe = (Join-Path $PSScriptRoot 'bin/aura.exe'),
    [string]$Archive = (Join-Path $PSScriptRoot 'evidence/live/project/project.aura')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exePath = (Get-Item -LiteralPath $Exe).FullName
$image = (Get-Item -LiteralPath $Archive).FullName
$originalHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $image).Hash
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
$ticket = 'aura14-live-proof-' + [guid]::NewGuid().ToString('N')
$work = [IO.Directory]::CreateDirectory((Join-Path $tempRoot $ticket)).FullName
$project = [IO.Directory]::CreateDirectory((Join-Path $work 'project')).FullName
$demo = Join-Path $PSScriptRoot 'demo'
$inputFile = Join-Path $demo 'new-values.json'
$finished = $false

function Assert([bool]$condition,[string]$reason) {
    if (!$condition) { throw $reason }
}
function Kernel([string[]]$command, [int]$expectedCode = 0) {
    $info = [Diagnostics.ProcessStartInfo]::new($exePath)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = $utf8
    $info.StandardErrorEncoding = $utf8
    [void]$info.Environment.Remove('AURA_CRASH')
    $info.ArgumentList.Add($project)
    foreach ($word in $command) { $info.ArgumentList.Add($word) }
    $p = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        if (!$p.WaitForExit(90000)) { $p.Kill($true); throw "Timeout: $command" }
        Assert ($p.ExitCode -eq $expectedCode) "Kernel failed: $command. $($stderr.Result) $($stdout.Result)"
        return $stdout.Result.TrimEnd()
    } finally { $p.Dispose() }
}
function ParseJson([string]$json) { return (ConvertFrom-Json -AsHashtable -NoEnumerate -InputObject $json) }
function Same($left,$right) {
    $a = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -Compress -Depth 100 -InputObject $left))
    $b = [Text.Json.Nodes.JsonNode]::Parse((ConvertTo-Json -Compress -Depth 100 -InputObject $right))
    return [Text.Json.Nodes.JsonNode]::DeepEquals($a,$b)
}
function Sha([string]$wire) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes($wire))).ToLowerInvariant()
}
function ReadSessionHistory([string]$session) {
    foreach ($line in ((Kernel @('history',$session)) -split '\r?\n')) {
        if ($line) { ParseJson $line }
    }
}
function VerifyHistory([object[]]$history,[string]$revision,[string]$wire,[string]$base,$contract) {
    Assert ($history[0].action -ceq 'OPEN' -and $history[0].actor -ceq 'owner') "Missing owner OPEN: $revision"
    $opened = ParseJson $history[0].result
    Assert ($opened.base -ceq $base -and $opened.provider -cne 'owner') "Wrong base/author: $revision"
    Assert (Same $opened.contract $contract) "Wrong owner contract in OPEN: $revision"
    $added = $false
    $rejected = $false
    $editedAfterReject = $false
    $approved = ''
    $admitted = $false
    $counter = ''
    foreach ($row in $history) {
        if ($row.action -cmatch '^(BODY|NEXT|OUT|DEFINE) ') {
            Assert ($row.actor -ceq $opened.provider) "Unexpected proposer in $revision"
            if ($row.result -cmatch '^draft=[0-9a-f]{64} status=') {
                $added = $true
                $approved = ''
                if ($rejected) { $editedAfterReject = $true }
            }
        } elseif ($row.action -ceq 'CHECK') {
            Assert ($row.actor -ceq $opened.provider) "Unexpected CHECK actor in $revision"
            if (($row.result -cmatch '(?m)^SCENARIOS=FAIL (.+)$') -and $row.result.EndsWith('REJECTED')) {
                $counter = ($Matches[1]).TrimEnd()
                $rejected = $true
            }
            if ($row.result -cmatch '(?m)^READY candidate=([0-9a-f]{64})$') {
                $approved = $Matches[1]
                Assert ($row.result.Contains('SCENARIOS=PASS') -and $row.result.Contains('TYPES=PASS')) "CHECK did not validate $revision"
            }
        } elseif ($row.action -cmatch '^ADMIT ([0-9a-f]{64})$') {
            $admittedHash = $Matches[1]
            Assert ($row.actor -ceq 'owner' -and $row.result -ceq $revision -and $admittedHash -ceq $approved) "ADMIT mismatch: $revision"
            $tuple = @('AURA14',$base,$opened.basehash,$wire)
            $candidate = Sha (ConvertTo-Json -InputObject $tuple -Depth 100 -Compress)
            Assert ($candidate -ceq $admittedHash) "Published model differs from checked content: $revision"
            $admitted = $true
            Write-Host "$revision owner ADMIT $admittedHash; provider=$($opened.provider)"
        }
    }
    Assert ($added -and $admitted) "Missing strategy edits or admission: $revision"
    if ($revision -ceq 'R2') {
        Assert ($rejected -and $editedAfterReject -and $counter.Contains('event="score"')) 'Missing counterexample and correction'
        Write-Host "Rejected improve candidate: $counter"
    }
    return $opened
}
function FirstView([object[]]$history) {
    $get = @($history | Where-Object action -CEQ 'GET')
    Assert ($get.Count -gt 0) 'Missing AI model context'
    Assert ($get[0].result -cmatch '(?m)^model=(.+)$') 'GET did not return a model'
    return $Matches[1].TrimEnd()
}
function ConfirmRejection([object[]]$history) {
    $draft = ParseJson (FirstView $history)
    foreach ($row in $history) {
        if ($row.action -cmatch '^(DEFINE|BODY|NEXT|OUT) ([^ ]+) (.*)$' -and $row.result.StartsWith('draft=')) {
            $verb,$id,$json = $Matches[1],$Matches[2],$Matches[3]
            $value = ParseJson $json
            switch -CaseSensitive ($verb) {
                DEFINE { if (!$draft.functions.Contains($id)) { $draft.functions[$id] = $value } }
                BODY   { $draft.functions[$id]['body'] = $value }
                NEXT   { $draft.events[$id]['next'] = $value }
                OUT    { $draft.events[$id]['out'] = $value }
            }
        }
        if ($row.action -ceq 'CHECK' -and $row.result -cmatch '(?m)^SCENARIOS=FAIL (.+)$') {
            $failure = $Matches[0].TrimEnd()
            $modelPath = Join-Path $work 'rejected.json'
            [IO.File]::WriteAllText($modelPath,(ConvertTo-Json -Compress -Depth 100 -InputObject $draft),$utf8)
            $actual = Kernel @('verify',$modelPath) 2
            Assert ($actual.Contains($failure)) 'Independent verifier could not reproduce the original counterexample'
            Write-Host 'Independent verification reproduced the rejected candidate and counterexample.'
            return
        }
    }
    throw 'Missing failed scenario for independent replay'
}
function Boundary($model) {
    $events = [ordered]@{}
    foreach ($k in $model.events.Keys) {
        $events[$k] = @{input=$model.events[$k].input;result=$model.events[$k].result}
    }
    return @{format=$model.format;types=$model.types;stateType=$model.stateType;initial=$model.initial;events=$events}
}

try {
    [IO.File]::Copy($image,(Join-Path $project 'project.aura'))
    $template = ParseJson (Get-Content -Encoding UTF8 -LiteralPath (Join-Path $demo 'analytics-template.json') -Raw)
    $c2 = ParseJson (Get-Content -Encoding UTF8 -LiteralPath (Join-Path $demo 'analytics-c2.json') -Raw)
    $sample = ParseJson (Get-Content -Encoding UTF8 -LiteralPath $inputFile -Raw)
    Assert (Same $sample @(-74,0,13,21,13)) 'Unexpected independent input'
    Assert ($template.functions.Count -eq 0 -and $template.initial.processed -eq 0) 'Initial template already populated'
    foreach ($eventSpec in $template.events.Values) {
        Assert (!$eventSpec.Contains('next') -and !$eventSpec.Contains('out')) 'Template contains an executable event body'
    }
    $assembly = @(ReadSessionHistory 'assembly')
    $improve = @(ReadSessionHistory 'improve')
    $r1 = Kernel @('inspect','R1')
    $r2 = Kernel @('inspect','R2')
    $one = ParseJson $r1
    $two = ParseJson $r2
    $empty = FirstView $assembly
    Assert (Same (ParseJson $empty) $template) 'AI first GET differs from owner template'
    $a = VerifyHistory $assembly R1 $r1 '-' $template.contract
    Assert ($a.basehash -ceq (Sha $empty)) 'Assembly base differs from empty template'
    $b = VerifyHistory $improve R2 $r2 R1 $c2
    ConfirmRejection $improve
    Assert ($b.basehash -ceq (Sha $r1)) 'Improvement based on different R1 content'
    $view = ParseJson (FirstView $improve)
    Assert ((Same $view.functions $one.functions) -and (Same $view.events $one.events) -and (Same $view.contract $c2)) 'Incorrect base strategy or owner contract in improve GET'
    Assert ((Same (Boundary $one) (Boundary $template)) -and (Same (Boundary $two) (Boundary $template))) 'Changed B or initial data'
    Assert ((Same $one.contract $template.contract) -and (Same $two.contract $c2)) 'Published contracts differ from owner data'
    Assert (!(Same $one.functions $two.functions) -or !(Same $one.events $two.events)) 'R2 lacks a change to S'

    foreach ($spec in @(@('R1',$r1,779),@('R2',$r2,826))) {
        $rev,$wire,$expected = $spec
        $modelPath = Join-Path $work "$rev.json"
        [IO.File]::WriteAllText($modelPath,$wire,$utf8)
        $assessment = Kernel @('verify',$modelPath)
        Assert ($assessment.Contains('STRUCTURE=PASS') -and $assessment.Contains('TYPES=PASS') -and $assessment.Contains('SCENARIOS=PASS')) "Model recheck failed: $rev"
        $run = 'proof-' + [guid]::NewGuid().ToString('N')
        [void](Kernel @('start',$run,$rev))
        Assert ((ParseJson (Kernel @('state',$run))).processed -eq 0) "Wrong initial state: $rev"
        $response = Kernel @('step',$run,'1','score',$inputFile)
        Assert ($response -cmatch "^position=1 status=ok output=$expected state-sha256=[0-9a-f]{64}$") "Unexpected result: $response"
        Assert ((ParseJson (Kernel @('state',$run))).processed -eq 1) "Wrong final state: $rev"
        $replay = Kernel @('replay',$run)
        Assert ($replay -cmatch "^match run=$run revision=$rev steps=1 ") "Replay not confirmed: $replay"
        Write-Host "$rev output=$expected processed=1, replay match"
    }
    Assert ((Kernel @('inspect','R1')) -ceq $r1) 'R1 bytes changed'
    Assert ((Get-FileHash -Algorithm SHA256 -LiteralPath $image).Hash -ceq $originalHash) 'Source archive changed'
    $finished = $true
    Write-Host "PASS. Архив живого сеанса SHA-256 $originalHash"
} finally {
    if ($finished) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if ([IO.Path]::GetDirectoryName($resolved) -eq $tempRoot -and [IO.Path]::GetFileName($resolved) -ceq $ticket -and $ticket -cmatch '^aura14-live-proof-[0-9a-f]{32}$') {
            [IO.Directory]::Delete($resolved,$true)
        }
    } else { Write-Warning "Диагностическая копия сохранена в $work" }
}
