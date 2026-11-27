[CmdletBinding()]
param([string]$Exe = (Join-Path $PSScriptRoot '..\bin\aura.exe'))
$ErrorActionPreference='Stop'
$Exe=(Resolve-Path -LiteralPath $Exe).Path
$utf8=[Text.UTF8Encoding]::new($false)
# Use exact JSON text here so a host JSON converter cannot coerce lists, large
# integers or nominal record fields before they reach the AURA loader.
$base=@"
{
 "format":"AURA14","types":{"Cell":{"n":"Int","keep":"Text"}},"stateType":"Cell",
 "initial":{"n":1,"keep":"s"},
 "functions":{"sum":{"params":[["x","Int"],["d","Int"]],"returns":"Int","body":["add",["var","x"],["var","d"]]}},
 "events":{
   "add":{"input":"Int","result":"Int",
      "next":["with",["var","state"],"n",["call","sum",["get",["var","state"],"n"],["var","input"]]],
      "out":["add",["get",["var","state"],"n"],["var","input"]]},
   "abort":{"input":"Int","result":"Int",
      "next":["with",["var","state"],"n",["lit","Int",0]],
      "out":["require",["lit","Bool",false],"cancel",["lit","Int",0]]}
 },
 "contract":{"properties":[
    {"kind":"preserves","event":"add","field":"keep"}],
  "cases":[{"name":"cell","steps":[
    {"event":"add","input":1,"expect":2,"state":[{"path":["n"],"equals":2}]},
    {"event":"abort","input":3,"error":"reject:cancel"},
    {"event":"add","input":9223372036854775807,"error":"overflow"},
    {"event":"add","input":3,"expect":5}
  ]}]}
}
"@
function Changed([string]$old,[string]$replacement) {
    if ($base.IndexOf($old,[StringComparison]::Ordinal) -lt 0 -or
        $base.IndexOf($old,[StringComparison]::Ordinal) -ne $base.LastIndexOf($old,[StringComparison]::Ordinal)) {
        throw "Fixture fragment must occur exactly once: $old"
    }
    return $base.Replace($old,$replacement)
}
$temp=[IO.Path]::GetTempFileName()
$count=0
function Assert-Validation([string]$name,[string]$model,[int]$code,[string[]]$required) {
    [IO.File]::WriteAllText($temp,$model,$utf8)
    $actual=(& $Exe '-' verify $temp | Out-String)
    if ($LASTEXITCODE -ne $code) { throw "$name exit=$LASTEXITCODE expected=$code, $actual" }
    foreach ($part in $required) {
        if (!$actual.Contains($part)) { throw "$name missing [$part], $actual" }
    }
    $script:count++
    "PASS $name"
}
try {
    Assert-Validation 'static proof, unknown, exact overflow and atomic refusal' $base 0 @(
        'STRUCTURE=PASS','TYPES=PASS','PROVED preserves event="add" field="keep"',
        'UNKNOWN business correctness','SCENARIOS=PASS cases=1 steps=4')

    $body='"body":["add",["var","x"],["var","d"]]'
    $next='"next":["with",["var","state"],"n",["call","sum",["get",["var","state"],"n"],["var","input"]]]'
    $tree=$next.Substring(7)
    $branch='"next":["if",["lit","Bool",true],'+$tree+',["var","state"]]'
    Assert-Validation 'unrecognized preservation argument stays unknown' (Changed $next $branch) 2 @(
        'UNKNOWN preserves event="add" field="keep"','SCENARIOS=PASS','ADMISSION=BLOCKED')
    Assert-Validation 'unexecuted branch has incompatible type' (Changed $body '"body":["if",["lit","Bool",true],["var","x"],["lit","Text","x"]]') 2 @(
        'STRUCTURE=PASS','TYPES=FAIL','SCENARIOS=NOT-RUN')
    Assert-Validation 'unused declaration has unbound variable' (Changed '"functions":{' '"functions":{"unused":{"params":[],"returns":"Int","body":["var","state"]},') 2 @(
        'TYPES=FAIL unbound variable state','SCENARIOS=NOT-RUN')
    Assert-Validation 'fold body and accumulator disagree' (Changed $body '"body":["fold",["list","Int"],"i","a",["lit","Int",1],["lit","Bool",true]]') 2 @(
        'TYPES=FAIL fold accumulator','SCENARIOS=NOT-RUN')
    Assert-Validation 'fold binders must be distinct' (Changed $body '"body":["fold",["list","Int"],"i","i",["lit","Int",1],["var","i"]]') 2 @(
        'STRUCTURE=FAIL','TYPES=NOT-RUN')
    Assert-Validation 'unknown empty collection element type' (Changed '"types":{' '"types":{"Unused":{"items":"List:Missing"},') 2 @(
        'TYPES=FAIL unknown type','SCENARIOS=NOT-RUN')
    Assert-Validation 'recursive record through map' (Changed '"types":{' '"types":{"Unused":{"items":"Map:Unused"},') 2 @(
        'STRUCTURE=FAIL record schema cycle','SCENARIOS=NOT-RUN')
    Assert-Validation 'recursive component' (Changed $body '"body":["call","sum",["var","x"],["var","d"]]') 2 @(
        'STRUCTURE=FAIL function cycle','SCENARIOS=NOT-RUN')
    Assert-Validation 'call arity mismatch in unused branch' (Changed $body '"body":["if",["lit","Bool",true],["var","x"],["call","sum",["var","x"]]]') 2 @(
        'STRUCTURE=FAIL wrong arity','SCENARIOS=NOT-RUN')
    Assert-Validation 'unsupported opcode' (Changed $body '"body":["command","x"]') 2 @(
        'STRUCTURE=FAIL unknown operation','SCENARIOS=NOT-RUN')
    Assert-Validation 'malformed state literal' (Changed '"n":1,"keep":"s"' '"n":false,"keep":"s"') 2 @(
        'TYPES=FAIL initial','SCENARIOS=NOT-RUN')
    Assert-Validation 'incorrect owner oracle type' (Changed '"input":1,"expect":2' '"input":1,"expect":"two"') 2 @(
        'TYPES=FAIL','expected output','SCENARIOS=NOT-RUN')
    Assert-Validation 'contract has unknown event' (Changed '{"event":"add","input":3,"expect":5}' '{"event":"absent","input":3,"expect":5}') 2 @(
        'STRUCTURE=FAIL contract references unknown event','SCENARIOS=NOT-RUN')
    Assert-Validation 'owner supplied both error and output' (Changed '"error":"reject:cancel"' '"error":"reject:cancel","expect":0') 2 @(
        'STRUCTURE=FAIL unexpected field','SCENARIOS=NOT-RUN')
    Assert-Validation 'extra schema control field' (Changed '"format":"AURA14"' '"format":"AURA14","admitted":true') 2 @(
        'STRUCTURE=FAIL','SCENARIOS=NOT-RUN')
    Assert-Validation 'empty trace is not an acceptance contract' (Changed '"cases":[{"name":"cell"' '"cases":[{"name":"empty","steps":[]},{"name":"cell"') 2 @(
        'STRUCTURE=FAIL empty scenario','SCENARIOS=NOT-RUN')
    Assert-Validation 'wrong arithmetic produces finite counterexample' (Changed $body '"body":["sub",["var","x"],["var","d"]]') 2 @(
        'TYPES=PASS','SCENARIOS=FAIL','case="cell" step=1 event="add" input=1 expected=2 actual=0 state_path=["n"]')
    Assert-Validation 'incorrect final output points to exact step' (Changed '"input":3,"expect":5' '"input":3,"expect":7') 2 @(
        'SCENARIOS=FAIL case="cell" step=4 event="add" input=3 expected=7 actual=5')
    Assert-Validation 'expected error code must match exactly' (Changed '"error":"reject:cancel"' '"error":"reject:other"') 2 @(
        'SCENARIOS=FAIL','step=2','expected=error "reject:other" actual=error "reject:cancel"')
    Assert-Validation 'unexpected success fails a negative scenario' (Changed '"input":9223372036854775807,"error":"overflow"' '"input":2,"error":"overflow"') 2 @(
        'SCENARIOS=FAIL','expected=error "overflow" actual=4')
    Assert-Validation 'embedded NUL cannot shorten an application rejection code' (Changed '"cancel",["lit","Int",0]' '"cancel\u0000other",["lit","Int",0]') 2 @(
        'STRUCTURE=FAIL control character in diagnostic code','SCENARIOS=NOT-RUN')
    "Passed $count independent validation checks."
} finally {
    Remove-Item -LiteralPath $temp -ErrorAction SilentlyContinue
}
