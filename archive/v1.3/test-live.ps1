[CmdletBinding()]
param([string]$OutputDirectory=(Join-Path $PSScriptRoot 'evidence/live'))
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$exe=(Get-Item (Join-Path $PSScriptRoot 'bin/aura.exe')).FullName
$source=(Get-Item (Join-Path $PSScriptRoot 'evidence/live/project/project.aura')).FullName
$out=[IO.Directory]::CreateDirectory($OutputDirectory).FullName
$utf=[Text.UTF8Encoding]::new($false)
$prior=[Console]::OutputEncoding
[Console]::OutputEncoding=$utf
$tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$leaf='aura13-live-check-'+[guid]::NewGuid().ToString('N')
$copy=[IO.Directory]::CreateDirectory((Join-Path $tempRoot $leaf)).FullName
$copyImage=Join-Path $copy 'project.aura'
[IO.File]::Copy($source,$copyImage)
function Native([string[]]$words,[int]$expected=0){
    $lines=@(& $exe $copy @words)
    if($LASTEXITCODE -ne $expected){throw "Unexpected exit $LASTEXITCODE for $($words -join ' ')"}
    return (($lines -join [char]10).Replace([string][char]13,''))
}
function Must([bool]$ok,[string]$reason){if(!$ok){throw $reason}}
function Save([string]$file,[string]$value){[IO.File]::WriteAllText((Join-Path $out $file),$value.TrimEnd()+[char]10,$utf)}
function Has([string]$body,[string]$pattern){Must ($body -cmatch $pattern) "Missing $pattern"}
function Sha([string]$value){$d=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($d.ComputeHash($utf.GetBytes($value))).Replace('-','').ToLowerInvariant()}finally{$d.Dispose()}}
function EventBlocks([string]$s){return @([regex]::Split($s,'(?m)(?=^event=\d+ actor=)') | Select-Object -Skip 1)}
try{
    $before=(Get-FileHash -LiteralPath $copyImage).Hash
    $assembly=Native @('history','assemble')
    $change=Native @('history','improve')
    foreach($pattern in '(?m)^> NEW Orders ','(?m)^> NEW Warehouse ','(?m)^> WIRE ','(?m)^> RULE ','(?m)^> DEPS$','(?m)^> CHECK$','(?m)^> ADMIT [a-f0-9]{64} R1$'){Has $assembly $pattern}
    foreach($pattern in '(?m)^> GET$','(?m)^> COMPONENT ','(?m)^> IMPACT$','(?m)^> ADMIT [a-f0-9]{64} R2$'){Has $change $pattern}
    Must (!(Select-String -Quiet -LiteralPath (Join-Path $PSScriptRoot 'demo/catalogue.aura') -Pattern '^(S|WIRE) ')) 'Catalogue contained an implementation'
    $blocks=EventBlocks $change
    $negative=-1
    for($i=0;$i -lt $blocks.Count;$i++){
        if($blocks[$i] -match '(?m)^> CHECK$' -and $blocks[$i] -match '(?m)^VIOLATION contract=root\.'){ $negative=$i;break }
    }
    Must ($negative -gt 0) 'Missing compositional rejection'
    $badCheck=$blocks[$negative]
    $pendingHash=''
    for($i=$negative-1;$i -ge 0;$i--){
        if($blocks[$i] -cmatch '(?m)^draft=([a-f0-9]{64}) operation='){ $pendingHash=$Matches[1];break }
    }
    $badModel=''
    for($i=$negative+1;$i -lt $blocks.Count;$i++){
        if($blocks[$i] -match '(?m)^> (RULE|WIRE|NEW|MERGE) '){break}
        if($blocks[$i] -match '(?ms)^> GET\n.*?^draft:\n(AURA-APP 1\n.*)$'){
            $badModel=$Matches[1].TrimEnd()+[char]10;break
        }
    }
    Must ($badModel -ne '' -and (Sha $badModel) -ceq $pendingHash) 'Rejected snapshot differs from the logged draft'
    Save 'rejected.aura' $badModel
    $file=Join-Path $out 'rejected.aura'
    $wl=Native @('local-file',$file,'Warehouse')
    $ol=Native @('local-file',$file,'Orders')
    Has $wl '^PROVED';Has $ol '^PROVED'
    $bad=Native @('verify-file',$file) 2
    Must ($badCheck.Contains($bad)) 'Rechecked violation differs from the recorded verdict'
    $m=[regex]::Match($bad,'witness=(.*?) expected=')
    Must $m.Success 'Missing executable witness'
    $trace=($m.Groups[1].Value -split ' \| ') -join [char]10
    Save 'counterexample.trace' $trace
    $observed=Native @('run-file',$file,(Join-Path $out 'counterexample.trace'))
    $revision1=Native @('inspect','R1');$revision2=Native @('inspect','R2')
    function Version([string]$view,[string]$id){
        $m=[regex]::Match($view,"(?m)^component=$id version=([a-f0-9]{64}) ")
        Must $m.Success "Missing component $id";return $m.Groups[1].Value
    }
    Must ((Version $revision1 'Orders') -ceq (Version $revision2 'Orders')) 'Orders changed'
    Must ((Version $revision1 'Warehouse') -cne (Version $revision2 'Warehouse')) 'Warehouse did not change'
    $proof=Native @('validate','R2');Has $proof '^PROVED'
    Has (Native @('heads')) '^accepted=R2 active=R2$'
    $comparison=Native @('compare','R1','R2',(Join-Path $PSScriptRoot 'demo/compare.trace'))
    Has $comparison 'first-observation=1'
    $oldRun=Native @('replay','pinned');Has $oldRun 'revision=R1'
    $newRun=Native @('replay','updated');Has $newRun 'revision=R2'
    Must (((Get-FileHash $copyImage).Hash -ceq $before) -and ((Get-FileHash $source).Hash -ceq $before)) 'Verification modified the stored project'
    foreach($data in @($assembly,$change)) {Must ($data -notmatch 'ad13-[a-f0-9]{64}') 'Session credential in export'}
    Save 'assembly.txt' $assembly
    Save 'improvement.txt' $change
    Save 'verification.txt' (@($wl,$ol,$bad,$observed,$proof,$oldRun,$newRun,$comparison) -join ([char]10+[string][char]10))
    Write-Output "PASS 9: both live sessions, locally valid rejection, exact witness and independent acceptance verified; project=$before"
}finally{
    [Console]::OutputEncoding=$prior
    $path=[IO.Path]::GetFullPath($copy)
    if([IO.Path]::GetFileName($path) -eq $leaf -and [IO.Path]::GetDirectoryName($path).TrimEnd('\') -eq $tempRoot.TrimEnd('\') -and $leaf -match '^aura13-live-check-[a-f0-9]{32}$'){
        [IO.Directory]::Delete($path,$true)
    }
}
