"""Compare the actual Core0 machine code for bpErrorTag before and after CFG outlining."""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from w4.isa import function_symbol


def read(path):
    return json.loads(path.read_bytes())


def sha(data):
    return 'sha256:'+hashlib.sha256(data).hexdigest()


def corpus(path):
    literals=read(ROOT/'native/backend/literals.json')
    forms={f['id']:f['err'] for f in read(ROOT/'catalog/results.json')['forms']}
    tags=sorted(set().union(*(e.keys() for e in forms.values())))
    unmatched='unknown type or tag for bpErrorTag machine test'
    assert unmatched not in literals and set(forms)|set(tags) <= set(literals)
    original={name:i for i,name in enumerate(literals,2)}
    strings=[*literals,unmatched]
    original[unmatched]=len(strings)+1
    names=list(dict.fromkeys([*forms,*tags,unmatched]))
    cloned={name:i for i,name in enumerate(names,len(strings)+2)}
    strings.extend(names)
    cases=[]
    for f,t in product([*forms,unmatched],[*tags,unmatched]):
        for f_handle,t_handle,prior in product((original,cloned),(original,cloned),(0,37)):
            result=forms.get(f,{}).get(t,0)
            cases.append((f_handle[f],t_handle[t],prior,result,prior if prior or result else 2))
    layout=read(ROOT/'native/stage2/profile.json')['domLayout']
    # Source jEqual saves its two comparison operands on these words of the backend arena.
    data=bytearray(struct.pack('<6I',layout['WORDS'],layout['HBASE'],layout['PBASE'],1_900_000,len(strings),len(cases)))
    for s in strings:
        raw=s.encode(); data.extend(struct.pack('<I',len(raw))); data.extend(raw)
    data.extend(b''.join(struct.pack('<5I',*case) for case in cases))
    path.write_bytes(data)
    return {'caseCount':len(cases),'forms':len(forms),'tags':len(tags),'missingFormAndTag':True,
            'inputHandleModes':['interned','distinct handle with identical UTF-8 bytes'],
            'priorFaults':[0,37],'fixtureHash':sha(data)}


def object_info(folder,row):
    obj=folder/'impl.o'
    if sha(obj.read_bytes())!=row['object'] or row!=read(folder/'receipt.json'):
        raise ValueError(f'unbound ET_REL {folder}')
    return row,obj


def compare_image(name, units, folder, fixture, count):
    exports=set(); aliases={}
    for row,obj in units:
        names=set(row['exports'])
        if not names.isdisjoint(exports) or row['project']!='nativeBackend':
            raise ValueError(f'duplicate or foreign definitions in {obj}')
        exports.update(names)
        for symbol in row['imports']:
            aliases[symbol]=(function_symbol(['nativeBackend','links',symbol]),
                             function_symbol(['nativeBackend','impl',symbol]))
    if not set(aliases)<=exports or 'bpErrorTag' not in exports:
        raise ValueError('incomplete native backend dependency closure')
    output=folder/name
    args=['/usr/bin/gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-no-pie','-Wl,-z,noexecstack,--no-undefined,--build-id=none',
          str(ROOT/'tests/stage2_cut_probe.c'),*(str(p) for _,p in units),
          *('-Wl,--defsym='+a+'='+b for a,b in sorted(aliases.values())),'-o',str(output)]
    subprocess.run(args,check=True,timeout=90)
    actual=subprocess.run([output,fixture],capture_output=True,timeout=90)
    if actual.returncode or len(actual.stdout)!=16*count:
        raise RuntimeError((name,actual.returncode,len(actual.stdout),actual.stderr.decode(errors='replace')))
    return {'testELF':sha(output.read_bytes()),'observationHash':sha(actual.stdout),'processExit':actual.returncode},actual.stdout


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-only',action='store_true')
    parser.add_argument('--stage1',type=Path,default=ROOT/'build/w8.10/stage1')
    parser.add_argument('--production',type=Path,default=ROOT/'build/w8.10/stage2')
    parser.add_argument('--scratch',type=Path,default=ROOT/'build/w8.10/qualification/bpErrorTag')
    parser.add_argument('--receipt',type=Path,default=ROOT/'evidence/bootstrap/w8.10/bpErrorTag-machine.json')
    a=parser.parse_args()
    a.scratch.mkdir(exist_ok=True,parents=True)
    fixture=a.scratch/'cases.bin'
    result=corpus(fixture)
    manifest=read(a.stage1/'aura-stage1.manifest.json')
    base=[object_info(a.stage1/'objects'/f"{r['unit']:03d}",r) for r in manifest['compilerUnits'] if r['component']=='backend']
    result['baseline'],observations=compare_image('baseline',base,a.scratch,fixture,result['caseCount'])
    if a.baseline_only:
        print(json.dumps(result,indent=2))
        return
    children={}
    for index in (77000,77002,77002000,77002001):
        folder=a.production/'objects'/str(index)
        proof=read(folder/'driver.json'); row=read(folder/'receipt.json'); process=read(folder/'process.json')
        if (proof['status']!='Accepted' or row['unit']!=index or process['returncode']!=0 or
                process['producer']['artifactHash']!=manifest['artifactHash'] or row['producerELF']!=manifest['artifactHash']):
            raise ValueError(f'unaccepted production object {index}')
        children[index]=object_info(folder,row)
    prefix={r['unit']:r for r,_ in base}
    candidate=[pair for pair in base if pair[0]['unit']!=76]+list(children.values())
    removed=set(prefix[76]['exports']); supplied={s for r,_ in children.values() for s in r['exports']}
    if not removed<=supplied or len(supplied-removed)!=1:
        raise ValueError('outlined package must preserve the five original entries and add exactly one suffix')
    result['outlined'],new=compare_image('outlined',candidate,a.scratch,fixture,result['caseCount'])
    if observations!=new:
        raise ValueError('native transcripts differ')
    result.update(format='AURA.Stage2.OutlinedMachineCases/1',status='Accepted',
        originalObject=prefix[76]['object'],physicalObjects={str(k):r['object'] for k,(r,_) in children.items()},
        stage1Producer=manifest['artifactHash'],physicalClosureChange='Four attested production objects replace only original #076 in an isolated comparison harness. No test object enters either compiler release.',
        unchangedBackendObjects=len(base)-1,returnAndArenaEqual=True,
        observations=['U32 return','FAULT','jEqual scratch operand 0','jEqual scratch operand 1'],
        arenaCheck='All arena pages read-only except the header and scalar jEqual scratch pages. Every other byte on both writable pages checked unchanged after each call.',
        harnessSource=sha((ROOT/'tests/stage2_cut_probe.c').read_bytes()),
        tableSource=sha((ROOT/'native/backend/literals.json').read_bytes()),
        expectedCatalog=sha((ROOT/'catalog/results.json').read_bytes()))
    a.receipt.write_text(json.dumps(result,indent=2)+'\n')
    print(result['status'],result['caseCount'],result['outlined']['observationHash'])


if __name__=='__main__':
    main()
