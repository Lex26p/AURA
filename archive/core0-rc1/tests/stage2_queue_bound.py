"""Reproduce the reference-only worklist measurement for W8.10 unit #076."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from w1 import frontend
from w2 import flow, memory
from w2.typing_core import Types


def measure(source):
    receipt=json.loads((ROOT/'evidence/bootstrap/w8.10/semantic-queue-limit.json').read_bytes())
    data=source.read_bytes()
    hash_code=lambda blob: 'sha256:'+sha256(blob).hexdigest()
    if hash_code(data)!=receipt['sourceHash']:
        raise ValueError('source does not match the observed #076')
    control=receipt['stage0Control']
    for name,digest in control['implementationHashes'].items():
        if hash_code((ROOT/name).read_bytes())!=digest:
            raise ValueError(f'control implementation differs: {name}')
    front=frontend.load(source,revision=json.loads(data)['revisionID'],manifest_hash=receipt['sourceHash'])
    types=Types(front.model())
    key=tuple(control['functionID'])
    graph=flow.analyze(types.functions[key]['body'],types.contexts[key],budget=10_000_000)
    proof=memory.analyze(types,key,types.function(key),graph,budget=10_000_000)
    counts={'blocks':len(proof['blocks']),'distinctStates':len(proof['states']),
            'totalEnqueued':sum(len(v['in']) for v in proof['blocks'].values())}
    if any(control[k]!=value for k,value in counts.items()):
        raise ValueError(f'reference count mismatch: {counts}')
    print(json.dumps({'method':'W2 reference memory analysis only','source':receipt['sourceHash'],**counts,
                      'nativePerFunctionLimit':receipt['nativeQueue']['capacity']}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path,nargs='?',default=ROOT/'build/w8.10/source/unit-076.cj1')
    measure(p.parse_args().source)
