"""Compare independent native V1.8 acceptance reports byte for byte."""
import hashlib
import json
from pathlib import Path
import sys


def load(path):
    data=Path(path).read_bytes()
    obj=json.loads(data)
    canonical=(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n").encode()
    if data!=canonical or set(obj)!={"journal","operations","provider","replay","state"}:
        raise ValueError(f"expected a canonical V1.8 report: {path}")
    return data,obj


if __name__=="__main__":
    if len(sys.argv)!=3:
        sys.exit("usage: compare_platforms.py FIRST.json SECOND.json")
    left,first=load(sys.argv[1])
    right,second=load(sys.argv[2])
    if left!=right:
        different=[key for key in first if first[key]!=second[key]]
        sys.exit("different logical observations: "+", ".join(different))
    print(f"PASS native parity: {len(left)} equal bytes, sha256={hashlib.sha256(left).hexdigest()}")
    print(f"journal={len(first['journal'])} operations={len(first['operations'])} provider={first['provider']}")
    print(first["replay"])
