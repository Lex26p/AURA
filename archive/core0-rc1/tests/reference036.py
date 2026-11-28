"""Scenarios D, E, I. Python 3.10+, Node.js; no external packages."""
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DOMAIN = b"AURA.test036.CJ1\0"
MAX = 2**32 - 1
OLD = {"readU8": "ref.read.u8", "checkedMul8": "u8.mul.checked",
       "checkedSub8": "u8.sub.checked"}

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def integer(token):
    require(re.fullmatch(r"0|[1-9][0-9]{0,9}", token), "IntegerSpelling")
    value = int(token)
    require(value <= MAX, "IntegerRange")
    return value

def bad_number(_):
    raise ValueError("NumberKind")

def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "DuplicateKey")
        obj[key] = value
    return obj

def validate_value(v):
    if isinstance(v, dict):
        for key, item in v.items():
            require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", key), "SchemaKey")
            validate_value(item)
    elif isinstance(v, list):
        for item in v:
            validate_value(item)
    elif isinstance(v, str):
        require(all(not 0xd800 <= ord(c) <= 0xdfff for c in v), "Surrogate")
    elif type(v) is int:
        require(0 <= v <= MAX, "IntegerRange")
    else:
        require(v is None or type(v) is bool, "ValueKind")

def decode(data):
    v = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                   parse_int=integer, parse_float=bad_number, parse_constant=bad_number)
    validate_value(v)
    return v

def normalize(m):
    obj = copy.deepcopy(m)
    # Only the module membership relation in this fixture is unordered.
    if "defs" in obj:
        ids = [d["id"] for d in obj["defs"]]
        require(len(set(ids)) == len(ids), "DuplicateID")
        obj["defs"].sort(key=lambda d: d["id"])
    return obj

def encode(m):
    validate_value(m)
    return json.dumps(normalize(m), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")

def legacy():
    return {"schema":1, "module":"m", "defs":[
        {"id":"f", "kind":"fn", "args":[["p","RefU8","r"]],
         "contract":{"effects":[["Read","r"]],"result":["U8","Underflow","Overflow"]},
         "ops":[{"id":"a","old":"readU8","in":["p"]},
                {"id":"b","old":"checkedMul8","in":["a",{"u8":2}]},
                {"id":"c","old":"checkedSub8","in":["b",{"u8":1}]}],"returns":"c"},
        {"id":"k","kind":"consts","values":[{"f32bits":"80000000"},
         {"f64bits":"7ff8000000000042"},{"u128":str(2**128-1)},{"i64":"-9"}],
         "text":'é/e\u0301/🟢\x01\n\t"\\'}]}

def migrate(old):
    require(old["schema"] == 1, "UnsupportedSchema")
    new = copy.deepcopy(old)
    for d in new["defs"]:
        if d["kind"] == "fn":
            for op in d["ops"]:
                name = op.pop("old")
                require(name in OLD, "UnknownRequiredOp")
                op["sem"] = [OLD[name], 1]
    new["schema"] = 2
    return new

def validate_new(m):
    require(m["schema"] == 2, "UnsupportedSchema")
    defs = {d["id"]: d for d in m["defs"]}
    require(len(defs) == len(m["defs"]), "DuplicateID")
    f = defs["f"]
    seen = {"p"}
    for op in f["ops"]:
        require(op["sem"] in [[name,1] for name in OLD.values()], "UnknownRequiredOp")
        require(op["id"] not in seen, "DuplicateID")
        for arg in op["in"]:
            if isinstance(arg,str):
                require(arg in seen, "DanglingInput")
            else:
                require(set(arg) == {"u8"} and type(arg["u8"]) is int
                        and 0 <= arg["u8"] <= 255, "LiteralRange")
        seen.add(op["id"])
    require(f["returns"] in seen, "DanglingReturn")
    for lit in defs["k"]["values"]:
        key, value = next(iter(lit.items()))
        widths = {"f32bits":8, "f64bits":16}
        if key in widths:
            require(re.fullmatch("[0-9a-f]{%d}" % widths[key],value), "FPBits")
        else:
            require(re.fullmatch(r"0|-?[1-9][0-9]*",value), "DecimalSpelling")
            lo, hi = {"u128":(0,2**128-1),"i64":(-(2**63),2**63-1)}[key]
            require(lo <= int(value) <= hi, "LiteralRange")

def digest(data):
    return hashlib.sha256(DOMAIN + data).hexdigest()

# Independent writer: separate runtime, map ordering, set ordering and JSON escaping.
JS_EMITTER = r"""
const fs = require('node:fs'), input = JSON.parse(fs.readFileSync(0, 'utf8'));
function emit(v) {
  if (typeof v === 'string') return JSON.stringify(v);
  if (v === null || typeof v === 'boolean') return String(v);
  if (typeof v === 'number') {
    if (!Number.isInteger(v) || v < 0 || v > 4294967295) throw Error('integer');
    return String(v);
  }
  if (Array.isArray(v)) return '[' + v.map(emit).join(',') + ']';
  return '{' + Object.keys(v).sort().map(k => JSON.stringify(k)+':'+emit(v[k])).join(',') + '}';
}
"""
JS = JS_EMITTER + r"""
if (input.defs) input.defs.sort((a,b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
process.stdout.write(emit(input));
"""

def node_bytes(m):
    return subprocess.check_output(["node","-e",JS], input=json.dumps(m).encode())

def eval_old(old, x):
    ops = next(d["ops"] for d in old["defs"] if d["id"] == "f")
    assert [o["old"] for o in ops] == list(OLD)
    doubled = x * ops[1]["in"][1]["u8"]
    if doubled >= 256:
        return ("Overflow",ops[1]["id"])
    value = doubled - ops[2]["in"][1]["u8"]
    return ("Underflow",ops[2]["id"]) if value < 0 else ("Ok",value)

def eval_new(m, x):
    f = next(d for d in m["defs"] if d["id"] == "f")
    env = {"p":x}
    for op in f["ops"]:
        name, version = op["sem"]
        assert version == 1
        args = [env[a] if isinstance(a,str) else a["u8"] for a in op["in"]]
        if name == "ref.read.u8": v = args[0]
        elif name == "u8.mul.checked": v = args[0]*args[1]
        elif name == "u8.sub.checked": v = args[0]-args[1]
        else: raise ValueError("UnknownRequiredOp")
        if v < 0 or v > 255: return ("Underflow" if v < 0 else "Overflow",op["id"])
        env[op["id"]] = v
    return ("Ok",env[f["returns"]])

def fail(expected, fn):
    try:
        fn()
    except ValueError as error:
        assert str(error) == expected, error
    else:
        raise AssertionError(expected)

def revision_pack(m):
    """Two writers independently build a closed, single-revision test bundle."""
    modules = [normalize(m), {"module":"q","schema":2,"defs":[]}]
    staged = []
    def record(tag, obj):
        data = encode(obj)
        h = hashlib.sha256(("aura:test-"+tag+":1\0").encode()+data).hexdigest()
        staged.append({"kind":tag, "digest":h, "value":obj})
        return h
    rows = [[obj["module"], record("module", obj)] for obj in modules]
    root = record("root", {"modules":sorted(rows)})
    commit = {"project":"P", "root":root, "parents":[], "changeID":"c1"}
    rev = record("revision",commit)
    key = lambda obj: (obj["kind"], obj["digest"])
    packet = {"profile":"testPack1","rev":rev,"objects":sorted(staged,key=key)}
    native = encode(packet)
    # A separate process enumerates both the modules and the definitions backwards.
    other = copy.deepcopy(modules[::-1])
    for obj in other:
        obj["defs"].reverse()
    source = JS_EMITTER + r"""
const crypto = require('node:crypto');
const records = [];
function rec(kind, value) {
  const h = crypto.createHash('sha256').update('aura:test-'+kind+':1\0')
                  .update(emit(value),'utf8').digest('hex');
  records.push({value,kind,digest:h});
  return h;
}
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const paths=input.map(m=>{
  m.defs.sort((a,b)=>cmp(a.id,b.id));
  return [m.module,rec('module',m)];
}).sort((a,b)=>cmp(a[0],b[0]));
const root=rec('root',{modules:paths});
const rev=rec('revision',{changeID:'c1',parents:[],root,project:'P'});
records.sort((a,b)=>cmp(a.kind,b.kind)||cmp(a.digest,b.digest));
process.stdout.write(emit({objects:records,profile:'testPack1',rev}));
"""
    got = subprocess.check_output(["node","-e",source],input=json.dumps(other).encode())
    assert native == got and decode(got)==packet
    assert rev == "402df3465252add43eac854a6b6108c84a9090aabb4722f81dc403d0bee5e3eb"
    assert hashlib.sha256(got).hexdigest() == "3a032be9d6485c482e0cf23edf17d660e4ed342598d4277f682ec70afcfa600f"
    altered = dict(commit, parents=[rev])
    assert record("revision", altered) != rev and altered["root"] == root
    print("I pack",len(got),"bytes; RevisionID",rev,"; SHA256",hashlib.sha256(got).hexdigest())



def suite():
    old = legacy()
    before = encode(old)
    m = migrate(old)
    validate_new(m)
    revision_pack(m)
    assert before == encode(old) and m["defs"][0]["contract"] == old["defs"][0]["contract"]
    assert [o["id"] for o in m["defs"][0]["ops"]] == [o["id"] for o in old["defs"][0]["ops"]]
    assert all(eval_old(old,x) == eval_new(m,x) for x in range(256))
    unsupported = copy.deepcopy(old)
    unsupported["defs"][0]["ops"][1]["old"] = "futureMul8"
    fail("UnknownRequiredOp", lambda: migrate(unsupported))
    print("E 256/256 outcomes; boundaries", [eval_new(m,x) for x in (0,127,128)])
    with tempfile.TemporaryDirectory() as folder:
        p = Path(folder)/"canon"
        for action in ("write","read"):
            subprocess.run([sys.executable,__file__,action,p],check=True)
        canonical = p.read_bytes()
    assert canonical == encode(m)
    reversed_m = dict(reversed(list(m.items())))
    reversed_m["defs"] = list(reversed(m["defs"]))
    independent = node_bytes(reversed_m)
    assert independent == canonical and digest(independent) == digest(canonical)
    assert digest(canonical) == "44567c9b298a0bece8269e8b311735cb6e89dcb16ff627bd22f6452ce15c7b3d"
    swapped = copy.deepcopy(m)
    swapped["defs"][0]["ops"].reverse()
    assert encode(swapped) != canonical
    fail("DanglingInput", lambda: validate_new(swapped))
    golden = {"z":0,"a":'é/e\u0301/\x01\b\t\n\f\r"\\🟢'}
    expected = '7b2261223a22c3a92f65cc812f5c75303030315c625c745c6e5c665c725c225c5cf09f9fa2222c227a223a307d'
    assert encode(golden).hex() == expected and node_bytes(golden) == bytes.fromhex(expected)
    for token,reason in [(b'{"a":1,"a":2}',"DuplicateKey"),(b'-0',"IntegerSpelling"),
                         (b'1e0',"NumberKind"),(b'NaN',"NumberKind"),
                         (b'4294967296',"IntegerRange"),(b'"\\ud800"',"Surrogate")]:
        fail(reason, lambda: decode(token))
    print("D/I",len(canonical),"bytes",digest(canonical),"; golden",digest(bytes.fromhex(expected)))

if __name__ == "__main__":
    if len(sys.argv) == 1:
        suite()
    elif sys.argv[1:] == ["--emit"]:
        sys.stdout.buffer.write(encode(migrate(legacy())))
    else:
        action, path = sys.argv[1], Path(sys.argv[2])
        if action == "write":
            path.write_bytes(encode(migrate(legacy())))
        elif action == "read":
            raw = path.read_bytes()
            model = decode(raw)
            validate_new(model)
            assert model == normalize(migrate(legacy())) and encode(model) == raw
        else:
            raise ValueError(action)
