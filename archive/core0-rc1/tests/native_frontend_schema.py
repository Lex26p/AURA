"""Check compiled Core0 schema decisions on typed tape fixtures against the W0 schema."""
import argparse
import copy
import ctypes
import hashlib
import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.frontend import schema_source, schema_table, source


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def tape(value, mem):
    """Encode explicit test values to the decoder/validator ABI, independently of the lexer."""
    paths, string_offset = [], 0

    def emit(v, path, member=False):
        nonlocal string_offset
        index = len(paths)
        if index >= 2048:
            raise ValueError("fixture exceeds tape capacity")
        paths.append(path)
        types = {dict:1, list:2, str:3 if member else 4, int:5, bool:6 if v is True else 7, type(None):8}
        mem[source.KIND + index] = types[type(v)]
        if isinstance(v, dict):
            for k, item in v.items():
                emit(k, [*path,k], member=True)
                emit(item, [*path,k])
        elif isinstance(v, list):
            for i, item in enumerate(v):
                emit(item, [*path,i])
        elif type(v) is str:
            data = v.encode("utf8")
            if string_offset + len(data) > 16384:
                raise ValueError("fixture exceeds decoded string pool")
            mem[source.TEXTSTART+index],mem[source.TEXTLEN+index] = string_offset,len(data)
            pos = source.TEXT + string_offset
            mem[pos:pos+len(data)] = data
            string_offset += len(data)
        elif type(v) is int:
            mem[source.VALUE+index] = v
        mem[source.END+index] = len(paths)

    emit(value, [])
    mem[source.COUNT] = len(paths)
    return paths


def fixtures():
    original = json.loads((ROOT / "w5/examples/F-modules.cj1").read_bytes())
    fn = next((m,i) for m, mod in enumerate(original["modules"]) for i, d in enumerate(mod["definitions"])
              if d["kind"] == "function" and d["body"]["blocks"][0]["operations"])
    module, definition = fn
    fnpath = ["modules",module,"definitions",definition]
    op = fnpath + ["body","blocks",0,"operations",0]
    yield "portable-F-modules", original
    edits = [
        ("unknown-package-property", ["extension"], True),
        ("missing-project", ["project"], None),
        ("integer-as-bool", ["project","schema"], True),
        ("wrong-target", ["project","platform"], "linux-x86"),
        ("bad-project-version", ["project","numeric"], 2),
        ("invalid-hash-prefix", ["revisionID"], "SHA256:"+64*"0"),
        ("invalid-hash-letter", ["revisionID"], "sha256:"+63*"0"+"G"),
        ("invalid-identifier-start", ["project","id"], "0invalid"),
        ("invalid-identifier-interior", ["project","id"], "a/b"),
        ("no-modules", ["modules"], []),
        ("repeated-parent", ["revision","parents"], ["sha256:"+64*"0"]*2),
        ("bad-operation", [*op,"op"], "alien"),
        ("wrong-operation-version", [*op,"version"], 9),
        ("wrong-operation-arity", [*op,"args"], []),
        ("wrong-operation-operand", [*op,"args",0], {"call":"undefined"}),
        ("literal-u8-overflow", [*op,"args",2,0], {"u8":256}),
        ("definition-union", [*fnpath,"kind"], "record"),
        ("valid-nested-array-type",[*fnpath,"body","contract","result"],
         {"array":2,"element":{"array":3,"element":"U8"}}),
        ("valid-unicode-name", [*fnpath,"name"], "Л"*2049),
        ("oversize-name", [*fnpath,"name"], "a"*4097),
    ]
    for name, path, replacement in edits:
        value = copy.deepcopy(original)
        at = value
        for p in path[:-1]:
            at = at[p]
        if replacement is None:
            del at[path[-1]]
        else:
            at[path[-1]] = replacement
        yield name, value


def function_type_paths(package):
    paths = set()

    def register(path, value):
        paths.add(path)
        if isinstance(value,dict):
            for key in ("element","to"):
                if key in value:
                    register(path+(key,),value[key])

    for mi, module in enumerate(package["modules"]):
        for di, fn in enumerate(module["definitions"]):
            if fn["kind"] != "function":
                continue
            body = fn["body"]
            path = ("modules",mi,"definitions",di,"body")
            register(path+("contract","result"),body["contract"]["result"])
            for pi,p in enumerate(body["contract"]["parameters"]):
                register(path+("contract","parameters",pi,"type"),p["type"])
            for bi,block in enumerate(body["blocks"]):
                for pi,p in enumerate(block["parameters"]):
                    register(path+("blocks",bi,"parameters",pi,"type"),p["type"])
    return paths


def run(folder):
    evidence = json.loads((folder/"component.json").read_bytes())
    raw_tables = (folder/"tables.json").read_bytes()
    image = folder/"frontend.so"
    if (digest(image.read_bytes()),digest(raw_tables)) != (evidence["image"],evidence["tables"]):
        raise ValueError("component identity mismatch")
    tables = json.loads(raw_tables)
    lib = ctypes.CDLL(str(image.resolve()))
    schema = getattr(lib,evidence["symbols"]["schema"])
    schema.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
    schema.restype = ctypes.c_uint32
    schema_bytes = schema_table.SCHEMA.read_bytes()
    validator = Draft202012Validator(json.loads(schema_bytes))
    rows = []
    for name, value in fixtures():
        mem = (ctypes.c_uint32 * source.WORDS)()
        for base, words in ((source.VOCAB,tables["vocabulary"]),(schema_table.BASE,tables["schema"])):
            mem[base:base+len(words)] = words
        paths = tape(value, mem)
        code = schema(mem)
        expected = validator.is_valid(value)
        if (code == 0) != expected:
            raise ValueError((name, expected, code))
        special = {"wrong-target":26, "bad-project-version":9, "integer-as-bool":9,
                   "bad-operation":29, "wrong-operation-version":29, "literal-u8-overflow":30}
        if name in special and code != special[name]:
            raise ValueError((name, special[name], code))
        row = {"case":name,"schemaValid":expected,"nativeCode":code}
        if code:
            fault = mem[source.FAULT]
            if fault >= len(paths):
                raise ValueError((name,"absent origin",fault))
            row["path"] = paths[fault]
        else:
            for i, dotted in enumerate(schema_source.READER_FIELDS):
                if paths[mem[schema_source.READER+i]] != dotted.split("."):
                    raise ValueError((name,"invalid projection",dotted))
            row["projectedFields"] = len(schema_source.READER_FIELDS)
            wanted = function_type_paths(value)
            expected_nodes = [i for i,path in enumerate(paths) if mem[source.KIND+i] != 3 and tuple(path) in wanted]
            base = schema_source.TYPE_NODES
            nodes = list(mem[base:base+mem[schema_source.TYPE_COUNT]])
            if not expected_nodes or expected_nodes != nodes:
                raise ValueError((name,"type-reference index",expected_nodes,nodes))
            row["indexedTypes"] = len(nodes)
        rows.append(row)
    return {"status":"Accepted", "componentImage":evidence["image"],"sourceRevision":evidence["revision"],
            "schemaSHA256":digest(schema_bytes),"scope":"native shape and reader on typed tape; lexer tested separately",
            "trials":rows}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    result = run(args.directory)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_bytes((json.dumps(result,ensure_ascii=False,indent=2)+"\n").encode())
    print(result["status"],len(result["trials"]),"typed schema and reader tests")
