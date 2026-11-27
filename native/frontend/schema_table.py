"""Lower the sealed W0 schema to data consumed by the Core0 shape validator."""
import hashlib
import itertools
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas/core0.json"
BASE = 55_000
WIDTH = 8
RULE_LIMIT = 66_000
MAX = 0xffffffff
ANY, OBJECT, ARRAY, STRING, INTEGER, BOOLEAN, TRUE, FALSE, ENUM, UNION = range(10)
ID_PATTERN = "^[A-Za-z][A-Za-z0-9_.-]{0,127}$"
HASH_PATTERN = "^sha256:[0-9a-f]{64}$"


def require(condition, detail):
    if not condition:
        raise ValueError(f"unrecognized Core0 schema: {detail}")


def normative():
    raw = SCHEMA.read_bytes()
    baseline = json.loads((ROOT / "manifests/baseline.json").read_bytes())
    expected = baseline["files"]["schemas/core0.json"]
    require("sha256:" + hashlib.sha256(raw).hexdigest() == expected, "schema fingerprint")
    return json.loads(raw)


class Rules:
    def __init__(self, symbol):
        self.schema = normative()
        self.symbol = symbol
        self.rows = []
        self.tail = []
        self.relocations = []
        self.cache = {}
        self.root = self.compile({"$ref": self.schema["$ref"]})
        start = BASE + WIDTH * len(self.rows)
        for row, col in self.relocations:
            self.rows[row][col] += start
        self.words = list(itertools.chain.from_iterable(self.rows)) + self.tail
        require(BASE + len(self.words) <= RULE_LIMIT, "rule table capacity")

    def vector(self, row, col, values, stride=1):
        if values:
            self.rows[row][col] = len(self.tail)
            self.relocations.append((row, col))
            self.tail.extend(values)
            self.rows[row][col + 1] = len(values) // stride

    def dereference(self, node):
        while "$ref" in node:
            require(len(node) == 1 and node["$ref"].startswith("#/$defs/"), node)
            node = self.schema["$defs"][node["$ref"].split("/")[-1]]
        return node

    def disjoint(self, variants):
        # In Core0 every oneOf is disjoint by kind or by the set of object keys.
        # Check that invariant at generation; the native selector can then avoid backtracking.
        for a, b in itertools.combinations(map(self.dereference, variants), 2):
            ak, bk = a.get("type", "string"), b.get("type", "string")
            if ak == bk:
                require(ak == "object" and a["additionalProperties"] is False and b["additionalProperties"] is False,
                        "overlapping oneOf kinds")
                require(set(a["required"]) - set(b["properties"]) or set(b["required"]) - set(a["properties"]),
                        "overlapping oneOf key sets")

    def compile(self, node):
        node = self.dereference(node)
        fingerprint = json.dumps(node, sort_keys=True, separators=(",", ":"))
        if fingerprint in self.cache:
            return self.cache[fingerprint]
        i = len(self.rows)
        address = BASE + WIDTH * i
        self.cache[fingerprint] = address
        row = [0] * WIDTH
        self.rows.append(row)
        keys = set(node)
        if not node:
            row[0] = ANY
        elif "oneOf" in node:
            require(keys == {"oneOf"}, keys)
            self.disjoint(node["oneOf"])
            row[0] = UNION
            self.vector(i, 4, [self.compile(child) for child in node["oneOf"]])
        elif "const" in node:
            require(keys == {"const"}, keys)
            value = node["const"]
            if type(value) is bool:
                row[0] = TRUE if value else FALSE
            elif type(value) is int:
                row[:3] = [INTEGER, value, value]
            else:
                require(isinstance(value, str), value)
                row[0] = ENUM
                self.vector(i, 4, [self.symbol(value)])
        elif "enum" in node:
            require(keys == {"enum"} and all(isinstance(v, str) for v in node["enum"]), node)
            row[0] = ENUM
            self.vector(i, 4, [self.symbol(v) for v in node["enum"]])
        elif node.get("type") == "object":
            require(keys <= {"type","properties","required","additionalProperties","allOf"} and
                    node.get("additionalProperties") is False, keys)
            props, required = node["properties"], set(node["required"])
            require(required <= props.keys(), required)
            row[:3] = [OBJECT, len(required), len(props)]
            fields = []
            for name, child in props.items():
                fields.extend([self.symbol(name), self.compile(child), int(name in required)])
            self.vector(i, 4, fields, 3)
            if "allOf" in node:
                variants = {}
                for condition in node["allOf"]:
                    require(set(condition) == {"if","then"}, condition)
                    op = condition["if"]["properties"]["op"]["const"]
                    args = condition["then"]["properties"]["args"]
                    require(condition == {"if": {"properties": {"op": {"const": op}}},
                                          "then": {"properties": {"args": args}}} and op not in variants, op)
                    variants[op] = self.compile(dict(props["args"], **args))
                require(set(variants) == set(props["op"]["enum"]), "incomplete Op/1 dispatch")
                self.vector(i, 6, list(itertools.chain.from_iterable(
                    (self.symbol(op), rule) for op, rule in variants.items())), 2)
        elif node.get("type") == "array":
            require(keys <= {"type","items","uniqueItems","minItems","maxItems","prefixItems"}, keys)
            row[:4] = [ARRAY, node.get("minItems",0), node.get("maxItems",MAX), self.compile(node.get("items",{}))]
            self.vector(i, 4, [self.compile(it) for it in node.get("prefixItems",[])])
            row[7] = int(node.get("uniqueItems",False))
            if row[7]:
                require(self.dereference(node["items"]).get("type") == "string", "uniqueItems domain")
        elif node.get("type") == "string":
            require(keys <= {"type","maxLength","pattern"}, keys)
            pattern = node.get("pattern")
            require(pattern in (None, ID_PATTERN, HASH_PATTERN), pattern)
            row[:4] = [STRING, 0, node.get("maxLength",MAX), (None, ID_PATTERN, HASH_PATTERN).index(pattern)]
        elif node.get("type") == "integer":
            require(keys <= {"type","minimum","maximum"}, keys)
            row[:3] = [INTEGER, node.get("minimum",0), node.get("maximum",MAX)]
        elif node.get("type") == "boolean":
            require(keys == {"type"}, keys)
            row[0] = BOOLEAN
        else:
            raise ValueError(f"unknown Core0 rule {node!r}")
        return address
