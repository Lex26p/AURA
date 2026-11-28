"""Encode Core1 generic obligations for the Core0 implementation in core1c.

The host resolves qualified names and supplies typed terms, closure members and
instantiation context. Only the returned native decision authorizes an operation,
witness selection or admission of a new instance.
"""
import json
from pathlib import Path
import subprocess

from frontend import Diagnostic
from wire import FRAME

GENERIC = ("generic-semantic", "frontend")
CONCRETE = ("concrete-instances", "generic-semantic")
ROWS = 512
CLOSURE = 1006
ERRORS = {
    1: "ResourceLimit", 15: "UnsupportedOperation", 16: "TypeArgumentMismatch",
    17: "OperationRequiresConstraint", 18: "MissingConstraintWitness",
    19: "AmbiguousConstraintWitness", 20: "OrphanWitness", 21: "GenericArityMismatch",
    22: "AmbiguousTypeInference",
}
TERM_NODES = 384


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",",":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


class Packet:
    def __init__(self, opcode):
        self.words = [0] * 4096
        self.words[0] = opcode
        self.atoms = {}

    def atom(self, value):
        # Intern complete nominal references. Hash collisions cannot change equality.
        key = encoded(value)
        if key not in self.atoms:
            self.atoms[key] = len(self.atoms) + 1
        return self.atoms[key]

    def sequence(self, start, values):
        for i, value in enumerate(values):
            self.words[start + i] = self.atom(value)

    def terms(self, start, root, detail, *, parameters=None, concrete=False):
        """Preorder nodes carry their nominal head, child count and exclusive subtree end."""
        nodes = []
        def visit(term):
            index = len(nodes)
            if index >= TERM_NODES:
                raise Diagnostic("ResourceLimit", {**detail, "budgetKind":"typeTermNodes", "limit":TERM_NODES},
                                 *GENERIC)
            nodes.append(term)
            slot = 0
            children = ()
            head = term
            if isinstance(term,tuple) and term[0] == "sum":
                head, children = term[:3], term[3]
            elif isinstance(term,tuple) and term[0] == "param":
                slot = (parameters or {}).get(term,0)
            if concrete:
                # Whole TypeIDs test repeated occurrences of a variable after
                # the native unifier has discovered their subtree boundaries.
                slot = self.atom(term)
            for child in children:
                visit(child)
            offset = start + 4*index
            self.words[offset:offset+4] = [self.atom(head),slot,len(nodes),len(children)]
        if root is not None:
            visit(root)
        return nodes


class Engine:
    def __init__(self, image):
        self.image = Path(image).resolve()

    def _run(self, packet, stages, detail, mismatch=None):
        child = subprocess.run([self.image, "--generics"], input=FRAME.pack(*packet.words),
                               capture_output=True, timeout=30)
        if len(child.stdout) != FRAME.size or child.stderr:
            raise RuntimeError(f"generic compiler transport failure, exit {child.returncode}")
        response = FRAME.unpack(child.stdout)
        if response[:8] != tuple(packet.words[:8]):
            raise RuntimeError("generic compiler returned a different request")
        if child.returncode == 0 and response[8] == 0 and response[10] == 1:
            return response
        if child.returncode != 1 or response[8] not in ERRORS or response[10]:
            raise RuntimeError("invalid native generic verdict")
        code = ERRORS[response[8]]
        if response[8] == 16 and mismatch is not None:
            code = mismatch
        if response[8] == 1 and response[13] in (1,2):
            is_count = response[13] == 1
            detail = {**detail, "limit":packet.words[3 if is_count else 5],
                      "budgetKind":"maxInstances" if is_count else "maxTypeDepth"}
        raise Diagnostic(code, detail, *stages)

    @staticmethod
    def _bound(values, limit, stages, detail):
        if len(values) > limit:
            raise Diagnostic("ResourceLimit", {**detail, "limit":limit, "budgetKind":"genericFrameRows"},
                             *stages)

    def equal(self, actual, expected, code, detail):
        packet = Packet(1)
        packet.words[1:3] = [packet.atom(actual), packet.atom(expected)]
        self._run(packet, GENERIC, detail, code)

    def copy(self, interface, requirements, detail):
        self._bound(requirements, ROWS, GENERIC, detail)
        packet = Packet(2)
        packet.words[1] = packet.atom(interface)
        packet.words[6] = len(requirements)
        packet.sequence(16, requirements)
        self._run(packet, GENERIC, detail)

    def witness(self, interface, typ, candidates, visible_modules, detail):
        self._bound(candidates, ROWS, CONCRETE, detail)
        self._bound(visible_modules, CLOSURE, CONCRETE, detail)
        packet = Packet(3)
        packet.words[1:3] = [packet.atom(interface), packet.atom(typ)]
        packet.words[6:8] = [len(candidates), len(visible_modules)]
        for i, row in enumerate(candidates):
            packet.sequence(16+6*i, [row[k] for k in
                            ("id","interface","type","owner","interfaceOwner","typeOwner")])
        packet.sequence(3090, visible_modules)
        selected = self._run(packet, CONCRETE, detail)[11]
        if not 1 <= selected <= len(candidates):
            raise RuntimeError("native generic compiler returned an invalid witness reference")
        return candidates[selected-1]["id"]

    def arity(self, actual_count, expected_count, detail):
        packet = Packet(4)
        packet.words[1:3] = [actual_count, expected_count]
        self._run(packet, GENERIC, detail)

    def instance(self, key, existing_keys, max_instances, depth, max_depth, detail):
        self._bound(existing_keys, ROWS, CONCRETE, detail)
        packet = Packet(5)
        packet.words[1] = packet.atom(key)
        packet.words[3:7] = [max_instances, depth, max_depth, len(existing_keys)]
        packet.sequence(16, existing_keys)
        create = self._run(packet, CONCRETE, detail)[12]
        if create not in (0,1):
            raise RuntimeError("native generic compiler returned an invalid instantiation decision")
        return bool(create)

    def infer(self, pattern, actual, ordered_params, detail):
        self._bound(ordered_params, TERM_NODES, GENERIC, detail)
        packet = Packet(6)
        formal_slots = {p:i for i,p in enumerate(ordered_params,1)}
        lhs = packet.terms(16, pattern, detail, parameters=formal_slots)
        rhs = packet.terms(1552, actual, detail, concrete=True)
        packet.words[1:4] = [len(lhs),len(rhs),len(ordered_params)]
        response = self._run(packet, GENERIC, detail)
        result = []
        for index in response[3584:3584+len(ordered_params)]:
            if not 1 <= index <= len(rhs):
                raise RuntimeError("invalid native inference binding")
            result.append(rhs[index-1])
        return tuple(result)

    def substitute(self, term, env, detail):
        if not env or isinstance(term,str) or term is None:
            return term
        self._bound(env, TERM_NODES, GENERIC, detail)
        packet = Packet(7)
        terms = packet.terms(16, term, detail)
        parameters, arguments = tuple(env), tuple(env.values())
        packet.sequence(3100, parameters)
        packet.words[1] = len(terms)
        packet.words[3] = len(parameters)
        response = self._run(packet, GENERIC, detail)
        # Reify the native plan bottom-up. A binding denotes the original
        # argument subtree and is substituted simultaneously, never recursively.
        result = list(terms)
        for i in reversed(range(len(terms))):
            slot = response[3584+i]
            if slot:
                if slot > len(arguments):
                    raise RuntimeError("invalid native substitution binding")
                result[i] = arguments[slot-1]
            elif isinstance(terms[i],tuple) and terms[i][0] == "sum":
                children = []
                index = i+1
                for _ in terms[i][3]:
                    children.append(result[index])
                    index = packet.words[16+4*index+2]
                result[i] = (*terms[i][:3],tuple(children))
        return result[0]
