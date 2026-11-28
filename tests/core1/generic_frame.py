"""Exercise the Core0 generic decision entry point on the built R3 compiler."""
import argparse
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"native/core1-compiler"))
from frontend import Diagnostic
from generic_wire import Engine, FRAME

COMPILER = ROOT/"build/core1/r3/compiler/core1c"


class GenericFrameTests(unittest.TestCase):
    def setUp(self):
        self.engine = Engine(COMPILER)
        self.copy = {"module":"traits", "id":"Copy", "version":1}
        self.detail = {"definition":"lib.copy", "typeArgs":["U8"], "chain":["entry","lib.copy"]}

    def reject(self, code, stage, operation, *args):
        with self.assertRaises(Diagnostic) as caught:
            operation(*args, self.detail)
        self.assertEqual((caught.exception.stage, caught.exception.code), (stage, code))
        return caught.exception

    def test_symbolic_body(self):
        self.engine.arity(2,2,self.detail)
        self.reject("GenericArityMismatch","generic-semantic",self.engine.arity,1,2)
        self.engine.equal({"param":"T"}, {"param":"T"}, "ResultTypeMismatch", self.detail)
        self.reject("ResultTypeMismatch","generic-semantic",self.engine.equal,
                    {"param":"T"}, {"param":"U"}, "ResultTypeMismatch")
        self.engine.copy(self.copy, [self.copy], self.detail)
        self.reject("OperationRequiresConstraint","generic-semantic",self.engine.copy,
                    self.copy, [{**self.copy, "version":2}])

    def test_witness_ownership_visibility_and_cardinality(self):
        a = {"id":"traits.first", "interface":self.copy, "type":"U8", "owner":"traits",
             "interfaceOwner":"traits", "typeOwner":"scalar"}
        b = {**a, "id":"scalar.second", "owner":"scalar"}
        self.assertEqual(self.engine.witness(self.copy, "U8", [b,a], ["traits"], self.detail), a["id"])
        for order in ([a,b], [b,a]):
            self.reject("AmbiguousConstraintWitness", "concrete-instances", self.engine.witness,
                        self.copy, "U8", order, ["scalar","traits"])
        self.reject("MissingConstraintWitness", "concrete-instances", self.engine.witness,
                    self.copy, "U32", [a,b], ["traits","scalar"])
        self.reject("OrphanWitness", "concrete-instances", self.engine.witness,
                    self.copy, "U8", [{**a,"owner":"foreign"}], ["foreign"])

    def test_budget_and_same_instance_recursion(self):
        key = ["lib.recur", 1, ["U8"], []]
        self.assertTrue(self.engine.instance(key, [], 1, 0, 4, self.detail))
        self.assertFalse(self.engine.instance(key, [key], 1, 0, 4, self.detail))
        for existing, depth, budget, limit in (([key],0,"maxInstances",1),([],5,"maxTypeDepth",4)):
            err = self.reject("ResourceLimit", "concrete-instances", self.engine.instance,
                              ["other"], existing, 1, depth, 4)
            self.assertEqual((err.detail["budgetKind"],err.detail["limit"]),(budget,limit))
            self.assertEqual(err.detail["chain"],self.detail["chain"])

    def test_unification_and_simultaneous_substitution(self):
        t = ("param",("function","lib.wrap"),"T")
        u = ("param",("function","lib.wrap"),"U")
        outer = ("param",("function","app.visit"),"T")
        def maybe(element):
            return ("sum","types.Maybe",1,(element,))
        def pair(left,right):
            return ("sum","types.Pair",1,(left,right))
        actual = maybe(maybe("U32"))
        pattern = pair(t,maybe(t))
        self.assertEqual(self.engine.infer(pattern,pair(actual,maybe(actual)),[t],self.detail),(actual,))
        self.reject("TypeArgumentMismatch","generic-semantic",self.engine.infer,pattern,pair(actual,maybe("U8")),[t])
        self.reject("TypeArgumentMismatch","generic-semantic",self.engine.infer,maybe(t),("sum","other.Maybe",1,("U8",)),[t])
        self.reject("AmbiguousTypeInference","generic-semantic",self.engine.infer,maybe(t),actual,[t,u])
        self.reject("AmbiguousTypeInference","generic-semantic",self.engine.infer,None,None,[t])
        self.assertEqual(self.engine.substitute(pair(t,maybe(u)), {u:"U32",t:maybe(u)}, self.detail),
                         pair(maybe(u),maybe("U32")))
        self.assertEqual(self.engine.substitute(pair(t,outer), {t:"U8"}, self.detail), pair("U8",outer))

    def test_untrusted_frame_output_is_cleared(self):
        words = [0]*4096
        words[:3] = [1,9,8]
        words[8:14] = [0,22,1,1,1,99]
        child = subprocess.run([COMPILER,"--generics"],input=FRAME.pack(*words),capture_output=True)
        self.assertEqual(child.returncode,1)
        self.assertEqual(FRAME.unpack(child.stdout)[8:14],(16,0,0,0,0,0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=COMPILER)
    COMPILER = parser.parse_args().compiler.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
