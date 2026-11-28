"""Direct checks of the Stage 2 compiled borrow unit in the R4 compiler ELF."""
import argparse
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from frontend import Diagnostic
from slice_wire import BorrowEngine
from wire import FRAME

COMPILER = ROOT/"build/core1/r4/compiler/core1c"
MAX = 0xffffffff


class BorrowTests(unittest.TestCase):
    def setUp(self):
        self.engine = BorrowEngine(COMPILER)
        self.site = {"region":"buffer","loan":"slice","operation":"test"}

    def reject(self, code, operation, *args):
        with self.assertRaises(Diagnostic) as caught:
            operation(*args,self.site)
        diagnostic = caught.exception
        self.assertEqual((diagnostic.code,diagnostic.stage,diagnostic.last_accepted),(code,"borrow","frontend"))
        self.assertEqual(diagnostic.detail["region"],"buffer")
        self.assertTrue(diagnostic.detail["reason"])
        return diagnostic.detail

    def test_ranges_indices_and_checked_arithmetic(self):
        e = self.engine
        for start,end,n in ((0,0,0),(MAX,MAX,MAX),(0,1,1),(0,MAX,MAX),(2,4,6)):
            self.assertEqual(e.bounds(start,end,n,self.site),end-start)
        self.assertIsNone(e.bounds(3,None,9,self.site))
        self.reject("InvalidSliceRange",e.bounds,MAX,1,MAX)
        self.reject("Bounds",e.bounds,0,MAX,MAX-1)
        self.reject("Bounds",e.index,0,0)
        self.reject("Bounds",e.index,4,4)
        self.assertEqual(e.index(MAX-1,MAX,self.site),MAX-1)
        self.assertEqual(e.add(MAX-1,1,self.site),MAX)
        self.reject("BoundOverflow",e.add,MAX,1)

    def test_regions_rights_and_uncertainty(self):
        e = self.engine
        same = [("buffer",2,4,"mut","busy")]
        for region,start,end in (("other",2,4),("buffer",4,5),("buffer",2,2)):
            e.conflict(region,start,end,"mut",same,self.site)
        e.conflict("buffer",None,None,"mut",[("buffer",1,1,"mut","empty")],self.site)
        e.conflict("buffer",2,4,"read",[("buffer",None,None,"read","reader")],self.site)
        for access in ("mut","read"):
            reason = self.reject("BorrowConflict",e.conflict,"buffer",None,None,access,same)
            self.assertEqual(reason["conflictLoan"],"busy")

    def test_split_end_and_escape(self):
        e = self.engine
        for mid,n in ((0,0),(0,1),(1,1),(2,4),(4,4)):
            self.assertEqual(e.split("mut","active",mid,n,self.site),mid)
        self.assertIsNone(e.split("mut","active",None,4,self.site))
        self.reject("Bounds",e.split,"mut","active",3,2)
        self.reject("ImmutableWrite",e.split,"read","active",2,2)
        self.reject("SuspendedBorrow",e.access,"suspended","mut",False)
        self.reject("UseAfterEnd",e.access,"ended","read",False)
        self.reject("ImmutableWrite",e.access,"active","read",True)
        self.reject("UnfinishedDerivedBorrow",e.end,"suspended",2)
        e.end("active",0,self.site)
        self.reject("UnfinishedBorrow",e.exit,1)
        self.reject("EscapingBorrow",e.escape,"return")
        self.reject("ElementTypeMismatch",e.element,"U8","U32")

    def test_transport_scratch_is_cleared(self):
        words = [0]*4096
        words[:8] = [4,1,0,1,1,1,1,681]
        words[8:13] = [0,42,1,123,1]
        result = subprocess.run([COMPILER,"--borrow"],input=FRAME.pack(*words),capture_output=True,check=False)
        self.assertEqual(result.returncode,1)
        self.assertEqual(FRAME.unpack(result.stdout)[8:13],(11,0,0,0,0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=COMPILER)
    COMPILER = parser.parse_args().compiler.resolve(strict=True)
    unittest.main(argv=[__file__],verbosity=2)
