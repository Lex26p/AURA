"""Exercise the W1 comparison path with one captured selection and an immutable object store."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.frontend.capture import Selection, cached
from native.frontend.reference import reference
from w1 import frontend, testdata
from w1.input import Reader
from w1.wire import Failure, cj1


class ReferenceCapture(unittest.TestCase):
    def test_detached_and_invalid(self):
        fixture = ROOT / "w5/examples/F-modules.cj1"
        raw = fixture.read_bytes()
        pkg = json.loads(raw)
        def absent(key, where):
            self.fail(f"unexpected request for {key}")
        original = frontend.load(fixture,revision=pkg["revisionID"])
        stats = {}
        result = reference(Selection(raw,absent,None,None,0,None),stats)
        self.assertEqual(original.export_result(),result.export_result())
        self.assertEqual(stats["selectedSourceHash"],cj1.sha(raw))
        with self.assertRaises(Failure) as error:
            reference(Selection(b'{"project":',absent,None,None,0,None))
        self.assertEqual("InvalidCJ1",error.exception.item["code"])

    def test_store_and_sqlite_receipt_with_locks(self):
        with TemporaryDirectory(prefix="aura-reference-test-") as stage:
            store = Path(stage)
            library, project = testdata.external()
            testdata.publish(store,library)
            head = testdata.publish(store,project,generation=4)
            original = frontend.load(store)
            read = Reader(store)
            requested = []
            def fetch(key, where):
                requested.append(key)
                return read.object(key,where)
            get = cached(fetch)
            raw = (store/"HEAD").read_bytes()
            (store/"HEAD").write_bytes(b"replaced")
            for selected in (Selection(raw,get,None,None,0,None),
                             Selection(None,get,head["revision"],head["root"],4,project["project"]["id"])):
                stats = {}
                self.assertEqual(reference(selected,stats).export_result(),original.export_result())
                self.assertEqual(stats["selectedSourceHash"],cj1.sha(cj1.encode(project)))
            self.assertIn(library["revisionID"],requested)
            self.assertEqual(len(requested),len(set(requested)))
            wrong = Selection(None,get,head["revision"],head["root"],4,"different-owner")
            with self.assertRaises(Failure) as error:
                reference(wrong)
            self.assertEqual(error.exception.item["code"],"InvalidSnapshot")

    def test_missing_locked_dependency(self):
        with TemporaryDirectory(prefix="aura-reference-test-") as stage:
            store = Path(stage)
            library, project = testdata.external()
            source = store/"portable.cj1"
            raw = cj1.encode(project)
            source.write_bytes(raw)
            with self.assertRaises(Failure) as expected:
                frontend.load(source,revision=project["revisionID"])
            selected = Selection(raw,cached(Reader(store).object),None,None,0,None)
            with self.assertRaises(Failure) as actual:
                reference(selected)
            self.assertEqual(expected.exception.item,actual.exception.item)
            self.assertEqual(library["revisionID"],actual.exception.item["revision"])


if __name__ == "__main__":
    unittest.main()
