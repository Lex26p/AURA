"""Reproduce the SH2 observation defect, then perturb the SH3 reply and consumer independently."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch
from tempfile import TemporaryDirectory

from sh3_golden import BASE, PIN, ROOT, sha

sys.path[:0] = [str(ROOT/"native/core1-compiler"), str(ROOT/"tools")]
import cli
import sh2_observations
import sh3_control
import sh3_wire
import structured_build
from core1_profile import read_project_with_size
from flow_wire import FlowPolicy
from frontend import Diagnostic
from structured_semantic import Analysis


def swap_slots(table, first, second):
    pairs = list(table.items())
    indices = [i for i,(key,_) in enumerate(pairs) if key in (first,second)]
    left,right = indices
    pairs[left],pairs[right] = pairs[right],pairs[left]
    table.clear()
    table.update(pairs)


def refuse(call, code, detail):
    try:
        call()
    except Diagnostic as exc:
        assert (exc.code,exc.detail,exc.stage) == (code,detail,"sh3-wire"), cli.diagnostic_record(exc)
        return cli.diagnostic_record(exc)
    raise AssertionError("incorrectly accepted " + code)


def extended_profile(work, component, image):
    """Exercise the ordinary scalar-fp profile with a second local module chosen as map.cj1."""
    project = ROOT/"examples/flow/group-f64.cj1"
    header,_,_ = read_project_with_size(project)
    work.mkdir()
    shutil.copyfile(project.parent/"group-records.cj1",work/"group-records.cj1")
    values = json.loads((project.parent/"group-f64-values.cj1").read_bytes())
    header["modules"][1] = {"source":"map.cj1"}
    envelope = json.dumps(header).encode()
    (work/"project.cj1").write_bytes(envelope)
    results = {}
    for symbol in ("Value","F64","FpToU64"):
        values["types"][0]["id"] = symbol
        (work/"map.cj1").write_text(json.dumps(values))
        index = sh3_control.ModuleIndex(component)
        model,_ = structured_build.resolve(header,work,len(envelope),control=index)
        try:
            plan = index.analyze(model,image)
        except Diagnostic as exc:
            assert symbol != "Value" and (exc.code,exc.detail) == ("DuplicateDefinition",symbol)
            assert index.receipt["result"]["declarations"] == []
        else:
            assert symbol == "Value" and plan == structured_build.analyze(model,image)
        result = index.receipt["result"]
        assert result["module"] == "values"
        assert {"F64","FpToU64","StorageStatus","ValueGroup"} <= set(index.receipt["context"]["types"])
        results[symbol] = {"status":result["status"],"diagnostics":result["diagnostics"],
                           "declarations":result["declarations"],"inputHash":index.receipt["inputHash"]}
    return results


def container_failures(model, component, image):
    results = {}
    for label, code, count in (("badTypes","InvalidCore1CJ1",0),("badFunctions","InvalidCore1CJ1",4),
                               ("earlierDuplicate","DuplicateDefinition",4)):
        changed = deepcopy(model)
        local = changed["modules"][1]
        if label == "badTypes":
            local["types"] = None
        else:
            local["functions"] = "invalid"
        if label == "earlierDuplicate":
            local["types"].append(deepcopy(local["types"][0]))
        index = sh3_control.ModuleIndex(component)
        index.capture("map.cj1",1,json.dumps(local).encode())
        try:
            structured_build.analyze(changed,image)
        except Diagnostic as exc:
            expected = cli.diagnostic_record(exc)
        else:
            raise AssertionError(label)
        try:
            index.analyze(changed,image)
        except Diagnostic as exc:
            assert exc.code == code
            actual = index.receipt["result"]
            assert actual["diagnostics"] == [expected] and len(actual["declarations"]) == count
            results[label] = actual
        else:
            raise AssertionError(label)
    return results


def terminal_failures(model, component, image):
    results = {}
    decoder = sh3_wire.decode_response
    for correct, damaged in (("DuplicateDefinition","Content"), ("Content","DuplicateDefinition")):
        changed = deepcopy(model)
        local = changed["modules"][1]
        extra = deepcopy(local["functions"][0])
        extra["params"] = "invalid"
        if correct == "Content":
            extra["id"] = "FreshFunction"
        local["functions"].append(extra)
        index = sh3_control.ModuleIndex(component)
        index.capture("map.cj1",1,json.dumps(local).encode())
        def alter(frame,mid,descriptors):
            payload = decoder(frame,mid,descriptors)
            assert payload["status"] == correct and payload["at"] == 11
            payload["status"] = damaged
            changed_frame = sh3_wire.encode_response(mid,payload)
            assert len(changed_frame) == len(frame) and changed_frame[:-16] == frame[:-16]
            return decoder(changed_frame,mid,descriptors)
        with patch.object(sh3_wire,"decode_response",alter):
            results[damaged] = refuse(lambda:index.analyze(changed,image),"SH3WireReference","refusal slot")
        assert index.receipt is None
    return results


def run(component):
    project = ROOT/"examples/physical-memory/project.cj1"
    header,_,size = read_project_with_size(project)
    raw = (project.parent/"map.cj1").read_bytes()
    model,_ = structured_build.resolve(header,project.parent,size)
    selected = model["modules"][1]
    source_digest = sha(raw)
    golden = json.loads(PIN.read_bytes())["cases"]["original"]["rows"]
    expected = [{k:v for k,v in row.items() if k != "ref"} for row in golden]
    with TemporaryDirectory(prefix="sh3-observation-") as directory:
        image = Path(directory)/"r9"
        cli.install_producer(image)
        analysis = Analysis(model,FlowPolicy(image))
        old = {}
        old_code = subprocess.check_output(["git","show",BASE+":native/core1-compiler/sh2_observations.py"],cwd=ROOT)
        exec(compile(old_code,BASE+"/sh2_observations.py","exec"),old)
        assert old["_registered"](analysis,selected) == sh2_observations._registered(analysis,selected) == expected
        swap_slots(analysis.funcs,"mapCode","mapWindowStatus")
        # Both recordings renumber from zero. Only the new recording sees actual table order.
        historical_after = old["_registered"](analysis,selected)
        current_after = sh2_observations._registered(analysis,selected)
        assert historical_after == expected
        assert [r["key"] for r in current_after][4:6] == ["mapWindowStatus","mapCode"]
        assert current_after != expected
        def native():
            index = sh3_control.ModuleIndex(component)
            index.capture("map.cj1",1,raw)
            index.analyze(model,image)
            return index.receipt

        direct = native()
        assert direct["reply"]["declarations"] == direct["result"]["declarations"] == golden
        decoder = sh3_wire.decode_response
        def swap_reply(frame,mid,descriptors):
            payload = decoder(frame,mid,descriptors)
            rows = payload["declarations"]
            rows[4],rows[5] = rows[5],rows[4]
            for i,row in enumerate(rows):
                row["ordinal"] = row["ref"] = i
            return decoder(sh3_wire.encode_response(mid,payload),mid,descriptors)
        with patch.object(sh3_wire,"decode_response",swap_reply):
            broken_reply = refuse(native,"SH3WireReference","declaration key")

        read_consumer = sh3_control.consumer_rows
        def swap_consumer(current,module):
            swap_slots(current.funcs,"mapCode","mapWindowStatus")
            return read_consumer(current,module)
        with patch.object(sh3_control,"consumer_rows",swap_consumer):
            broken_consumer = refuse(native,"SH3ConsumerOrder","memoryMap")
        assert native() == direct and source_digest == sha((project.parent/"map.cj1").read_bytes())
        scalars = extended_profile(Path(directory)/"fp",component,image)
        containers = container_failures(model,component,image)
        terminals = terminal_failures(model,component,image)
    return {"format":"AURA.SH3.OrderRegression/1","oldRevision":BASE,"oldObserverSHA":sha(old_code),
            "source":source_digest,"expectedAndDirect":golden, "inputHash":direct["inputHash"],
            "nativeReplyHash":direct["reply"]["outputHash"],"oldAfterTableSwap":historical_after,
            "newAfterTableSwap":current_after, "badReply":broken_reply,"badConsumer":broken_consumer,
            "validAfterRefusals":True,"scalarFP":scalars,"containerFailures":containers,"wrongTerminal":terminals}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    result = run(args.component.absolute())
    args.output.parent.mkdir(exist_ok=True,parents=True)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("SH3 observed independent reply and consumer permutations, historical SH2 observation missed the latter")
