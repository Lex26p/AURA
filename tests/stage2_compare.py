"""Compare retained W5 products, compiler module objects and independent process observations."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.driver.compare import artifacts, build_symbol_only
from native.driver.toolchain import build_id, validation_id
from native.stage1.project import unit_symbol
from native.stage2.identity import compiler_release
from w4.isa import function_symbol
from w5.elf import File
from w5.publish import atomic, locations
from w5.support import bounded, check, sha, wire
from w6.ir import read

WORK = ROOT / "build/w8.10"
EVIDENCE = ROOT / "evidence/bootstrap/w8.10"
PROGRAM = "modules"


def load(path):
    return json.loads(bounded(path))


def save(name, report):
    atomic(EVIDENCE / name, (json.dumps(report, sort_keys=True, indent=2) + "\n").encode())


def side(stage):
    output = WORK / "qualification" / stage / PROGRAM
    folder, manifest_path = locations(output)
    manifest = load(manifest_path)
    fact = load(EVIDENCE / (stage + "-programs.json"))
    run = fact["programs"][PROGRAM]
    check(run["source"] == sha(bounded(ROOT / "native/stage2/examples" / (PROGRAM + ".cj1"))),
          "SnapshotMismatch", stage + " qualification source")
    check(run["manifest"] == sha(bounded(manifest_path)) and
          run["elfHash"] == manifest["artifactHash"] == sha(bounded(output)) and
          build_id(manifest) == manifest["buildID"] == run["buildID"],
          "ComparisonIdentity", stage + " application build")
    if stage != "stage0":
        check(manifest["components"] == {stage: fact["producer"]} and
              validation_id(manifest) == manifest["validationID"] == run["validationID"],
              "ComparisonIdentity", stage + " producer and validation")
    raw = {name: bounded(folder / name) for name in manifest["intermediates"]}
    check(all(sha(value) == manifest["intermediates"][name] for name, value in raw.items()) and
          all(manifest["objects"][k] == sha(raw[k]) for k in manifest["objectOrder"]) and
          manifest["sourceHash"] == sha(raw["sources.json"]) and manifest["assemblyHash"] == sha(raw["module.s"]),
          "IntermediateMismatch", stage + " retained files")
    for kind in ("sir", "oir", "mir"):
        read(raw, kind, manifest)
    return manifest, run, raw, artifacts(output, manifest)


def summarize(v):
    if isinstance(v, (dict, list)) and len(wire(v)) > 500:
        return {"sha256": sha(wire(v)), "items": len(v)}
    return v


def deltas(a, b):
    return sorted(k for k in a.keys() | b.keys() if k not in a or k not in b or a[k] != b[k])


def witness_reason(name, ab, bb, a, b, left, right):
    old = ("aura_build_" + a["buildID"][7:]).encode()
    new = ("aura_build_" + b["buildID"][7:]).encode()
    if name == "start.o" and build_symbol_only(ab, bb, a["buildID"], b["buildID"], name):
        return "W5 startup BuildID symbol"
    if name in ("start.s", "link.map", "readelf.txt", "disassembly.txt"):
        replaced = ab.replace(old, new)
        if replaced == bb:
            return "W5 startup BuildID symbol"
        if name == "link.map":
            # ld lists symbols sharing the entry address in hash-table order.
            # Require every other line in the map to stay at its relative position.
            x, y = replaced.splitlines(keepends=True), bb.splitlines(keepends=True)
            xl, yl = [s for s in x if new in s], [s for s in y if new in s]
            if (len(xl) == len(yl) == 1 and xl == yl and
                    re.fullmatch(rb"\s+0x[0-9a-f]+\s+" + new + rb"\s*", xl[0]) and
                    [s for s in x if s != xl[0]] == [s for s in y if s != yl[0]]):
                return "startup label renamed and listed at the same address in a different ld map order"
        if name == "readelf.txt":
            # GNU ld may permute the indexed symbol entries when their names change.
            prefix, sep, table = replaced.partition(b"Symbol table '.symtab'")
            prefix2, sep2, table2 = bb.partition(sep) if sep else (b"", b"", b"")
            def symbols(x):
                return Counter(re.sub(rb"^\s*\d+:\s+", b"", row) for row in x.splitlines())
            if sep and (prefix, sep) == (prefix2, sep2) and symbols(table) == symbols(table2):
                return "W5 startup BuildID symbol and ELF symbol-table order"
    if name == "elf-validation.json":
        x, y = json.loads(ab), json.loads(bb)
        old_name, new_name = old.decode(), new.decode()
        symbols = x["image"]["symbols"]
        if old_name not in symbols or new_name in symbols:
            return "unexplained"
        symbols[new_name] = symbols.pop(old_name)
        if x["linked"] != a["link"] or y["linked"] != b["link"]:
            return "unexplained"
        x["linked"]["objects"]["start.o"] = b["link"]["objects"]["start.o"]
        if left == "stage0":
            proof = x.pop("w4", {})
            if proof.get("status") != "Accepted" or (right != "stage0" and not y.pop("objectValidation", {}).get("decoderPair")):
                return "unexplained"
        if x == y:
            reason = "linked startup symbol and start.o digest"
            if left == "stage0":
                reason += "; Stage 0 retains the W4 object report, native W5 retains the W6 decoder report"
            return reason
    return "unexplained"


def compare_pair(left, right):
    a, ar, aw, af = side(left)
    b, br, bw, bf = side(right)
    check(a["intermediates"].keys() == b["intermediates"].keys() and af.keys() == bf.keys(),
          "ComparisonShape", "required W5 products")
    source_keys = ("project", "revision", "root", "sourceHash")
    check(all(a[k] == b[k] for k in source_keys) and ar["source"] == br["source"] and
          all(ar[k] == a[k] and br[k] == b[k] for k in source_keys[:3]), "SnapshotMismatch", "W5 comparison")
    files = {}
    for name, raw in sorted(af.items()):
        alt = bf[name]
        why = "byte-identical" if raw == alt else "unexplained"
        if why == "unexplained" and name in ("elf", "start.o"):
            if build_symbol_only(raw, alt, a["buildID"], b["buildID"], name):
                why = "W5 startup BuildID symbol (ELF symbol order may vary)"
        files[name] = {left: sha(raw), right: sha(alt), "classification": why}

    old = "aura_build_" + a["buildID"][7:]
    new = "aura_build_" + b["buildID"][7:]
    reasons = {"compiler": "producer identifier", "frontend": "registered frontend identifier",
               "components": "native producer release identity keyed by generation",
               "stageResults": "native driver records individual stage verdicts",
               "buildID": "recomputed W5 digest includes producer inputs",
               "validationID": "native validation digest covers the generation-specific build manifest",
               "artifactHash": files["elf"]["classification"]}
    if (deltas(a["objects"], b["objects"]) == ["start.o"] and
            a["link"]["objects"] == {k: v.removeprefix("sha256:") for k, v in a["objects"].items()} and
            b["link"]["objects"] == {k: v.removeprefix("sha256:") for k, v in b["objects"].items()} and
            deltas(a["link"], b["link"]) == ["objects"]):
        reasons.update(objects=files["start.o"]["classification"], link="only link.objects.start.o follows the startup object digest")
    normalized = dict(a["symbols"])
    if old in normalized:
        normalized[new] = normalized.pop(old)
        if normalized == b["symbols"]:
            reasons["symbols"] = "same symbol attributes and addresses under the generation-specific startup symbol"
    witnesses = {}
    for key in deltas(a["intermediates"], b["intermediates"]):
        why = witness_reason(key, aw[key], bw[key], a, b, left, right)
        witnesses[key] = {left: a["intermediates"][key], right: b["intermediates"][key], "classification": why}
    reasons["intermediates"] = "file-by-file comparison in intermediateDifferences"
    manifest = {k: {left: summarize(a.get(k)), right: summarize(b.get(k)),
                    "classification": reasons.get(k, "unexplained")} for k in deltas(a, b)}
    observation = ("status", "diagnostics", "exitCode", "stdoutHex", "stderrHex")
    observed = {stage: {k: row[k] for k in observation} for stage, row in ((left, ar), (right, br))}
    accepted = (all(r["classification"] != "unexplained" for rows in (files, witnesses, manifest) for r in rows.values())
                and observed[left] == observed[right] and observed[left]["status"] == "Accepted")
    report = {"status": "Accepted" if accepted else "Rejected", "program": PROGRAM, **{k: a[k] for k in source_keys},
              "sourceCJ1": ar["source"], "artifacts": files, "runs": observed,
              "manifests": {left: ar["manifest"], right: br["manifest"]},
              "equalManifestFields": sorted(a.keys() - manifest.keys()), "manifestDifferences": manifest,
              "intermediateDifferences": witnesses}
    save(f"compare-{left}-{right}.json", report)
    check(accepted, "ComparisonMismatch", f"{left}/{right}")
    return report


def object_bytes(base, row):
    folder = base / "objects" / f"{row['unit']:03d}"
    raw = bounded(folder / "impl.o")
    check(load(folder / "receipt.json") == row and sha(raw) == row["object"], "ComparisonIdentity", str(folder))
    return raw


def sections_by_definition(raw, row):
    obj = File(raw, 1)
    pid, names = row["project"], row["exports"]
    harness = "build." + names[0]
    functions = {unit_symbol(pid, name): name for name in [*names, harness]}
    reloc_names = {function_symbol([pid, "links", name]): unit_symbol(pid, name) for name in row["imports"]}
    check(functions.keys() == {s.name for s in obj.symbols if s.kind == 2 and s.binding == 1},
          "ComparisonShape", "complete physical function inventory")
    body = obj.data(".text")
    check(".rodata" not in obj.sections or not obj.data(".rodata"), "ComparisonShape", "unexpected static data")
    result = {}
    end = 0
    for s in sorted((obj.by_name[k] for k in functions), key=lambda s: s.address):
        check(s.section == ".text" and s.address == end, "ComparisonShape", "unaccounted instruction bytes")
        end += s.size
        relocs = []
        for r in obj.relocs:
            check(r["section"] == ".text", "ComparisonShape", "unexpected relocation section")
            if s.address <= r["offset"] < end:
                relocs.append((r["offset"] - s.address, r["kind"], r["addend"], reloc_names.get(r["symbol"], r["symbol"])))
        result[functions[s.name]] = (body[s.address:end], sorted(relocs), s.binding, s.kind, s.visibility)
    check(end == len(body) and sum(len(r[1]) for r in result.values()) == len(obj.relocs), "ComparisonShape", "object coverage")
    generated = result.pop(harness)
    return result, generated


def compare_refined(original, children, a, b):
    tail_name = "bpErrorTagTail"
    names = [n for row in children for n in row["exports"]]
    has_tail = tail_name in names
    check([n for n in names if n != tail_name] == original["exports"] and
          all(row["project"] == original["project"] and row["component"] == original["component"] for row in children),
          "ComparisonShape", "complete unchanged definition partition")
    expected, harness = sections_by_definition(object_bytes(a, original), original)
    details = []
    transformed = {}
    matches = True
    for child in children:
        actual, extra = sections_by_definition(object_bytes(b, child), child)
        removed = {k for k in actual if has_tail and k in ("bpErrorTag", tail_name)}
        transformed.update({k: actual[k] for k in removed})
        unchanged = actual.keys() - removed
        equal = extra == harness and all(actual[k] == expected[k] for k in unchanged)
        matches &= equal
        details.append({"unit": child["unit"], "source": child["source"], "object": child["object"],
                        "unchangedFunctions": sorted(unchanged), "unchangedBytesAndRelocationsEqual": equal,
                        "generatedHarnessEqual": extra == harness,
                        "definitionText": {k: sha(data[0]) for k, data in actual.items()},
                        "definitionRelocations": {k: sha(wire(data[1])) for k, data in actual.items()}})
    correspondence = {}
    if has_tail:
        check(original["unit"] == 76 and set(transformed) == {"bpErrorTag", tail_name},
              "ComparisonShape", "only the verified tail transformation")
        machine = load(EVIDENCE / "bpErrorTag-machine.json")
        checked = load(b / "refinements/076-tail-proof.json")
        ticket = load(EVIDENCE / "native-tail-plan.json")
        parts = [c for c in children if c["exports"] in (["bpErrorTag"], [tail_name])]
        check(checked["proofID"] == sha(wire({k: v for k, v in checked.items() if k != "proofID"})) and
              checked["plannerReceipt"] == ticket["validationID"] and checked["parentSource"] == original["source"] and
              [r["source"] for r in parts] == checked["physicalSources"] and machine["status"] == "Accepted" and
              machine["originalObject"] == original["object"] and machine["caseCount"] == 616 and
              machine["returnAndArenaEqual"] is True and
              all(machine["physicalObjects"][str(c["unit"])] == c["object"] for c in parts),
              "ComparisonIdentity", "tail CFG proof and native machine test")
        def target_counts(code):
            return Counter((kind, addend, symbol) for _, kind, addend, symbol in code[1])
        callee = unit_symbol(original["project"], tail_name)
        actual = target_counts(transformed["bpErrorTag"]) + target_counts(transformed[tail_name])
        before = target_counts(expected["bpErrorTag"])
        check(actual == before + Counter({("R_X86_64_PLT32", -4, callee): 1}) and
              sum(s == callee for _, _, _, s in transformed["bpErrorTag"][1]) == 1,
              "ComparisonMismatch", "exactly one added machine call, and the original external calls")
        correspondence = {"transformedDefinition": "bpErrorTag", "prefix": parts[0]["unit"], "suffix": parts[1]["unit"],
                          "originalInstructionsSHA256": sha(expected["bpErrorTag"][0]),
                          "originalFunctionBytes": len(expected["bpErrorTag"][0]),
                          "physicalFunctionBytes": sum(len(data[0]) for data in transformed.values()),
                          "extraMachineCalls": 1, "cfgProofID": checked["proofID"],
                          "machineReportSHA256": sha(bounded(EVIDENCE / "bpErrorTag-machine.json")),
                          "machineCases": machine["caseCount"]}
    return {"unit": original["unit"], "component": original["component"], "source": original["source"],
            "stage0Object": original["object"], "classification": ("verified physical tail call and unchanged definitions" if has_tail
                else "whole definitions across smaller ET_REL files"), "definitionComparisonAccepted": matches,
            "physicalChildren": details, **correspondence}


def compare_objects():
    a, b = [WORK / name for name in ("stage1", "stage2")]
    plan_a, plan_b = [load(folder / "objects.json") for folder in (a, b)]
    producer = compiler_release(a / "aura-stage1")
    check(plan_b["producer"] == producer and (plan_b["root"], plan_b["revision"]) == (plan_a["root"], plan_a["revision"])
          and plan_b["sourceProfile"] == plan_a["sourceProfile"] and len(plan_a["units"]) == 102,
          "ComparisonIdentity", "full canonical compiler input")
    ids = ("unit", "component", "source", "project", "exports", "imports")
    native = {r["unit"]: r for r in plan_b["units"]}
    check(len(native) == len(plan_b["units"]) and all(y["producerELF"] == producer["artifactHash"] and
          y["producer"] == producer["buildID"] for y in native.values()), "ComparisonIdentity", "all native outputs")
    replacements = {r["parent"]: r for r in plan_b.get("physicalPartition", {}).get("replacements", [])}
    def leaves(unit, source):
        if unit not in replacements:
            item = native.pop(unit)
            check(item["source"] == source, "ComparisonIdentity", "native physical source")
            return [item]
        change = replacements.pop(unit)
        check(change["original"] == source, "ComparisonIdentity", "refined parent " + str(unit))
        return [row for child in change["children"] for row in leaves(child["unit"], child["source"])]

    rows = []
    for x in plan_a["units"]:
        if x["unit"] in replacements:
            children = leaves(x["unit"], x["source"])
            rows.append(compare_refined(x, children, a, b))
            continue
        y = native.pop(x["unit"])
        check(all(x[k] == y[k] for k in ids), "ComparisonIdentity", x["unit"])
        subdir = Path("objects") / f"{x['unit']:03d}"
        first, second = object_bytes(a, x), object_bytes(b, y)
        rows.append({"unit": x["unit"], "component": x["component"], "source": x["source"],
                     "stage0Object": x["object"], "stage1Object": y["object"], "equalBytes": first == second,
                     "stage0Receipt": sha(bounded(a / subdir / "receipt.json")),
                     "stage1Receipt": sha(bounded(b / subdir / "receipt.json"))})
    check(not native and not replacements, "ComparisonShape", "unmatched native outputs or source parents")
    matches = sum(row.get("equalBytes", False) for row in rows)
    refined = sum(row.get("definitionComparisonAccepted", False) for row in rows)
    report = {"status": "Accepted" if matches + refined == len(rows) else "Rejected", "revision": plan_a["revision"],
              "unitCount": len(rows), "physicalNativeObjects": len(plan_b["units"]), "byteIdentical": matches,
              "verifiedAfterRepartition": refined, "objects": rows}
    save("compare-compiler-objects.json", report)
    check(matches + refined == len(rows), "CompilerObjectMismatch", "compare-compiler-objects.json")
    return report


def compare(through="stage2"):
    reports = [compare_pair("stage0", "stage1")]
    if through == "stage2":
        reports += [compare_pair("stage1", "stage2"), compare_objects()]
    print("Accepted W8.10 comparisons through", through, flush=True)
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", choices=("stage1", "stage2"), default="stage2")
    compare(parser.parse_args().through)
