"""Check candidate inspection, finite comparisons and admission through the native broker."""
import argparse
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import tempfile
import threading


def wire(value):
    return json.dumps(value, separators=(",", ":"))


def require(test, explanation):
    if not test:
        raise AssertionError(explanation)


def exercise(exe, work):
    env = dict(os.environ)
    env.pop("AURA_CRASH", None)
    project = work / "project"
    input_var = ["var", "input"]
    arg = ["var", "x"]
    leaf = ["add", arg, ["size", ["lit", "List:Text", ["call", "phantom"]]]]
    def function(body):
        return {"params": [["x", "Int"]], "returns": "Int", "body": body}

    event = {"input": "Int", "result": "Int", "next": ["var", "state"]}
    manifest = {"format": "AURA19", "types": {}, "initial": 0, "stateType": "Int",
                "functions": {"leaf": function(leaf), "nested": function(["call", "leaf", arg])},
                "events": {"observe": {**event, "out": input_var},
                           "eval": {**event, "out": ["call", "nested", input_var]}},
                "contract": {"cases": [{"name": "oracle", "steps": [
                    {"event": "eval", "input": 1, "expect": 3}]}], "properties": []}}
    template = work / "template.json"
    template.write_text(wire(manifest), encoding="utf-8")

    def run(args, code=0):
        proc = subprocess.run([exe, *args], env=env, encoding="utf-8", capture_output=True, timeout=20)
        require(proc.returncode == code, "unexpected return code: " + proc.stderr)
        return (proc.stdout + proc.stderr).strip()

    run([project, "init-empty", template])
    run([project, "session", "trial", "test-client", "Compare implementations"])
    broker = subprocess.Popen([exe, project, "ai-serve", "trial"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8")
    try:
        first = queue.Queue()
        threading.Thread(target=lambda: first.put(broker.stdout.readline()), daemon=True).start()
        hello = re.fullmatch(r"endpoint=(ad19-[a-f0-9]{64})", first.get(timeout=15).strip())
        require(hello, "broker did not issue an endpoint")

        def ai(request):
            return run(["--ai", hello.group(1), request])

        def edit(command, expr):
            require(ai(command + " " + wire(expr)).startswith("draft="), "edit failed: " + command)

        trace = [{"event": "observe", "input": 4}, {"event": "eval", "input": 1}]
        compare = "COMPARE " + wire(trace)
        guide = ai("GUIDE")
        require(all(word in guide for word in ("iterate", "recover", "MARK", "COMPARE", "ANALYZE")),
                "missing instruction in guide")
        require(ai(compare) == "DENIED MARK a typed alternative first", "missing baseline was accepted")
        analysis = json.loads(ai("ANALYZE"))
        require(analysis["functions"] == {
            "leaf": {"calls": [], "operators": {"add": 1, "var": 1, "size": 1, "lit": 1}},
            "nested": {"calls": ["leaf"], "operators": {"call": 1, "var": 1}}}, "wrong function graph")
        require(analysis["events"]["eval"]["out"]["calls"] == ["nested"], "wrong event dependency")
        print("PASS guide, empty baseline, direct nested dependencies and literal list")
        edit("BODY leaf", ["lit", "Bool", True])
        require(ai("MARK").startswith("DENIED") and ai("ANALYZE").startswith("DENIED"),
                "ill-typed strategy was marked or analyzed")
        edit("BODY leaf", leaf)
        mark = re.fullmatch(r"MARKED model-sha256=([a-f0-9]{64})", ai("MARK"))
        require(mark, "valid model could not be marked")
        require(ai(compare).startswith("MATCH finite-trace steps=2 "), "equal definitions diverged")
        for n in (0, 64, 65):
            reply = ai("COMPARE " + wire([trace[0]] * n))
            expected = "MATCH finite-trace steps=64 " if n == 64 else "DENIED comparison requires 1 to 64 events"
            require(reply.startswith(expected), "incorrect trace length handling")
        require(ai("STATUS") == "status=DRAFT candidate=", "comparison admitted a draft")
        require("expected checked candidate hash" in run([project, "admit", "trial", mark[1], "R1"], 1),
                "typed comparison baseline gave owner an admission bypass")
        require(run([project, "head"]) == "-", "unverified revision was published")
        print("PASS invalid MARK, exact trace length range, DRAFT and admission guard")

        edit("BODY leaf", ["add", arg, ["lit", "Int", 3]])
        difference = ai(compare)
        require(difference.startswith("DIFFERENT step=2 ") and "output=3 " in difference
                and "output=4 " in difference, "missing first output difference")
        edit("BODY leaf", leaf)
        edit("NEXT eval", ["lit", "Int", 7])
        difference = ai(compare)
        require(difference.startswith("DIFFERENT step=2 ") and difference.count("output=3 ") == 2,
                "different resulting state was missed")
        edit("NEXT eval", event["next"])
        verdict = re.search(r"READY candidate=([a-f0-9]{64})$", ai("CHECK"))
        require(verdict, "missing independent positive verdict")
        status = "status=READY candidate=" + verdict[1]
        require(ai("STATUS") == status and ai(compare).startswith("MATCH ") and ai("STATUS") == status,
                "comparison changed a verified identity or status")
        require(ai("ADMIT " + verdict[1]).startswith("DENIED"), "client admitted its own candidate")
        for params, result in ((["x"], "Int"), ([["x", "Ghost"]], "Int"),
                               ([["same", "Int"], ["same", "Int"]], "Int"), ([], "List:Ghost")):
            bad = {"params": params, "returns": result}
            for target in ("leaf", "newFunction"):
                require(ai("DEFINE " + target + " " + wire(bad)).startswith("DENIED"),
                        "invalid signature committed for " + target)
                require(ai("STATUS") == status, "invalid DEFINE cleared a verified candidate")
        edit("DEFINE leaf", {"params": [["y", "Int"]], "returns": "Int"})
        require(ai("STATUS") == "status=DRAFT candidate=", "valid signature edit kept old approval")
        updated = json.loads(next(line[6:] for line in ai("GET").splitlines() if line.startswith("model=")))
        require(updated["functions"]["leaf"]["body"] == leaf, "signature edit discarded the function body")
        require("TYPES=FAIL unbound variable x" in ai("CHECK"), "stale parameter use passed validation")
        require(run([project, "admit", "trial", verdict[1], "R1"], 1).startswith("ERROR "),
                "stale approval allowed publication")
        edit("BODY leaf", ["add", ["var", "y"], leaf[2]])
        revised = re.search(r"READY candidate=([a-f0-9]{64})$", ai("CHECK"))
        require(revised and revised[1] != verdict[1], "signature repair lacks a fresh verdict")
        print("PASS malformed DEFINE retains READY; signature edit preserves body, invalidates verdict and permits repair")
        require(run([project, "admit", "trial", revised[1], "R1"]).startswith("accepted=R1"),
                "owner failed to admit independently checked candidate")
        require(ai("MARK").startswith("DENIED") and run([project, "head"]) == "R1",
                "accepted session permitted new alternative")
        print("PASS first output and state differences, preserved READY hash and owner admission")
    finally:
        broker.kill()
        broker.communicate(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    binary = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura19-development-") as directory:
        exercise(binary, Path(directory))
