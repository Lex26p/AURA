"""R16 proof for the single Copy U64 field return admitted by O3."""
import json

from consistency_machine import branch_target, require
from publication import canonical


def matches(actual, expected):
    # JSON equality preserves integer vs Boolean in paths, widths and offsets.
    return (expected.keys() <= actual.keys() and
            canonical({key:actual[key] for key in expected}) == canonical(expected))


def source_field(plan, fn):
    """Reconstruct the one field from the admitted function and nominal layouts."""
    if (fn["result"] != "U64" or len(fn["operations"]) != 1 or len(fn["params"]) != 1
            or len(fn["params"][0]) != 2 or len(fn["body"]) != 1):
        return None
    parent, typ = fn["params"][0]
    record = plan["types"][typ]
    fields = record.get("fields", [])
    if len(fields) != 1 or fields[0][1] != "U64":
        return None
    place = parent + "." + fields[0][0]
    profiles = ("machineModel", "regionModel", "executionModel", "nominalGenerics", "libraryModules", "scalarFP")
    if (not matches(plan, {"format":"AURA.Core1.StructuredPlan/2","dataModel":1}) or
            any(plan.get(flag) for flag in profiles) or fn["id"] == plan["entry"] or
            fn["body"] != [["return",place]] or
            not matches(fn, {"abi":"aura-private/1","domain":"entry-or-private","parameterModes":["copy"],
                             "resultMode":"copy","calls":[],"effects":[],"directEffects":[],"cleanup":[],
                             "locals":[],"lifetimeBasis":None}) or
            fn.get("exprTypes", {}).get(json.dumps(place,ensure_ascii=False)) != "U64"):
        return None
    word = {"version":1,"copy":True,"ownership":"copy","lifetime":"owned-value","words":1,"size":8,"align":8}
    if (not record.get("identity") or
            not matches(record, {**word,"kind":"record","representation":"native","offsets":[0]}) or
            not matches(plan["types"]["U64"], {**word,"kind":"scalar","identity":"core.U64","representation":"scalar",
                                               "bits":64,"signed":False})):
        return None
    source = fn["definition"] + ":body/0"
    row, = fn["operations"]
    expected = {"id":source,"path":[0],"sourcePath":[0],"opcode":"return","sourceOp":"return",
                "role":"statement","result":"Unit","resultMode":"copy","effects":[],"lifetimeBasis":None,
                "inputs":[{"index":1,"path":[1],"kind":"value","type":"U64","ownership":"copy"}]}
    if canonical(row) != canonical(expected):
        return None
    return source, place


# The complete data path starts after the six instructions checked by abi_prologue.
# -16(%rbp) holds the argument address and -8(%rbp) the caller's result address.
DIRECT = tuple(map(bytes.fromhex, ("488b75f0", "488b7df8", "488b06", "488907")))
VIA_TEMP = (DIRECT[0], bytes.fromhex("488d7de8"), *DIRECT[2:], bytes.fromhex("488d75e8"), *DIRECT[1:])


def check_destination(plan, fn, trace, instructions, own, labels):
    source = source_field(plan, fn)
    claimed = "directDestination" in trace
    if not source and not claimed:
        # A packed field or a borrowed argument has the same spelling as an
        # eligible field. Its direct four-instruction transfer must not pass as
        # an ordinary return merely because the emitter omitted its witness.
        if len(fn["params"]) == 1 and len(fn["body"]) == 1:
            stmt, = fn["body"]
            if (len(stmt) == 2 and stmt[0] == "return" and isinstance(stmt[1], str)
                    and stmt[1].startswith(fn["params"][0][0] + ".")):
                require(tuple(r[2] for r in instructions[6:10]) != DIRECT,
                        "StageControlMismatch", fn["definition"], "unmarked direct field transfer")
        return None
    require(source is not None, "StageOperandMismatch", fn["definition"], "direct destination source contract")
    op, place = source
    code = tuple(r[2] for r in instructions)
    owned = own.get(op, [])
    if not claimed:
        # O2 products are still verifiable. A missing claim cannot downgrade a
        # direct return to the earlier, weakly constrained generic return rule.
        require(code[6:14] == VIA_TEMP and trace["frameBytes"] == 32 and owned == instructions[6:15],
                "StageControlMismatch", op, "absent direct destination origin / legacy temporary path")
        return None
    claim = {"rule":"copy-u64-field-return/1","source":op,"operandPath":[0,1],"place":place,
             "destination":"abi.result","elided":"temporary-copy"}
    require(canonical(trace["directDestination"]) == canonical(claim) and trace["visited"] == [op]
            and not trace["results"] and not trace["calls"],
            "StageControlMismatch", op, "direct destination occurrence, operand and reason")
    require(code[6:10] == DIRECT and trace["frameBytes"] == 16, "StageOperandMismatch", op,
            "argument address to U64 to ABI result address")
    require(len(instructions) == 17 and owned == instructions[6:11], "StageControlMismatch", op,
            "direct destination instruction ownership / extent")
    # The return must reach leave/ret immediately, with no intervening writer
    # or trap. Validate the actual instruction boundaries from the object.
    jump, epilogue = instructions[10], instructions[12]
    require(jump[2][0] in (0xeb,0xe9) and branch_target(jump[2],jump[1]) == epilogue[1] and
            labels.get(trace["end"]) == epilogue[:2] and code[12:14] == (b"\xc9",b"\xc3"),
            "StageControlMismatch", op, "direct return to private ABI epilogue")
    first, last = owned[0], owned[3]
    return {"source":op,"operandPath":[0,1],"destination":"abi.result","section":first[0],
            "start":first[1],"end":last[1]+len(last[2])}
