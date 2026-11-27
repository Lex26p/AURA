"""Canonical Core0 authoring input for MIR selection, construction and verification."""
from pathlib import Path
import json

from native.semantic import abi as dom
from native.semantic.memory_codegen import functions
from . import abi, mir_control, mir_model, mir_ops, mir_select, mir_tables, mir_values, mir_verify


def definitions():
    fields=("OIR FN PLAN TYPES ORIGINAL SOURCES EDGES DESTS DEPS BLOCKS CUR PREFIX EXIT SRC NODE "
            "PROJECT VERIFY COUNT OPERANDS CODECS OPCODES REGDATA ALIASES CC FLAGS CALLERS").split()
    constants={k:1_300_000+i for i,k in enumerate(fields)}
    profile=json.loads((Path(__file__).resolve().parents[2]/"platform/linux-x64.json").read_bytes())
    constants.update(NULL=1,STRING=dom.STRING,FAULT=dom.FAULT,BUDGET=dom.BUDGET,
                     NEXT=dom.NEXT,POOL=dom.POOL,PATHLIMIT=profile["limits"]["maxStackPathBytes"])
    names=("ResourceLimit","LayoutLimit","InvalidMIR","InvalidInstruction","InvalidAllocation","InvalidMachineOperand",
           "InvalidTransition","InvalidRelocation","InvalidABI","InvalidFrame","InvalidOrigin","InvalidDependency",
           "InvalidSymbol","InvalidStatic","SnapshotMismatch","BadVariant","UnknownRequiredOp","MissingTarget")
    fault="def mxFault(name):\n"+"".join(f"    if name=={name!r}:\n        return bjFail({abi.ERROR[name]},name)\n"
                                        for name in names)+"    return bjFail(101,name)\n"
    return functions("\n".join([fault,mir_tables.source(),mir_ops.SOURCE,mir_values.SOURCE,mir_select.SOURCE,
                               mir_control.SOURCE,mir_model.SOURCE,mir_verify.SOURCE]),constants)
