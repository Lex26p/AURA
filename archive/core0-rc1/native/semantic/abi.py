"""Bounded word ABI for native semantic analysis. Handles point to four-word DOM nodes."""
WORDS = 2_000_000
ROOT, FAULT, BLAME, BUDGET, NEXT, POOL = range(4,10)
FNS, ENV, OUTPUT, CANDIDATE, DECLS = range(10,15)
HBASE, MAX_HANDLE, INPUT_LIMIT = 64, 60_000, 8192
PBASE, PLIMIT = 250_000, 800_000
NORMAL, JUDG, SIG, FLOW, LOCAL, ID, OWNER, MEM, POINT, EFF, LABEL, HALTS, PATH = (
    1_510_000 + i*INPUT_LIMIT for i in range(13))
OBJECT, ARRAY, STRING, UINT, BOOLEAN, NIL, DIGEST, SORTED, CONCAT, DECIMAL = range(1,11)
# Stable transport numbers for the RC1 diagnostics emitted by the component.
ERROR = {"ResourceLimit":1,"TypeMismatch":2,"LayoutLimit":3,"InvalidControlFlow":4,
         "Recursion":6,"UseAfterMove":7,"DeadLoan":8,"LoanConflict":9,"Uninitialized":10,
         "EffectMismatch":11,"MissingRead":12,"InvalidSIR":13,"InvalidOrigin":14,
         "SnapshotMismatch":15,"InvalidEvidence":16,"MissingTarget":17,"IllegalWrite":52,
         "BadVariant":53,"IncompleteMatch":54,"BadTag":55,"UnknownRequiredOp":56,"ContractMismatch":57}
FAULT_RULE, FAULT_EXPECTED, FAULT_ACTUAL = 15, 16, 17
EFFECT_FUNCTION, EFFECT_BOUND_BLOCK = 1_000_000, 1_000_012
