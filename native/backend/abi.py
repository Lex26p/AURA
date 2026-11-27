"""Backend-specific terms of the bounded Core0 word ABI."""
from native.semantic import abi as dom

NEGATIVE, WIDE = 11, 12
ERROR = {**dom.ERROR,"InvalidOIR":100,"InvalidMIR":101,"InvalidSSA":102,
         "InvalidDependency":103,"InvalidOrigin":104,"SnapshotMismatch":105,"InvalidABI":106,
         "InvalidFrame":107,"InvalidAllocation":108,"InvalidInstruction":109,
         "InvalidMachineOperand":110,"InvalidTransition":111,"InvalidSymbol":112,
         "InvalidStatic":113,"InvalidRelocation":114}
