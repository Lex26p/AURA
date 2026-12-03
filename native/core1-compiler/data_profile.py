"""Build limits and pinned source-module resolution for data-model/1."""
import os
from pathlib import Path
import re

from frontend import Diagnostic, require

CAPABILITY = {"id":"data-model","version":1}
R11_RECEIPT = "sha256:a915e31da0a96e46f070d63e38b0a9e11a1289a36e026f848c6c80ac897f35a1"


def selected(model):
    return CAPABILITY in model["project"]["requires"]


def budget(variable):
    value = os.environ.get(variable)
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]{1,19}",value):
        raise Diagnostic("InvalidBuildBudget", variable, "profile", None)
    return int(value)


def specialization_budget():
    return budget("AURA_MAX_SPECIALIZATIONS")


def pinned_source(row, root):
    require(set(row)=={"example","sha256"}, "shared modules require a SHA-256 pin")
    relative,pin=row["example"],row["sha256"]
    require(isinstance(relative,str) and re.fullmatch(r"(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-]+\.cj1",relative),
            "expected relative module within examples")
    require(isinstance(pin,str) and re.fullmatch(r"[0-9a-f]{64}",pin), "invalid source module pin")
    folder=(root/"examples").resolve()
    path=(folder/relative).resolve()
    require(path.is_relative_to(folder), "module outside examples directory")
    return path, "examples/"+relative, "sha256:"+pin
