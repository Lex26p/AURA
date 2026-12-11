"""The only executable role authorized to register SH3 definitions."""
from contextlib import contextmanager

from sh2_admission import ROOT, fail, read_authority, sealed_component

POLICY = ROOT/"manifests/sh3-admission.json"
ROLE = "sh3.definition-index/1"
INTERFACE = "AURA.SH3.DefinitionIndex/1"


def trusted_authority():
    return read_authority(POLICY,"AURA.SH3.SuccessorAdmission/1",ROLE,INTERFACE,b"aura:sh3:admission:1\0")


@contextmanager
def admitted_component(path, role=ROLE):
    if role != ROLE:
        fail("role")
    with sealed_component(path,trusted_authority(),".sh3.json") as admitted:
        yield admitted
