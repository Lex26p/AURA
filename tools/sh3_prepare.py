"""Reproduce the definition index with the pinned pre-SH3 driver, then externally verify its ELF."""
import argparse
import json
from pathlib import Path

from sh2_prepare import ComponentRelease, ROOT, prepare


SH3 = ComponentRelease("dc000e258d002328c209e8034fccf2315a6e2fd7","native/sh3-definition-index/project.cj1",
                       ROOT/"manifests/sh3-admission.json",".sh3.json","AURA.SH3.SuccessorAdmission/1",
                       "sh3.definition-index/1","AURA.SH3.DefinitionIndex/1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--proposal",type=Path,help="write an owner proposal for independent enrollment")
    args = parser.parse_args()
    print(json.dumps(prepare(args.output,args.proposal,SH3),sort_keys=True))
