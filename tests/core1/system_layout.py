"""Build one pure R7 program twice, inspect both link receipts and execute each static ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/"examples/system/sectionEntry.cj1"
OWNER=ROOT/"fixtures/core1/r7/section-before.ld"
BASE=ROOT/"native/core1-compiler/system_freestanding.ld"


def sha(path):
    return "sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()


def verify(image,script):
    raw=subprocess.run([image],capture_output=True,timeout=5)
    m=json.loads(Path(str(image)+".manifest.json").read_bytes())
    link=json.loads((Path(str(image)+".build")/"runtime-link.json").read_bytes())
    layout=link["layout"]
    listing=subprocess.check_output(["readelf","-W","-S",image],text=True)
    sections={k:int(v,16) for k,v in re.findall(r"\[\s*\d+\]\s+(\.\S+)\s+PROGBITS\s+([a-fA-F0-9]+)",listing)}
    if (raw.returncode!=37 or raw.stdout or raw.stderr or sha(image)!=link["artifactHash"] or
        m["artifactHash"]!=sha(image) or link["hostedInputs"]!={} or link["runtimeObject"] is not None or
        link["profile"]!="freestanding-linux" or link["validation"]["undefinedSymbols"]!=[] or
        link["validation"]["relocations"]<1 or layout["entryAddress"]!=link["validation"]["entry"] or
        layout["entry"]!="aura_entry" or layout["section"]!=".aura.info" or layout["flags"]!=2 or
        sections[".aura.info"]!=layout["address"] or (sections[".aura.info"]<sections[".rodata"])!=bool(script) or
        layout["address"]%16 or layout["baseScript"]!=sha(BASE) or layout["ownerScript"]!=bool(script) or
        layout["insert"]!=(["BEFORE",".rodata"] if script else ["AFTER",".rodata"])):
        raise ValueError("freestanding ELF or layout mismatch: "+str(image))
    if script and layout["scriptHash"]!=sha(script):
        raise ValueError("owner fragment differs")
    return {"elf":sha(image),"exit":raw.returncode,"size":image.stat().st_size,
            "entry":layout["entryAddress"],"section":layout["address"],"rodata":sections[".rodata"],"insert":layout["insert"],
            "scriptHash":layout["scriptHash"],"hostedInputs":link["hostedInputs"]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=ROOT/"build/core1/r7/freestanding")
    parser.add_argument("--report",type=Path,default=ROOT/"build/core1/r7/layout-tests.json")
    parser.add_argument("--verify-existing",action="store_true",help="verify and execute previously built products")
    args=parser.parse_args()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=True)
    rows=[]
    for name,script in (("sectionEntry",None),("owner",OWNER)):
        image=output/name
        if not args.verify_existing:
            options=["--linker-script",script] if script else []
            result=subprocess.run(["sh",ROOT/"aura","build",SOURCE,"--output",image,*options],capture_output=True,timeout=360)
            if result.returncode or result.stderr or json.loads(result.stdout)["published"] is not True:
                raise RuntimeError(result.stdout.decode()+result.stderr.decode())
        rows.append(verify(image,script))
    if rows[0]["elf"]==rows[1]["elf"]:
        raise ValueError("linker placement has not changed")
    report={"format":"AURA.Core1.FreestandingPlacement/1","pass":True,"source":sha(SOURCE),
            "baseScript":sha(BASE),"bareMetalBoot":"Unknown","linuxELF":rows}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("Accepted: Linux custom entry, owner section placement, two libc-free ELF executions")


if __name__=="__main__":
    main()
