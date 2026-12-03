"""Run provenance failures through both the published verifier and the publication gate."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"native/core1-compiler"))
import cli
import bootstrap  # expose the pinned native bootstrap packages, as in the CLI
from consistency_gate import DOMAIN, chain, publish_verified
from frontend import Diagnostic
from publication import canonical, digest, file_hash


def verify(output, source, compiler, expected=None):
    args=["sh",ROOT/"aura","verify",output,"--source",source,"--compiler",compiler]
    if expected:
        args.extend(["--build-id",expected])
    result=subprocess.run(args,capture_output=True,timeout=180)
    report=json.loads(result.stdout)
    assert (result.returncode==0)==(report["status"]=="Accepted"),report
    return report


def replaced_last_byte(data):
    return data[:-1]+bytes([data[-1]^1])


def reseal(manifest,graph,path):
    graph=chain(manifest["intermediates"],manifest,graph["environment"],graph["reproduced"])
    path.write_bytes(canonical(graph))
    manifest["intermediates"][path.name]=file_hash(path)
    manifest["consistency"].update(provenance=file_hash(path),root=graph["stages"]["link"]["id"])
    del manifest["buildID"]
    manifest["buildID"]=digest(DOMAIN+canonical(manifest))


def main():
    package=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"build/core1/r16/qualification/physical/program"
    base_manifest=json.loads(Path(str(package)+".manifest.json").read_bytes())
    elf_pin=base_manifest["artifactHash"]
    rows=[]
    with tempfile.TemporaryDirectory(prefix="aura-provenance-") as tmp:
        work=Path(tmp)
        source=work/"source/project.cj1"
        shutil.copytree(ROOT/"examples/physical-memory",source.parent)
        candidate=work/"candidate"
        ir=work/"candidate.build"
        manifest_file=work/"candidate.manifest.json"
        shutil.copyfile(package,candidate)
        shutil.copytree(Path(str(package)+".build"),ir)
        manifest_file.write_bytes(canonical(base_manifest))
        files={p.name:p for p in ir.iterdir()}
        active=work/"release"
        compiler=cli.DEFAULT
        accepted=publish_verified(active,candidate,base_manifest,files,source,compiler,None)
        assert verify(candidate,source,compiler,accepted["buildID"])["status"]=="Accepted"
        stable=active.resolve()
        raw_source=source.read_bytes()
        for num,field,expected in [
                (20,"input-project.cj1","SourceIdentity"),(21,"sir.json","SIRIdentity"),
                (22,"native-control.json","ControlIdentity"),(23,"native-machine.json","MachineIdentity"),
                (24,"runtime/structured.c","RuntimeIdentity"),(25,"compilerVersion","CompilerIdentity"),
                (26,"ELF","ELFIdentity")]:
            manifest=json.loads(canonical(base_manifest))
            selected=compiler
            changed=None
            if num==20:
                changed=source
                original=raw_source
                source.write_bytes(original+b" ")
            elif num in (21,22,23):
                changed=files[field]
                original=changed.read_bytes()
                changed.write_bytes(original+b" ")
            elif num==24:
                # Build a self-consistent receipt for different runtime bytes.
                # The independently installed Runtime and all archived sources stay intact.
                changed=files["provenance.json"]
                original=changed.read_bytes()
                graph=json.loads(original)
                replacement=work/"changed-runtime.c"
                replacement.write_bytes((ROOT/field).read_bytes()+b"\n")
                graph["environment"]["repo"][field]=file_hash(replacement)
                reseal(manifest,graph,changed)
            elif num==25:
                selected=work/"other-compiler"
                shutil.copy2(compiler,selected)
                sidecar=json.loads((compiler.resolve().parent/"manifest.json").read_bytes())
                sidecar["compilerVersion"]="R16/unaccepted"
                Path(str(selected)+".manifest.json").write_bytes(canonical(sidecar))
            else:
                changed=candidate
                original=changed.read_bytes()
                changed.write_bytes(replaced_last_byte(original))
            manifest_file.write_bytes(canonical(manifest))
            report=verify(candidate,source,selected)
            assert report["status"]=="Rejected" and not report["published"], report
            public=report["diagnostics"][0]
            assert public["code"]==expected,(num,report)
            try:
                publish_verified(active,candidate,manifest,files,source,selected,None)
            except Diagnostic as err:
                assert err.code==expected,(num,err.code,err.detail)
                assert active.resolve()==stable and file_hash(active)==elf_pin
                assert json.loads(Path(str(active)+".manifest.json").read_bytes())==base_manifest
                rows.append({"case":num,"input":field,"code":err.code,"stage":err.stage,
                             "publicVerifier":public["code"],"previousReleaseIntact":True})
            else:
                raise AssertionError(f"publication accepted mutation {num}")
            if changed is not None:
                changed.write_bytes(original)
            manifest_file.write_bytes(canonical(base_manifest))
        refused=verify(candidate,source,compiler,"sha256:"+"0"*64)
        assert refused["diagnostics"][0]["code"]=="BuildIdentity"
        assert verify(active,source,compiler,base_manifest["buildID"])["artifactHash"]==elf_pin
        # A relaxed JSON decoder sees the original document. Even a fully
        # reissued chain must pass the strict CJ1 reader on the public route.
        duplicate=raw_source.replace(b"{",b'{"modules":[],',1)
        assert json.loads(duplicate)==json.loads(raw_source)
        source.write_bytes(duplicate)
        files["input-project.cj1"].write_bytes(duplicate)
        manifest=json.loads(canonical(base_manifest))
        manifest["sourceFiles"]["project"]=manifest["intermediates"]["input-project.cj1"]=digest(duplicate)
        graph_file=files["provenance.json"]
        reseal(manifest,json.loads(graph_file.read_bytes()),graph_file)
        manifest_file.write_bytes(canonical(manifest))
        assert verify(candidate,source,compiler)["diagnostics"][0]["code"]=="DuplicateKey"
    evidence={"release":"R16/1","status":"Accepted","baselineBuild":base_manifest["buildID"],
              "elf":elf_pin,"cases":rows,"detachedBuildIDMismatch":"BuildIdentity",
              "resealedDuplicateKey":"DuplicateKey","test":file_hash(Path(__file__))}
    (ROOT/"evidence/core1/r16-provenance.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print("Accepted 7 publication and verifier rejections, intact prior release and detached BuildID check")


if __name__=="__main__":
    main()
