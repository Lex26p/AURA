"""Exercise cooperative cancellation during lock contention and refused resource send."""
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha


def model():
    source=load(ROOT/"examples/concurrency/atomic-places.cj1")
    source["project"].update(id="cancelWait",entry="trial.main")
    ready,attempt,cancel=["trial."+v for v in ("ready","attempt","cancel")]
    def flag(cell):
        return ["atomic.load",cell,"Acquire"]
    def signal(cell):
        return ["do",["atomic.store",cell,"Release",True]]
    def wait(cell):
        # The second predicate check closes the check/park window.
        return ["while",["not",flag(cell)],[["set","epoch",["group.epoch"]],
                ["if",["not",flag(cell)],[["do",["group.wait","epoch"]]],[]]]]
    source["modules"]=[{"id":"trial","types":[],
        "atomics":[[x.split(".")[1],"AtomicBool",1,False] for x in (ready,attempt,cancel)],
        "mutexes":[{"id":"protected","value":"U64"}],"channels":[{"id":"queue","value":"TransferOwner"}],
        "functions":[
            {"id":"exercise","params":[["i","U64"]],"locals":[["owner","TransferOwner"],["s","U64"],
             ["epoch","U64"],["spins","U64"]],"result":"U64","body":[
                 ["if",["==","i",0],[
                     ["with.lock","trial.protected","count",[
                         signal(ready),["do",["group.notify"]],
                         ["while",["not",flag(attempt)],[["set","spins",["+","spins",1]],
                          ["if",["==","spins",268435456],[["return",81]],[]]]],
                         signal(cancel),["do",["group.notify"]],["set","count",1]]],["return",0]],[]],
                 wait(ready),["set","owner",["resource.acquire",22,False]],
                 ["channel.send","trial.queue","owner","s",[["return",82]],[
                     ["if",["!=","s",1],[["return",83]],[]]]],
                 ["with.tryLock","trial.protected","n",[["return",84]],[signal(attempt)]],
                 wait(cancel),["if",["!=",["resource.id","owner"],22],[["return",85]],[]],
                 ["return",["resource.release","owner"]]]},
            {"id":"main","params":[],"locals":[["s","U64"],["first","TransferOwner"]],"result":"U64","body":[
                ["do",["channel.open","trial.queue",["as","USize",1]]],
                ["set","first",["resource.acquire",11,False]],
                ["channel.send","trial.queue","first","s",[],[["return",86]]],
                ["write",["workers.run",2,"exercise"]],
                ["channel.receive","trial.queue","first","s",[
                    ["write",["resource.id","first"]],["do",["resource.release","first"]]],[["return",87]]],
                ["with.read","trial.protected","n",[["write","n"]]],
                ["write",["resource.live"]],["write",["resource.released"]],["return",0]]}]}]
    return source


def main():
    with TemporaryDirectory() as tmp:
        folder=Path(tmp)
        path,image=folder/"wait.cj1",folder/"wait"
        path.write_text(json.dumps(model(),separators=(",",":")))
        build=subprocess.run(["sh",ROOT/"aura","build",path,"--output",image],capture_output=True,timeout=240)
        assert build.returncode==0,(build.stdout,build.stderr)
        result=subprocess.run([image],capture_output=True,timeout=20)
        words=[w for w, in struct.iter_unpack("<Q",result.stdout)]
        assert result.returncode==0 and not result.stderr and words==[0,11,1,0,2],(result,words)
        record={"status":"Accepted","test":sha(Path(__file__)),"elf":sha(image),"words":words,
                "send":"Full","tryLock":"Busy","cancelledSenderKept":22,"originalQueued":11,"liveAfterJoin":0}
    (ROOT/"evidence/core1/r15-cancel-wait.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print("Accepted cancellation of contended task after Full and exact release of both owners")


if __name__=="__main__":
    main()
