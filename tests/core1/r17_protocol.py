"""Exercise independent Build, Verify and bounded Get through the public wire."""
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_package import canonical
from r16_suite import EVIDENCE, PROJECTS, ROOT, sha
from r17_suite import Session


def main():
    with TemporaryDirectory(prefix="aura-r17-protocol-") as tmp:
        session=Session(Path(tmp),ROOT/PROJECTS["regions"][1])
        initial=session.call("Init",source=str(session.origin),analysisLimit=2)
        first=initial["analysis"]
        assert len(first["analyzed"])==2 and first["page"]["nextCursor"]
        rest=session.call("Query",relation="analysis",analysisCursor=first["page"]["nextCursor"])
        all_stats=session.call("Query",relation="analysis")
        assert all_stats["analyzed"]==first["analyzed"]+rest["analyzed"] and not rest["page"]["nextCursor"]
        fn=session.find("headerMagic","function")
        op=next(item for item in session.ops(fn) if item["name"]=="return")
        addressed=session.call("Get",id=op["id"])["item"]
        assert addressed["operands"]==[3550883050790475073] and addressed["block"]["id"]
        source=session.call("Get",id=fn["id"],part=["source","body"],limit=1)["item"]
        assert source["total"]==1 and source["items"][0]["value"]==["return",3550883050790475073]
        admitted=session.call("Validate")
        assert not admitted["analysis"]["analyzed"] and admitted["analysis"]["reused"]
        built=session.call("Build")
        assert sha(Path(built["program"]))==initial["artifactHash"]==built["artifactHash"]
        assert built["incremental"]["objects"]["reused"] and not built["incremental"]["objects"]["rebuilt"]
        verified=session.call("Verify")
        assert verified["buildID"]==initial["buildID"]
        cache=session.directory/"cache.json"
        saved=cache.read_bytes()
        cache.write_bytes(saved+b" ")
        try:
            rejection=session.call("Verify",expected="StaleCache")
            assert rejection["expected"]!=rejection["actual"]
        finally:
            cache.write_bytes(saved)
        assert session.call("Verify")["buildID"]==verified["buildID"]
        result={"status":"Accepted","revision":session.rev,"operations":session.events,"elf":built["artifactHash"],
                "objects":built["incremental"]["objects"],"test":sha(Path(__file__))}
    (EVIDENCE/"r17-protocol.json").write_bytes(canonical(result)+b"\n")
    print("Accepted public Build, Verify, Validate and addressed source reads")


if __name__=="__main__":
    main()
