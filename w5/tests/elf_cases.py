"""Byte corruptions of a generated AURA fixture. Altered images are inspected only."""
from struct import pack_into, unpack_from
from w5.elf import ElfFault, inspect_image, verify_link


def byte_corruptions(raw, objects, entry_symbol):
    """Run the twelve ELF checks from W5 §10. Manifest and ArtifactHash belong to the driver."""
    summary=inspect_image(raw)
    linked=verify_link(raw,objects,entry_symbol)
    results=[]

    def reject(number, case, expected, edit, linked_check=False):
        changed=bytearray(raw)
        edit(changed)
        damaged=bytes(changed)
        assert damaged!=raw,case
        try:
            if linked_check:
                verify_link(damaged,objects,entry_symbol)
            else:
                inspect_image(damaged)
        except ElfFault as exc:
            if exc.code!=expected:
                raise AssertionError(f"{case}: expected {expected}, got {exc.code} ({exc.detail})") from exc
            results.append({"id":number,"case":case,"expected":expected,"diagnostic":exc.code,"detail":exc.detail})
        else:
            raise AssertionError(case+" accepted")

    def store(fmt,offset,value):
        return lambda data:pack_into(fmt,data,offset,value)

    def flip(offset):
        def change(data):
            data[offset]^=1
        return change

    ph=unpack_from("<Q",raw,32)[0]
    reject(1,"magic","ELFMagic",flip(0))
    reject(2,"class","ELFClass",store("<B",4,1))
    reject(3,"machine","ELFMachine",store("<H",18,3))
    reject(4,"entry","ELFEntry",store("<Q",24,summary["entry"]+1))
    reject(5,"load-header","ELFSegment",store("<I",ph,0))
    reject(6,"load-size","ELFSegmentSize",store("<Q",ph+40,len(raw)+1))
    reject(7,"load-permissions","ELFPermissions",store("<I",ph+4,7))
    reject(8,"section-header-table","ELFSectionTable",store("<Q",40,len(raw)+64))
    call=next(r for r in linked["relocations"] if r["section"]==".text.start")
    text=summary["sections"][".text"]
    reject(9,"resolved-relocation","ELFRelocation",flip(text["offset"]+call["place"]-text["address"]),True)
    reject(10,"text-byte","ELFTextMismatch",flip(text["offset"]),True)
    constants=summary["sections"].get(".rodata")
    assert constants and constants["size"],"§10.11 needs a fixture with constants"
    reject(11,"rodata-byte","ELFRodataMismatch",flip(constants["offset"]),True)
    # Read symbol and name tables independently of the implementation under test.
    stab=summary["sections"][".symtab"]
    strings=summary["sections"][".strtab"]
    for off in range(stab["offset"],stab["offset"]+stab["size"],24):
        name=strings["offset"]+unpack_from("<I",raw,off)[0]
        if raw[name:name+7]==b"_start\0":
            reject(14,"mandatory-symbol","ELFMissingSymbol",flip(name))
            break
    else:
        raise AssertionError("accepted fixture has no _start symbol")
    return results



def partition_corruptions(whole, units):
    """Exercise ET_REL provenance failures in a fixture with calls and/or immutable data."""
    from w5.elf import inspect_object, verify_partition
    observed=[]
    seen=set()
    def reject(name, unit, changed, expected):
        try:
            verify_partition(whole,{**units,unit:bytes(changed)})
        except ElfFault as exc:
            if exc.code!=expected:
                raise AssertionError((name,expected,exc.code,exc.detail)) from exc
            seen.add(name)
            observed.append({"case":name,"expected":expected,"diagnostic":exc.code,"detail":exc.detail})
        else:
            raise AssertionError(name+" accepted")
    for unit,raw in units.items():
        sec=inspect_object(raw)["sections"]
        if sec.get(".rodata",{}).get("size") and "split-rodata" not in seen:
            changed=bytearray(raw)
            changed[sec[".rodata"]["offset"]]^=1
            reject("split-rodata",unit,changed,"ELFPartitionBytes")
        rel=sec.get(".rela.text")
        if not rel or not rel["size"]:
            continue
        if "object-addend" not in seen:
            changed=bytearray(raw)
            pack_into("<q",changed,rel["offset"]+16,-3)
            reject("object-addend",unit,changed,"ELFRelocation")
        # Change only the symbol index, preserving relocation type, addend and
        # the entire .text section. Coherent target substitution must still fail.
        tab=sec[".symtab"]
        for r in range(rel["offset"],rel["offset"]+rel["size"],24):
            info=unpack_from("<Q",raw,r+8)[0]
            for index,at in enumerate(range(tab["offset"],tab["offset"]+tab["size"],24)):
                if raw[at+4]!=0x12 or index==info>>32:
                    continue
                changed=bytearray(raw)
                pack_into("<Q",changed,r+8,(index<<32)|(info&0xffffffff))
                reject("split-relocation-target",unit,changed,"ELFPartitionRelocation")
                return observed
    return observed

