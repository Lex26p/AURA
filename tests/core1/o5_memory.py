"""Read the actual Q4 address space's high-water mark at exit under Linux."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from o5_products import DEST, OUT, load, save, sha
from o5_q4_cost import COUNTS, EXPECTED, VALUES, select_cpus


COMMANDS = """set pagination off
set debuginfod enabled off
set disable-randomization off
catch syscall exit_group
commands
silent
python
import gdb
with open("/proc/%s/status" % gdb.selected_inferior().pid) as status:
    print("HWM", next(line for line in status if line.startswith("VmHWM:")).split()[1])
end
continue
end
run < input > output
python
print("EXIT", int(gdb.parse_and_eval("$_exitcode")))
end
"""


def observe(variant):
    with TemporaryDirectory(prefix="aura-o5-memory-") as tmp:
        work=Path(tmp)
        image=work/"program"
        shutil.copy2(OUT/variant/"q4/program",image)
        (work/"measure.gdb").write_text(COMMANDS)
        cpus=select_cpus()
        peaks={}
        for n in COUNTS:
            (work/"input").write_bytes(struct.pack("<9Q",n,*VALUES))
            result=subprocess.run(["taskset","-c",",".join(map(str,cpus)),"gdb","-nx","-q","-batch",
                                   "-iex","set auto-load off","-x","measure.gdb",image],
                                  cwd=work,capture_output=True,text=True,timeout=30,check=True)
            rows=result.stdout.splitlines()
            measured,=[int(line.split()[1]) for line in rows if line.startswith("HWM ")]
            assert measured>0 and "EXIT 0" in rows and "Python Exception" not in result.stderr
            assert (work/"output").read_bytes()==struct.pack(f"<{len(EXPECTED)}Q",*EXPECTED)
            peaks[str(n)]=measured
        assert sha(image)==load(OUT/variant/"q4/product.json")["elf"]
        return {"elf":sha(image),"cpus":cpus,"vmHwmKiB":peaks,
                "method":"Separate run per width, /proc/PID/status VmHWM at exit_group. No timings from GDB."}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","candidate"))
    variant=parser.parse_args().variant
    save(DEST/f"o5-{variant}-rss.json",observe(variant))
    print("Verified Q4 in-process RSS at exit_group")
