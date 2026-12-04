set pagination off
set confirm off
set debuginfod enabled off
set disable-randomization off
set environment AURA_WORKERS 2
python
import gdb, json

# Observe the linked, unmodified client. Each active scope is one R5_READ
# invocation in one inferior thread, including its guarded inner call.
reads = []
active = {}

class Return(gdb.FinishBreakpoint):
    def __init__(self, key):
        super().__init__(gdb.newest_frame(), internal=True)
        self.key = key
    def stop(self):
        active.pop(self.key)["word"] = int(gdb.parse_and_eval("$eax")) & 0xffffffff
        return False

class Read(gdb.Breakpoint):
    def stop(self):
        if int(gdb.parse_and_eval("$edi")) == 11:  # allocation/1 R5_READ
            thread = gdb.selected_thread().global_num
            assert thread not in active
            row = {"owner": int(gdb.parse_and_eval("$esi")) & 0xffffffff,
                   "index": int(gdb.parse_and_eval("$edx")), "searchIDs": []}
            active[thread] = row
            reads.append(row)
            Return(thread)
        return False

class Search(gdb.Breakpoint):
    def stop(self):
        row = active.get(gdb.selected_thread().global_num)
        if row is not None:
            row["searchIDs"].append(int(gdb.parse_and_eval("$edi")) & 0xffffffff)
        return False

Read("*aura_r6_safe_r5", internal=True)
Search("*buffer_by_id", internal=True)
end
run
python
assert not active
print("O4_COUNTS " + json.dumps({"reads": reads, "exit": int(gdb.parse_and_eval("$_exitcode"))}))
end
