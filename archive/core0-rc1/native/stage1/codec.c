/* The Stage 1 image calls its own Core0 text. RPCs only transport structured
 * bytes, evaluate requested wire hashes/sorts, or report an existing fault. */
#include "host.h"
#include "symbols.h"
#include "codec.h"
#include <stdint.h>

#define TRY(call) do { int status_ = (call); if (status_) return status_; } while (0)
static int empty(const char *name) {
    return rpc(name, 0, 0, 0, 0);
}
static int input(const char *name, Word *value) {
    return rpc(name, 0, 0, 1, value);
}
static int send_word(const char *name, Word value) {
    return rpc(name, 1, &value, 0, 0);
}

/* Offsets of the existing W8.5 ABI. Bound assertions on every native request
 * precede use of variable-length slices by the host transport. */
enum { F_CAP=16384, F_NODES=2048, F_START=18432, F_STOP=20480,
       F_VALUE=24576, F_SELECTED=73200, F_PENDING=131069 };

static int front_fault(Word code, Word phase) {
    if (!code) return 0;
    Word detail[] = {code,phase};
    return rpc("front_fault",2,detail,0,0);
}

static int decode(Word length) {
    if (length > F_CAP) return failure("ResourceLimit");
    for (Word n=0; n<=F_NODES; ++n) {
        Word code = CORE_WORD(F_decode(arena,length));
        if (code != 256) return front_fault(code,0);
        Word row = arena[F_PENDING];
        if (row >= F_NODES) return failure("InvalidEvidence");
        Word lo = arena[F_START+row], hi = arena[F_STOP+row];
        if (lo >= hi || hi > length) return failure("InvalidEvidence");
        uint8_t bytes[10] = {0};
        Word size = hi-lo;
        for (Word i=0; i<size && i<10; ++i) bytes[i] = (uint8_t)arena[lo+i];
        struct { uint8_t tag; uint32_t value; } out = {255,0};
        CORE_VOID(I_parse(&out,bytes,size>10 ? 11 : size));
        if (out.tag == 1) return send_word("integer_range",lo);
        if (out.tag) return failure("InvalidEvidence");
        arena[F_VALUE+row] = out.value;
    }
    return failure("ResourceLimit");
}

int stage1_frontend(void) {
    Word length;
    TRY(input("front_open",&length));
    TRY(decode(length));
    TRY(front_fault(CORE_WORD(F_storePick(arena,5)),0));
    if (arena[F_SELECTED]) {
        TRY(front_fault(CORE_WORD(F_storePick(arena,0)),0));
        TRY(input("front_head",&length));
        TRY(decode(length));
    }
    for (;;) {
        TRY(front_fault(CORE_WORD(F_schema(arena)),1));
        TRY(front_fault(CORE_WORD(F_storeLocks(arena)),1));
        TRY(input("front_next",&length));
        if (!length) break;
        TRY(decode(length));
    }
    TRY(front_fault(CORE_WORD(F_resolve(arena)),2));
    TRY(front_fault(CORE_WORD(F_validateBodies(arena)),2));
    for (Word i=0; i<F_NODES+16; ++i) {
        Word code=CORE_WORD(F_prepareProof(arena,i));
        if (code!=257) {
            TRY(front_fault(code,3));
            return empty("front_export");
        }
        TRY(empty("front_digest"));
        TRY(front_fault(CORE_WORD(F_compareProof(arena)),3));
    }
    return failure("ResourceLimit");
}

enum { FAULT=5, OUTPUT=12, CANDIDATE=13 };
typedef Word (*SemPass)(Word *);

static int sem_call(SemPass pass, Word phase) {
    Word code=CORE_WORD(pass(arena));
    if (arena[FAULT]) code=arena[FAULT];
    if (!code) return 0;
    Word detail[]={code,phase};
    return rpc("semantic_fault",2,detail,0,0);
}

int stage1_semantic(void) {
    TRY(empty("semantic_input"));
    static const SemPass types[] = {S_sInventory,S_tLayouts,S_tDeclarations,S_typeStatics,
        S_typeIndices,S_typeGraph,S_typeControlFlow,S_typeOrder,S_typeExternal,S_typeFunctions};
    for (unsigned i=0;i<sizeof(types)/sizeof(types[0]);++i) TRY(sem_call(types[i],0));
    TRY(sem_call(S_memoryAnalyze,1));
    TRY(sem_call(S_effectsAnalyze,2));
    TRY(empty("materialize"));
    TRY(sem_call(S_semBuild,3));
    TRY(empty("materialize"));
    arena[CANDIDATE]=arena[OUTPUT];
    TRY(sem_call(S_semValidate,4));
    TRY(sem_call(S_svFunctions,4));
    TRY(sem_call(S_svCertificates,4));
    TRY(empty("materialize"));
    TRY(sem_call(S_semCheckSeal,4));
    return send_word("semantic_export",arena[OUTPUT]);
}

static int back_fault(Word status) {
    Word code=arena[FAULT] ? arena[FAULT] : status;
    return code ? send_word("backend_fault",code) : 0;
}

/* Check the same registered hash and detached validator on candidates from
 * the builder or cache. The frozen bytes are retained only after this gate. */
static int seal(int machine, Word in[3]) {
    Word source=in[0], artifact=in[1], key=in[2];
    Word stated=CORE_WORD(B_jGet(arena,artifact,key));
    TRY(back_fault(0));
    Word hash=CORE_WORD(machine ? B_bmHash(arena,artifact) : B_boHash(arena,artifact));
    TRY(back_fault(0));
    Word pair[]={stated,hash};
    TRY(rpc("hash_equal",2,pair,0,0));
    Word rc=CORE_WORD(machine ? B_bmValidate(arena,source,artifact) : B_boValidate(arena,source,artifact));
    TRY(back_fault(rc));
    pair[1]=CORE_WORD(machine ? B_bmHash(arena,artifact) : B_boHash(arena,artifact));
    TRY(back_fault(0));
    TRY(rpc("hash_equal",2,pair,0,0));
    return empty(machine ? "mir_accept" : "oir_accept");
}

int stage1_oir(void) {
    int hit=0;
    Word artifact=0, inputs[3];
    TRY(cache_probe(&hit));
    if (!hit) {
        Word sir;
        TRY(input("oir_input",&sir));
        artifact=CORE_WORD(B_boBuild(arena,sir));
        TRY(back_fault(0));
    }
    TRY(rpc(hit ? "oir_cached" : "oir_capture",1,&artifact,3,inputs));
    TRY(seal(0,inputs));
    return hit ? 0 : cache_store();
}

int stage1_mir(void) {
    Word source, inputs[3];
    TRY(input("mir_input",&source));
    Word plans=CORE_WORD(B_bmAllocate(arena,source));
    TRY(back_fault(0));
    Word artifact=CORE_WORD(B_bmBuildPlans(arena,source,plans));
    TRY(back_fault(0));
    TRY(rpc("mir_capture",1,&artifact,3,inputs));
    return seal(1,inputs);
}

int stage1_backend(void) {
    Word source;
    TRY(input("assembly_input",&source));
    Word chunks=CORE_WORD(B_baEmit(arena,source));
    TRY(back_fault(0));
    return send_word("assembly_export",chunks);
}
