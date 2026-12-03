/* R15 serializes changes to the shared R13 owner registry. A moved Vec keeps
   its registry identity across workers. Ordinary element reads/writes and
   checked local references continue to execute directly in application code. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdlib.h>
#define aura_region_op region_op
#define aura_region_base region_base
#define aura_region_reborrow region_reborrow
#define aura_region_end_local region_end_local
#define aura_region_moved region_moved
#define aura_region_drop region_drop
#define aura_region_pending_drop region_pending_drop
#define aura_region_finished region_finished
#define aura_region_vec_reserve region_vec_reserve
#define aura_region_vec_finish region_vec_finish
#define aura_machine_access machine_access
#define aura_machine_protect machine_protect
#define aura_machine_file_io machine_file_io
#include "machine_regions.c"
#undef aura_region_op
#undef aura_region_base
#undef aura_region_reborrow
#undef aura_region_end_local
#undef aura_region_moved
#undef aura_region_drop
#undef aura_region_pending_drop
#undef aura_region_finished
#undef aura_region_vec_reserve
#undef aura_region_vec_finish
#undef aura_machine_access
#undef aura_machine_protect
#undef aura_machine_file_io

static pthread_rwlock_t registry = PTHREAD_RWLOCK_INITIALIZER;
static _Thread_local RWord thread_provider, thread_error;

static void read_registry(void) {
    if (pthread_rwlock_rdlock(&registry)) abort();
}
static void write_registry(void) {
    if (pthread_rwlock_wrlock(&registry)) abort();
    vec_provider = thread_provider;
    last_errno = thread_error;
}
static void release_registry(void) {
    if (pthread_rwlock_unlock(&registry)) abort();
}
static void finish_write(void) {
    thread_provider = vec_provider;
    thread_error = last_errno;
    release_registry();
}

void aura_region_op(void *out,RWord op,const RWord *args) {
    if (op == R_ERRNO) { *(RWord *)out = thread_error; return; }
    write_registry();
    region_op(out,op,args);
    finish_write();
}
RWord aura_region_base(RWord id,RWord offset,RWord bytes,RWord rights,void *out) {
    read_registry();
    RWord status = region_base(id,offset,bytes,rights,out);
    release_registry();
    return status;
}
RWord aura_region_reborrow(void *out,const void *basis,const void *raw,RWord bytes,
                           RWord type,RWord rights,const RWord *scope) {
    read_registry();
    RWord status = region_reborrow(out,basis,raw,bytes,type,rights,scope);
    release_registry();
    return status;
}
void aura_region_end_local(RWord *scope) {
    write_registry(); region_end_local(scope); finish_write();
}
void aura_region_moved(RWord id) {
    write_registry(); region_moved(id); finish_write();
}
void aura_region_drop(RWord id) {
    write_registry(); region_drop(id); finish_write();
}
void aura_region_pending_drop(RWord id) {
    write_registry(); region_pending_drop(id); finish_write();
}
RWord aura_region_finished(void) {
    read_registry();
    RWord status = region_finished();
    release_registry();
    return status;
}
RWord aura_region_vec_reserve(void *vec,RWord width,RWord n) {
    write_registry();
    RWord value = region_vec_reserve(vec,width,n);
    finish_write();
    return value;
}
void aura_region_vec_finish(void *vec,RWord width) {
    write_registry(); region_vec_finish(vec,width); finish_write();
}
void aura_machine_access(RWord *out,RWord id,RWord off,RWord bytes,RWord rights) {
    read_registry(); machine_access(out,id,off,bytes,rights); release_registry();
}
void aura_machine_protect(RWord *out,RWord id,RWord rights) {
    write_registry(); machine_protect(out,id,rights); finish_write();
}
void aura_machine_file_io(IoResult *out,RWord id,const RegionView *v,RWord count,RWord off,RWord nr) {
    write_registry(); machine_file_io(out,id,v,count,off,nr); finish_write();
}
