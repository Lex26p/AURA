/* White-box seeding is confined to identifier exhaustion and metadata failure.
   Every assertion exercises the public operation or the actual Linux provider. */
#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../../runtime/owned_storage.c"

static Id joined(Word *v) { return pair(v[0],v[1]); }
static void close_id(Id id) {
    Word q[2],r[3]; aura_owner_queue(q,(Word)id,(Word)(id>>32),0,0);
    aura_owner_release(r,q[0],q[1]); assert(r[0]==OK && joined(r+1)==0);
}
static Id lease(Word provider,Word value) {
    Word r[3]; aura_owner_lease(r,provider,value);
    assert(r[0]==OK); return joined(r+1);
}
static void regions(void) {
    Id ids[1200];
    for (Word i=0;i<1200;i++) ids[i]=lease(4,i);
    size_t slabs=0; for (Page *p=pages;p;p=p->next) slabs++;
    assert(slabs>1 && ids[1199]!=ids[0]);
    for (Word i=0;i<1200;i++) {
        assert(aura_owner_value((Word)ids[i],(Word)(ids[i]>>32))==i);
        close_id(ids[i]);
    }
    Id new_id=lease(4,8); Word reply[3];
    assert(new_id!=ids[1199]);
    aura_owner_release(reply,(Word)ids[1199],(Word)(ids[1199]>>32));
    assert(reply[0]==STALE_IDENTITY); close_id(new_id);
    assert(pages && !pages->used && !pages->next);
    puts("dynamic-owned-regions live=1200 stale=StaleIdentity");
}
static void large(void) {
    Word v[3]; const Word n=1048577;
    aura_owner_vec(v,n,0,1,n+1,0); assert(v[0]==OK);
    for (Word i=0;i<n+1;i++) {
        assert(aura_owner_reserve(v[1],v[2])==OK);
        aura_owner_set_slot(v[1],v[2],0,i^77); aura_owner_commit(v[1],v[2]);
    }
    assert(aura_owner_item(v[1],v[2],0,0,0)==77);
    assert(aura_owner_item(v[1],v[2],n/2,0,0)==((n/2)^77));
    assert(aura_owner_item(v[1],v[2],n,0,0)==(n^77));
    assert(aura_owner_reserve(v[1],v[2])==INSUFFICIENT_CAPACITY);
    close_id(joined(v+1)); puts("large-growth words=1048578 checked=start,middle,end");
}
static void refusal(void) {
    Id tail=lease(77,11),failure=lease(77,22),head=lease(77,33);
    Word chain[2]={0},r[3];
    Id order[]={tail,failure,head};
    for (size_t i=0;i<3;i++) aura_owner_queue(chain,(Word)order[i],(Word)(order[i]>>32),chain[0],chain[1]);
    aura_owner_release(r,chain[0],chain[1]);
    assert(r[0]==RELEASE_FAILED && joined(r+1)==failure);
    assert(!find(head) && find(failure)->state==REFUSED && find(tail)->state==QUEUED);
    assert(find(failure)->provider==77 && find(failure)->next==tail);
    Id later=lease(1,111); assert(later!=failure); close_id(later);
    aura_owner_release(r,r[1],r[2]); assert(r[0]==OK && !find(tail) && !find(failure));
    aura_owner_release(r,(Word)failure,(Word)(failure>>32)); assert(r[0]==STALE_IDENTITY);
    puts("partial-release refusal=ReleaseFailed identity=preserved retry=Ok repeat=StaleIdentity");
}
static void uncertain(void) {
    Word q[2],r[3]; Id id=lease(78,22);
    aura_owner_queue(q,(Word)id,(Word)(id>>32),0,0);
    aura_owner_release(r,q[0],q[1]); assert(r[0]==RELEASE_UNCERTAIN && joined(r+1)==id);
    aura_owner_release(r,r[1],r[2]); assert(r[0]==RELEASE_UNCERTAIN && find(id)->state==UNCERTAIN);
    aura_owner_park(q[0],q[1]); assert(find(id)->state==PARKED);
    aura_owned_finished();
}
static void limits(void) {
    Word r[3];
    aura_owner_vec(r,0,0,0,0,0); assert(r[0]==INVALID_SIZE && !joined(r+1));
    aura_owner_vec(r,0xffffffff,0xffffffff,2,0xffffffff,0xffffffff); assert(r[0]==SIZE_OVERFLOW);
    aura_owner_lease(r,0,1); assert(r[0]==PROVIDER_REFUSED && !joined(r+1));
    sequence=UINT32_MAX;
    Id high=lease(9,8); assert(high==UINT64_C(4294967296));
    assert(aura_owner_value((Word)high,(Word)(high>>32))==8); close_id(high);
    sequence=UINT64_MAX; aura_owner_lease(r,1,1);
    assert(r[0]==IDENTIFIER_EXHAUSTED && !joined(r+1));
    puts("64-bit-identity high=4294967296 exhausted=IdentifierExhausted size=SizeOverflow");
}
static void metadata(void) {
    Word r[3]; Id ids[PAGE_ROWS];
    for (size_t i=0;i<PAGE_ROWS;i++) ids[i]=lease(1,9);
    struct rlimit max; assert(!getrlimit(RLIMIT_AS,&max)); struct rlimit tight={1,max.rlim_max};
    assert(!setrlimit(RLIMIT_AS,&tight)); aura_owner_lease(r,1,1);
    assert(r[0]==METADATA_EXHAUSTED && !joined(r+1));
    assert(!setrlimit(RLIMIT_AS,&max));
    for (size_t i=0;i<PAGE_ROWS;i++) { assert(aura_owner_value((Word)ids[i],0)==9); close_id(ids[i]); }
    close_id(lease(3,10));
}
typedef struct { Word lo,hi,result; } Attempt;
static void *concurrent_release(void *arg) {
    Attempt *a=arg; Word r[3]; aura_owner_release(r,a->lo,a->hi); a->result=r[0]; return NULL;
}
static void simultaneous(void) {
    Id id=lease(1,5); Word q[2]; aura_owner_queue(q,(Word)id,(Word)(id>>32),0,0);
    Attempt a[2]={{q[0],q[1],99},{q[0],q[1],99}};
    pthread_t workers[2];
    for (int i=0;i<2;i++) assert(!pthread_create(&workers[i],NULL,concurrent_release,&a[i]));
    for (int i=0;i<2;i++) assert(!pthread_join(workers[i],NULL));
    assert((a[0].result==0 && a[1].result==STALE_IDENTITY) ||
           (a[1].result==0 && a[0].result==STALE_IDENTITY));
    puts("concurrent-release winner=1 stale=1");
}
static void child_check(void (*test)(void),int expected) {
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) { test(); _exit(0); }
    int status=0; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==expected);
}
int main(void) {
    regions(); large(); refusal(); simultaneous(); child_check(uncertain,76); child_check(metadata,0);
    puts("uncertain=ReleaseUncertain parked-exit=76 metadata=MetadataExhausted");
    limits(); assert(!aura_owned_finished()); return 0;
}
