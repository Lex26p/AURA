#define _POSIX_C_SOURCE 200809L
/* Hosted platform primitives for execution-model/1. Task policy and payload drops are CJ1. */
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

enum { OK, FULL, CLOSED, EMPTY, UNAVAILABLE, BUSY, MISUSE, PENDING };
typedef struct Channel {
    pthread_mutex_t lock;
    size_t width, capacity, head, length;
    unsigned char *bytes;
    int closed;
} Channel;
typedef _Atomic(Channel *) ChannelSlot;
typedef struct Guard { pthread_rwlock_t lock; } Guard;
typedef _Atomic(Guard *) MutexSlot;
static _Thread_local Guard *held;
static pthread_t coordinator;

uint64_t aura_exec_channel_open(ChannelSlot *slot,size_t capacity,size_t width) {
    if (!capacity || !width || capacity > PTRDIFF_MAX / width) return UNAVAILABLE;
    Channel *channel=calloc(1,sizeof *channel);
    if (!channel) return UNAVAILABLE;
    channel->bytes=calloc(capacity,width);
    if (!channel->bytes || pthread_mutex_init(&channel->lock,NULL)) {
        free(channel->bytes); free(channel); return UNAVAILABLE;
    }
    channel->capacity=capacity; channel->width=width;
    Channel *empty=NULL;
    if (!atomic_compare_exchange_strong(slot,&empty,channel)) {
        pthread_mutex_destroy(&channel->lock); free(channel->bytes); free(channel);
        return MISUSE;
    }
    return OK;
}

uint64_t aura_exec_channel_send(ChannelSlot *slot,void *src,int move) {
    Channel *c=atomic_load(slot);
    if (!c) return CLOSED;
    pthread_mutex_lock(&c->lock);
    uint64_t outcome=OK;
    if (c->closed) outcome=CLOSED;
    else if (c->length==c->capacity) outcome=FULL;
    else {
        size_t at=(c->head+c->length)%c->capacity;
        memcpy(c->bytes+at*c->width,src,c->width);
        if (move) memset(src,0,c->width);
        c->length++;
    }
    pthread_mutex_unlock(&c->lock);
    return outcome;
}

uint64_t aura_exec_channel_receive(ChannelSlot *slot,void *dst) {
    Channel *c=atomic_load(slot);
    if (!c) return CLOSED;
    pthread_mutex_lock(&c->lock);
    uint64_t outcome=OK;
    if (!c->length) outcome=c->closed ? CLOSED : EMPTY;
    else {
        unsigned char *at=c->bytes+c->head*c->width;
        memcpy(dst,at,c->width); memset(at,0,c->width);
        c->head=(c->head+1)%c->capacity; c->length--;
    }
    pthread_mutex_unlock(&c->lock);
    return outcome;
}

uint64_t aura_exec_channel_close(ChannelSlot *slot,int finish) {
    Channel *c=atomic_load(slot);
    if (!c) return CLOSED;
    pthread_mutex_lock(&c->lock);
    uint64_t outcome=OK;
    if (finish && (!c->closed || c->length)) outcome=BUSY;
    else if (finish) { free(c->bytes); c->bytes=NULL; }
    else if (c->closed) outcome=CLOSED;
    else c->closed=1;
    pthread_mutex_unlock(&c->lock);
    return outcome;
}

void aura_exec_channel_destroy(ChannelSlot *slot) {
    Channel *c=atomic_exchange(slot,NULL);
    if (!c) return;
    /* Only the coordinator, after joining all workers and draining the queue. */
    pthread_mutex_destroy(&c->lock); free(c->bytes); free(c);
}

uint64_t aura_exec_guard_begin(MutexSlot *slot,int mode) {
    if (held) return MISUSE;
    Guard *g=atomic_load(slot);
    if (!g) {
        Guard *fresh=calloc(1,sizeof *fresh);
        if (!fresh || pthread_rwlock_init(&fresh->lock,NULL)) { free(fresh); return UNAVAILABLE; }
        if (atomic_compare_exchange_strong(slot,&g,fresh)) g=fresh;
        else { pthread_rwlock_destroy(&fresh->lock); free(fresh); }
    }
    int err=mode==2 ? pthread_rwlock_rdlock(&g->lock) :
            mode==1 ? pthread_rwlock_trywrlock(&g->lock) : pthread_rwlock_wrlock(&g->lock);
    if (err) return err==EBUSY ? BUSY : MISUSE;
    held=g;
    return OK;
}

uint64_t aura_exec_guard_end(MutexSlot *slot) {
    Guard *g=atomic_load(slot);
    if (!g || held!=g) return MISUSE;
    held=NULL;
    return pthread_rwlock_unlock(&g->lock) ? MISUSE : OK;
}

void aura_exec_guard_destroy(MutexSlot *slot) {
    Guard *g=atomic_exchange(slot,NULL);
    if (g) { pthread_rwlock_destroy(&g->lock); free(g); }
}

/* A TransferOwner owns an actual eventfd. Its stable node is the unique close capability. */
typedef struct Ticket {
    struct Ticket *next, *pending_next;
    uint64_t label, generation;
    int fd, fail_once, pending;
} Ticket;
static Ticket *buckets[127], *obligations[127];
static uint64_t generation;
static pthread_mutex_t registry=PTHREAD_MUTEX_INITIALIZER;
static size_t live, parked, released;

static Ticket *load_owner(const void *place) {
    Ticket *t; memcpy(&t,place,sizeof t); return t;
}
static void store_owner(void *place,Ticket *t) { memcpy(place,&t,sizeof t); }

void aura_exec_owner_start(void) { coordinator=pthread_self(); }

void *aura_exec_resource_acquire(uint64_t label,int fail_once) {
    if (!label) return NULL;
    Ticket *t=malloc(sizeof *t);
    if (!t) return NULL;
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    if (fd<0) { free(t); return NULL; }
    *t=(Ticket){.label=label,.fd=fd,.fail_once=!!fail_once};
    size_t b=label%127;
    pthread_mutex_lock(&registry);
    for (Ticket *v=buckets[b]; v; v=v->next) {
        if (v->label==label) {
            pthread_mutex_unlock(&registry); close(fd); free(t); return NULL;
        }
    }
    if (generation==UINT64_MAX) {
        pthread_mutex_unlock(&registry); close(fd); free(t); return NULL;
    }
    t->generation=++generation;
    t->next=buckets[b]; buckets[b]=t; live++;
    pthread_mutex_unlock(&registry);
    return t;
}

uint64_t aura_exec_resource_id(void *place) {
    Ticket *t=load_owner(place);
    return t ? t->label : 0;
}

uint64_t aura_exec_resource_ticket(void *place) {
    Ticket *t=load_owner(place);
    return t ? t->generation : 0;
}

static void park_locked(void *place,Ticket *t) {
    size_t b=t->generation%127;
    t->pending=1; t->pending_next=obligations[b]; obligations[b]=t;
    parked++; store_owner(place,NULL);
}

/* status 7 is the documented retryable refusal before close. Linux close errors
   following submission cannot safely be retried against the same descriptor. */
uint64_t aura_exec_resource_release(void *place,int mode) {
    Ticket *t=load_owner(place);
    if (!t) return MISUSE;
    pthread_mutex_lock(&registry);
    if (mode==2 && !t->pending) { pthread_mutex_unlock(&registry); return MISUSE; }
    if (t->fail_once || (t->pending && mode!=2)) {
        t->fail_once=0; t->pending=1;
        if (mode==1) park_locked(place,t);
        pthread_mutex_unlock(&registry);
        return PENDING;
    }
    Ticket **at=&buckets[t->label%127];
    while (*at!=t) at=&(*at)->next;
    *at=t->next; live--; released++;
    store_owner(place,NULL);
    int result=close(t->fd);
    pthread_mutex_unlock(&registry);
    free(t);
    return result==0 ? OK : MISUSE;
}

uint64_t aura_exec_resource_park(void *place) {
    Ticket *t=load_owner(place);
    if (!t) return MISUSE;
    pthread_mutex_lock(&registry);
    park_locked(place,t);
    pthread_mutex_unlock(&registry);
    return OK;
}

void *aura_exec_resource_collect(uint64_t token) {
    if (!token || !pthread_equal(coordinator,pthread_self())) return NULL;
    pthread_mutex_lock(&registry);
    Ticket **at=&obligations[token%127];
    while (*at && (*at)->generation!=token) at=&(*at)->pending_next;
    Ticket *t=*at;
    if (t) { *at=t->pending_next; t->pending_next=NULL; parked--; }
    pthread_mutex_unlock(&registry);
    return t;
}

uint64_t aura_exec_resource_stat(int which) {
    pthread_mutex_lock(&registry);
    size_t n=which==0 ? live : which==1 ? parked : released;
    pthread_mutex_unlock(&registry);
    return n;
}

uint64_t aura_exec_owner_summary(void) { return aura_exec_resource_stat(0) ? 79 : 0; }
