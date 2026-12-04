/* The hosted profile reuses the accepted allocator, including its provenance
   and range checks. Its private state is covered by registry_lock in R6.
   This translation unit is linked only for applications that request tasks. */
#include "concurrency.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#define aura_r5 r5_inner
#define aura_r5_stack r5_inner_stack
#include "allocation.c"
#undef aura_r5
#undef aura_r5_stack

enum { FRAME_WORDS=32 }; /* Number of spill words in the accepted R6 frame ABI. */
#define IN_QUEUE UINT32_MAX
typedef struct {
    Word id, group, fn, kind, arg, arg_extra, read_loan, capture_released;
    Word state, cancelled, permit, observed, pc, spills[FRAME_WORDS];
    Word action, outcome, result, result_kind, extra, taken, broken;
    Word cleanup_pending, cleanup_reported;
} Task;
typedef struct {
    Word id, limit, count, sealed, joined, *members;
} Group;
typedef struct { Word value, extra; } Message;
typedef struct {
    Word id, kind, cap, head, count, closed, pins;
    Message *queue;
} Port;
typedef struct { Word id, value, holder, pins; } Cell;

static pthread_mutex_t registry_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static Group *groups;
static Task *tasks;
static Port *ports;
static Cell *cells;
static Word group_count,task_count,port_count,cell_count,channel_limit;
static Word r6_sequence;
static pthread_t *threads;
static Word nworkers, stopping, active, peak, *ready, queue_head, queue_count;
static _Thread_local Task *current;
static _Thread_local Word status6, extra6, status5, right5, reason5;

static Word bad(Word code) { status6=code; return 0; }

static int quota(const char *name, Word fallback, Word *result) {
    const char *s=getenv(name);
    if (!s) { *result=fallback; return 1; }
    Word n=0;
    for (; *s; ++s) {
        if (*s<'0' || *s>'9') return 0;
        Word digit=(Word)(*s-'0');
        if (n>(UINT32_MAX-2u-digit)/10) return 0;
        n=n*10+digit;
    }
    if (!n) return 0;
    *result=n;
    return 1;
}

/* R6 reserves its scheduling budget before admitting any task. Callback, join
   and condition-wait references stay valid while the mutex is released. */
static int configure(void) {
    if (groups) return 1;
    Word ng,nt,np,nc,nq;
    if (!quota("AURA_GROUPS",16,&ng) || !quota("AURA_TASKS",64,&nt) ||
        !quota("AURA_PORTS",32,&np) || !quota("AURA_CELLS",32,&nc) ||
        !quota("AURA_CHANNEL_CAPACITY",64,&nq)) return 0;
    Group *gs=calloc(ng,sizeof(*gs));
    Task *ts=calloc(nt,sizeof(*ts));
    Port *ps=calloc(np,sizeof(*ps));
    Cell *cs=calloc(nc,sizeof(*cs));
    Word *q=calloc(nt,sizeof(*q));
    if (!gs || !ts || !ps || !cs || !q) {
        free(q); free(cs); free(ps); free(ts); free(gs);
        return 0;
    }
    groups=gs; tasks=ts; ports=ps; cells=cs; ready=q;
    group_count=ng; task_count=nt; port_count=np; cell_count=nc; channel_limit=nq;
    return 1;
}
static Word fresh(void) {
    if (r6_sequence>=UINT32_MAX-2u) return bad(C_RESOURCE_LIMIT);
    return ++r6_sequence;
}
static Word actor(void) { return current ? current->id : 0; }
static Word lock_owner(void) { return current ? current->id : IN_QUEUE; }
static int buffer_kind(Word k) { return k==C_BUF8 || k==C_BUF32; }
static int shared_kind(Word k) { return k==C_SHARED8 || k==C_SHARED32; }
static int send_kind(Word k) { return k==C_U8 || k==C_U32 || k==C_SUM || buffer_kind(k); }
static Group *group_find(Word id) {
    for (Word i=0; id && i<group_count; ++i) if (groups[i].id==id) return groups+i;
    return NULL;
}
static Task *task_find(Word id) {
    for (Word i=0; id && i<task_count; ++i) if (tasks[i].id==id) return tasks+i;
    return NULL;
}
static Port *port_find(Word id) {
    for (Word i=0; id && i<port_count; ++i) if (ports[i].id==id) return ports+i;
    return NULL;
}
static Cell *cell_find(Word id) {
    for (Word i=0; id && i<cell_count; ++i) if (cells[i].id==id) return cells+i;
    return NULL;
}

static int shared_frozen(Word owner) {
    for (Word i=0; i<task_count; ++i)
        if (tasks[i].id && tasks[i].read_loan && tasks[i].arg==owner) return 1;
    return 0;
}
static int buf_op(Word op) {
    return (op>=R5_LEN && op<=R5_IDENTITY) || op==R5_BORROW || op==R5_STACK_END;
}
static int provider_op(Word op) { return (op>=R5_RESET && op<=R5_NEW) || op==R5_PROBE; }

static Word guarded_r5(Word op,Word a,Word b,Word c,Word d,Word e) {
    Word who=actor(), out;
    if (buf_op(op)) {
        Buffer *own=buffer_by_id(a);
        if (!own) return 0;
        int readable=op==R5_READ || op==R5_LEN || op==R5_CAP || op==R5_EMPTY ||
                     op==R5_IDENTITY || (op==R5_BORROW && !d);
        if (own->custody!=who) {
            if (!current || current->arg!=a || !current->read_loan) return fail(R5_STALE_RESOURCE);
            if (!readable) return fail(R5_BORROW_CONFLICT);
        }
        if (!readable && shared_frozen(a)) return fail(R5_BORROW_CONFLICT);
        if (op==R5_READ) return resolved_buffer_op(R5_READ,own,b,c,d);
    } else if (provider_op(op)) {
        Provider *p=provider_by_id(a);
        if (!p) return 0;
        if (p->custody!=who) return fail(R5_WRONG_PROVIDER);
    } else if (op>=R5_SUB && op<=R5_VWRITE) {
        View *v=view_by_id(a);
        if (!v) return 0;
        if (v->custody!=who) return fail(R5_STALE_RESOURCE);
    }
    out=r5_inner(op,a,b,c,d,e);
    if (last_status==R5_OK && out) {
        if (op==R5_HEAP || op==R5_POOL || op==R5_POOL_SIZED || op==R5_ARENA)
            provider_by_id(out)->custody=who;
        if (op==R5_NEW) buffer_by_id(out)->custody=who;
        if (op==R5_BORROW || op==R5_SUB || op==R5_SPLIT)
            view_by_id(out)->custody=who;
        if (op==R5_SPLIT) view_by_id(last_right)->custody=who;
    }
    return out;
}

Word aura_r6_safe_r5(Word op,Word a,Word b,Word c,Word d,Word e) {
    if (op==R5_STATUS) return status5;
    if (op==R5_RIGHT) return right5;
    if (op==R5_DIAGNOSTIC) return reason5;
    if (op==R5_ABORT && !current) _Exit(status5 ? 128+(int)status5 : 127);
    pthread_mutex_lock(&registry_lock);
    last_status=R5_OK;
    last_right=0;
    last_reason=R5_REASON_NONE;
    Word out=0;
    if (op==R5_ABORT) {
        current->broken=1;
        last_status=R5_PROVIDER_REFUSED;
    } else out=guarded_r5(op,a,b,c,d,e);
    status5=last_status;
    right5=last_right;
    reason5=last_reason;
    pthread_mutex_unlock(&registry_lock);
    return out;
}
Word aura_r6_safe_stack(void *base,Word len,Word width) {
    pthread_mutex_lock(&registry_lock);
    Word out=r5_inner_stack(base,len,width);
    if (out) buffer_by_id(out)->custody=actor();
    status5=last_status;
    reason5=last_reason;
    right5=0;
    pthread_mutex_unlock(&registry_lock);
    return out;
}

static Buffer *transferable(Word owner,Word kind,Word custody) {
    Buffer *b=buffer_by_id(owner);
    if (!b || b->custody!=custody || !b->provider) {
        bad(C_WRONG_TYPE); return NULL;
    }
    Provider *p=provider_by_id(b->provider);
    Word width=(kind==C_BUF8 || kind==C_SHARED8) ? 1u : 4u;
    if (!p || p->kind==R5_ARENA || b->width!=width) {
        bad(C_WRONG_TYPE); return NULL;
    }
    return b;
}
static Word handoff(Word owner,Word kind,Word from,Word to) {
    Buffer *b=transferable(owner,kind,from);
    if (!b) return 0;
    /* A local provider cannot outlive the task that must close it. */
    if (provider_by_id(b->provider)->custody!=0) return bad(C_WRONG_TYPE);
    if (has_loans(owner)) return bad(C_BORROW_CONFLICT);
    Word next=r5_inner(R5_MOVE,owner,0,0,0,0);
    if (!next) return bad(C_RESOURCE_LIMIT);
    b->custody=to;
    return next;
}
static int drop_buffer(Word owner,Word custody) {
    Buffer *b=buffer_by_id(owner);
    if (!b || b->custody!=custody) return 0;
    return b->provider ? buffer_free(b,b->provider)!=0 :
                         r5_inner(R5_STACK_END,owner,0,0,0,0)!=0;
}
static void enqueue(Task *t) {
    ready[((Wide)queue_head+queue_count)%task_count]=t->id;
    ++queue_count;
    t->state=C_READY;
    pthread_cond_broadcast(&changed);
}

static void cleanup_failed(Task *t) {
    if (!t->cleanup_pending) t->extra=last_status;
    t->cleanup_pending=1;
    t->outcome=C_RUNTIME_VIOLATION;
}

static void cleanup_task(Task *t) {
    t->cleanup_pending=0;
    /* Every descendant view was issued after its parent. */
    for (;;) {
        View *latest=NULL;
        EACH_RECORD(View,v,views)
            if (v->id && v->custody==t->id && (!latest || v->id>latest->id)) latest=v;
        if (!latest) break;
        if (!view_op(R5_END,latest,0,0)) { cleanup_failed(t); break; }
    }
    if (t->outcome==C_OK && buffer_kind(t->result_kind)) {
        Buffer *b=transferable(t->result,t->result_kind,t->id);
        if (!b || has_loans(b->owner) || provider_by_id(b->provider)->custody!=0)
            t->outcome=C_RUNTIME_VIOLATION;
    }
    EACH_RECORD(Buffer,b,buffers) {
        if (!b->owner || b->custody!=t->id) continue;
        if (t->outcome==C_OK && buffer_kind(t->result_kind) && b->owner==t->result) continue;
        if (!drop_buffer(b->owner,t->id)) cleanup_failed(t);
    }
    EACH_RECORD(Provider,p,providers)
        if (p->id && p->custody==t->id && !provider_end(p,0))
            cleanup_failed(t);
    for (Word i=0;i<cell_count;++i)
        if (cells[i].id && cells[i].holder==t->id) {
            cells[i].holder=0;
            if (!t->cancelled) t->outcome=C_RUNTIME_VIOLATION;
        }
    /* A result kept above stays in group custody after a late failure. Only a
       subsequent, explicit close retries unconfirmed release. */
    if (t->outcome!=C_OK && buffer_kind(t->result_kind)) {
        Buffer *b=buffer_by_id(t->result);
        if (b && b->custody==t->id) t->cleanup_pending=1;
    }
}

static void finish_task(Task *t) {
    t->state=C_CLEANING;
    if (t->broken) { t->outcome=C_RUNTIME_VIOLATION; t->extra=0; }
    else if (t->cancelled) { t->outcome=C_CANCELLED; t->extra=0; }
    else if (t->action!=C_COMPLETE && t->action!=C_FAIL) t->outcome=C_RUNTIME_VIOLATION;
    cleanup_task(t);
    t->state=C_DONE;
    pthread_cond_broadcast(&changed);
}
static void *run_worker(void *unused) {
    (void)unused;
    pthread_mutex_lock(&registry_lock);
    for (;;) {
        while (!queue_count && !stopping) pthread_cond_wait(&changed,&registry_lock);
        if (stopping && !queue_count) break;
        Task *t=task_find(ready[queue_head]);
        queue_head=(queue_head+1)%task_count;
        --queue_count;
        if (t->cancelled) { finish_task(t); continue; }
        t->state=C_RUNNING;
        t->action=0;
        current=t;
        ++active;
        if (active>peak) peak=active;
        pthread_mutex_unlock(&registry_lock);
        (void)aura_r6_step(t->fn,t->id);
        pthread_mutex_lock(&registry_lock);
        --active;
        current=NULL;
        if (!t->cancelled && !t->broken && (t->action==C_SUSPEND || t->action==C_YIELD)) {
            if (t->action==C_YIELD || t->permit) {
                if (t->action==C_SUSPEND) t->permit=0;
                enqueue(t);
            } else t->state=C_WAITING;
        } else finish_task(t);
    }
    pthread_mutex_unlock(&registry_lock);
    return NULL;
}
static int start_workers(void) {
    if (stopping) return 0;
    if (nworkers) return 1;
    Word requested,limit;
    if (!quota("AURA_WORKERS",2,&requested) || !quota("AURA_WORKER_LIMIT",8,&limit) ||
        requested>limit) return 0;
    threads=calloc(requested,sizeof(*threads));
    if (!threads) return 0;
    for (;nworkers<requested;++nworkers)
        if (pthread_create(&threads[nworkers],NULL,run_worker,NULL)) break;
    if (nworkers==requested) return 1;
    stopping=1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&registry_lock);
    for (Word i=0;i<nworkers;++i) pthread_join(threads[i],NULL);
    pthread_mutex_lock(&registry_lock);
    free(threads); threads=NULL;
    nworkers=stopping=0;
    return 0;
}

static Word open_group(Word limit) {
    if (current || limit>task_count) return bad(C_INVALID_GROUP);
    if (!start_workers()) return bad(C_REGISTRATION_FAILED);
    for (Word i=0;i<group_count;++i) if (!groups[i].id) {
        Word id=fresh();
        if (id) {
            Word *members=limit ? calloc(limit,sizeof(*members)) : NULL;
            if (limit && !members) return bad(C_RESOURCE_LIMIT);
            groups[i]=(Group){.id=id,.limit=limit,.members=members};
        }
        return id;
    }
    return bad(C_RESOURCE_LIMIT);
}
static Word spawn(Word gid,Word fn,Word kind,Word arg,Word extra) {
    Group *g=group_find(gid);
    if (current || !g || g->sealed) return bad(C_INVALID_GROUP);
    if (g->count>=g->limit) return bad(C_REGISTRATION_FAILED);
    Task *t=NULL;
    for (Word i=0;i<task_count;++i) if (!tasks[i].id) { t=tasks+i; break; }
    if (!t) return bad(C_REGISTRATION_FAILED);
    Word id=fresh(), lease=0;
    if (!id) return 0;
    /* All resource/registration checks precede the single ownership handoff;
       writing the reserved slot and inserting it into ready[] cannot fail. */
    if (buffer_kind(kind)) {
        arg=handoff(arg,kind,actor(),id);
        if (!arg) return 0;
    } else if (shared_kind(kind)) {
        Buffer *b=transferable(arg,kind,0);
        if (!b) return 0;
        lease=borrow(b,NULL,0,b->length,0);
        if (!lease) return bad(last_status==R5_BORROW_CONFLICT ? C_BORROW_CONFLICT : C_RESOURCE_LIMIT);
        /* This root lease belongs to the group until join, not the worker. */
        view_by_id(lease)->custody=IN_QUEUE;
    } else if (kind==C_LOCKED) {
        Cell *c=cell_find(arg);
        if (!c) return bad(C_WRONG_TYPE);
        if (c->holder==lock_owner()) return bad(C_MUTEX_MISUSE);
        ++c->pins;
    } else if (kind==C_PORT) {
        Port *p=port_find(arg);
        if (!p) return bad(C_WRONG_TYPE);
        ++p->pins;
    } else if (!send_kind(kind) || (kind==C_U8 && arg>255u)) return bad(C_WRONG_TYPE);
    *t=(Task){.id=id,.group=gid,.fn=fn,.kind=kind,.arg=arg,.arg_extra=extra,.read_loan=lease};
    g->members[g->count++]=id;
    enqueue(t);
    return id;
}
static Word join_group(Group *g) {
    if (current || !g) return bad(C_INVALID_GROUP);
    /* A parent waiting while holding a cell would stall a child that needs it. */
    for (Word i=0;i<cell_count;++i) if (cells[i].holder==lock_owner()) return bad(C_MUTEX_MISUSE);
    if (g->joined) return g->count;
    g->sealed=1;
    for (Word i=0;i<g->count;++i) {
        Task *t=task_find(g->members[i]);
        while (t->state!=C_DONE) pthread_cond_wait(&changed,&registry_lock);
    }
    for (Word i=0;i<g->count;++i) {
        Task *t=task_find(g->members[i]);
        if (t->capture_released) continue;
        if (t->read_loan) {
            View *v=view_by_id(t->read_loan);
            if (!v || !view_op(R5_END,v,0,0)) return bad(C_RUNTIME_VIOLATION);
            t->read_loan=0;
        }
        if (t->kind==C_LOCKED) --cell_find(t->arg)->pins;
        if (t->kind==C_PORT) --port_find(t->arg)->pins;
        t->capture_released=1;
    }
    g->joined=1;
    return g->count;
}
static Word drop_group(Group *g) {
    if (current || !g || !g->joined) return bad(C_INVALID_GROUP);
    for (Word i=0;i<g->count;++i) {
        Task *t=task_find(g->members[i]);
        if (t->cleanup_pending) {
            if (t->cleanup_reported) cleanup_task(t);
            if (t->cleanup_pending) {
                t->cleanup_reported=1;
                extra6=t->extra;
                return bad(C_RUNTIME_VIOLATION);
            }
        }
        if (t->outcome==C_OK && buffer_kind(t->result_kind) && !t->taken) {
            if (!drop_buffer(t->result,t->id)) return bad(C_RUNTIME_VIOLATION);
            t->taken=1;
        }
    }
    for (Word i=0;i<g->count;++i) task_find(g->members[i])->id=0;
    free(g->members);
    *g=(Group){0};
    return 1;
}
static Word observe_task(Word op,Task *t) {
    if (!t || current) return bad(C_INVALID_TASK);
    if (op==C_AWAIT) {
        for (Word i=0;i<cell_count;++i) if (cells[i].holder==lock_owner()) return bad(C_MUTEX_MISUSE);
        while (t->state!=C_DONE) pthread_cond_wait(&changed,&registry_lock);
        t->observed=1;
    } else if (!group_find(t->group)->joined && !t->observed) return bad(C_PENDING);
    extra6=t->extra;
    if (t->outcome!=C_OK) {
        if (t->cleanup_pending) t->cleanup_reported=1;
        return bad(t->outcome);
    }
    if (op!=C_RESULT) return 1;
    if (!buffer_kind(t->result_kind)) return t->result;
    if (t->taken) return bad(C_ALREADY_TAKEN);
    Word b=handoff(t->result,t->result_kind,t->id,actor());
    if (b) t->taken=1;
    return b;
}

static Word open_port(Word kind,Word cap) {
    if (current || !send_kind(kind)) return bad(C_WRONG_TYPE);
    if (!cap || cap>channel_limit) return bad(C_RESOURCE_LIMIT);
    for (Word i=0;i<port_count;++i) if (!ports[i].id) {
        Word id=fresh();
        if (id) {
            Message *queue=calloc(cap,sizeof(*queue));
            if (!queue) return bad(C_RESOURCE_LIMIT);
            ports[i]=(Port){.id=id,.kind=kind,.cap=cap,.queue=queue};
        }
        return id;
    }
    return bad(C_RESOURCE_LIMIT);
}
static Word port_op(Word op,Port *p,Word value,Word extra) {
    if (!p || (current && !(current->kind==C_PORT && current->arg==p->id)))
        return bad(C_WRONG_TYPE);
    if (op==C_SEND) {
        if (p->closed) return bad(C_CLOSED);
        if (p->count==p->cap) return bad(C_FULL);
        if (p->kind==C_U8 && value>255u) return bad(C_WRONG_TYPE);
        if (buffer_kind(p->kind)) {
            value=handoff(value,p->kind,actor(),IN_QUEUE);
            if (!value) return 0;
        }
        p->queue[((Wide)p->head+p->count)%p->cap]=(Message){value,extra};
        ++p->count;
        return 1;
    }
    if (op==C_RECEIVE) {
        if (!p->count) return bad(p->closed ? C_CLOSED : C_EMPTY);
        Message m=p->queue[p->head];
        if (buffer_kind(p->kind)) {
            m.value=handoff(m.value,p->kind,IN_QUEUE,actor());
            if (!m.value) return 0;
        }
        p->head=(p->head+1)%p->cap;
        --p->count;
        extra6=m.extra;
        return m.value;
    }
    if (current) return bad(C_WRONG_TYPE);
    if (op==C_CLOSE) {
        if (p->closed) return bad(C_CLOSED);
        p->closed=1;
        return 1;
    }
    if (p->pins) return bad(C_BORROW_CONFLICT);
    while (p->count) {
        if (buffer_kind(p->kind) && !drop_buffer(p->queue[p->head].value,IN_QUEUE)) return bad(C_RUNTIME_VIOLATION);
        p->head=(p->head+1)%p->cap;
        --p->count;
    }
    free(p->queue);
    *p=(Port){0};
    return 1;
}
static Word open_cell(Word value) {
    if (current) return bad(C_WRONG_TYPE);
    for (Word i=0;i<cell_count;++i) if (!cells[i].id) {
        Word id=fresh();
        if (id) cells[i]=(Cell){.id=id,.value=value};
        return id;
    }
    return bad(C_RESOURCE_LIMIT);
}
static Word cell_op(Word op,Cell *c,Word value) {
    if (!c || (current && !(current->kind==C_LOCKED && current->arg==c->id))) return bad(C_MUTEX_MISUSE);
    Word holder=lock_owner();
    if (op==C_MUTEX_DROP) {
        if (current || c->pins || c->holder) return bad(C_MUTEX_MISUSE);
        c->id=0;
        return 1;
    }
    if (op==C_LOCK) {
        /* Single-lock discipline excludes inter-cell cycles in this profile. */
        for (Word i=0;i<cell_count;++i) if (cells[i].holder==holder) return bad(C_MUTEX_MISUSE);
        while (c->holder) {
            if (current && current->cancelled) return bad(C_CANCELLED);
            pthread_cond_wait(&changed,&registry_lock);
        }
        c->holder=holder;
        return 1;
    }
    if (c->holder!=holder) return bad(C_MUTEX_MISUSE);
    if (op==C_GET) return c->value;
    if (op==C_SET) { c->value=value; return 1; }
    c->holder=0;
    pthread_cond_broadcast(&changed);
    return 1;
}

static Word callback_op(Word op,Word frame,Word b,Word c,Word d) {
    if (!current || current->id!=frame || current->state!=C_RUNNING) return bad(C_INVALID_TASK);
    if (current->action) { current->broken=1; return bad(C_RUNTIME_VIOLATION); }
    switch (op) {
    case C_ARGUMENT: extra6=current->arg_extra; return current->arg;
    case C_PC: return current->pc;
    case C_LOAD:
    case C_STORE:
        if (b>=FRAME_WORDS) { current->broken=1; return bad(C_RUNTIME_VIOLATION); }
        if (op==C_STORE) { current->spills[b]=c; return 1; }
        return current->spills[b];
    case C_CHECK: return current->cancelled;
    case C_YIELD:
    case C_SUSPEND:
        for (Word i=0;i<cell_count;++i) if (cells[i].holder==current->id) {
            current->broken=1; return bad(C_MUTEX_MISUSE);
        }
        EACH_RECORD(View,v,views) if (v->id && v->custody==current->id) {
            current->broken=1; return bad(C_BORROW_CONFLICT);
        }
        EACH_RECORD(Buffer,b,buffers)
            if (b->owner && !b->provider && b->custody==current->id) {
                current->broken=1; return bad(C_BORROW_CONFLICT);
            }
        current->action=op;
        current->pc=b;
        return 1;
    case C_COMPLETE:
        if (!send_kind(c) || (c==C_U8 && b>255u)) {
            current->broken=1; return bad(C_WRONG_TYPE);
        }
        current->action=op;
        current->outcome=C_OK;
        current->result=b;
        current->result_kind=c;
        current->extra=d;
        return 1;
    case C_FAIL:
        current->action=op;
        current->outcome=C_TASK_ERROR;
        current->extra=b;
        return 1;
    default: return bad(C_RUNTIME_VIOLATION);
    }
}
static Word dispatch(Word op,Word a,Word b,Word c,Word d,Word e) {
    Task *t;
    Group *g;
    switch(op) {
    case C_GROUP: return open_group(a);
    case C_SPAWN: return spawn(a,b,c,d,e);
    case C_JOIN: return join_group(group_find(a));
    case C_GROUP_DROP: return drop_group(group_find(a));
    case C_AWAIT:
    case C_INSPECT:
    case C_RESULT: return observe_task(op,task_find(a));
    case C_CANCEL:
    case C_SIGNAL:
        t=task_find(a);
        if (!t || current) return bad(C_INVALID_TASK);
        if (t->state==C_DONE) return 1;
        if (op==C_CANCEL) t->cancelled=1;
        else if (t->state!=C_WAITING) t->permit=1;
        if (t->state==C_WAITING) enqueue(t);
        pthread_cond_broadcast(&changed);
        return 1;
    case C_RESULT_AT:
        g=group_find(a);
        if (!g || !g->joined || current) return bad(C_INVALID_GROUP);
        return b<g->count ? g->members[b] : bad(C_INVALID_TASK);
    case C_TASK_STATE:
        t=task_find(a);
        return t && !current ? t->state : bad(C_INVALID_TASK);
    case C_ARGUMENT: case C_PC: case C_LOAD: case C_STORE: case C_SUSPEND:
    case C_YIELD: case C_COMPLETE: case C_FAIL: case C_CHECK:
        return callback_op(op,a,b,c,d);
    case C_CHANNEL: return open_port(a,b);
    case C_SEND: case C_RECEIVE: case C_CLOSE: case C_DESTROY:
        return port_op(op,port_find(a),b,c);
    case C_MUTEX: return open_cell(a);
    case C_LOCK: case C_GET: case C_SET: case C_UNLOCK: case C_MUTEX_DROP:
        return cell_op(op,cell_find(a),b);
    case C_PEAK: return peak;
    case C_RELEASE_BUF: {
        Buffer *buffer=buffer_by_id(a);
        if (!buffer || buffer->custody!=actor()) {
            extra6=R5_STALE_RESOURCE; return bad(C_WRONG_TYPE);
        }
        Provider *p=provider_by_id(buffer->provider);
        if (!p || p->kind==R5_ARENA) { extra6=R5_WRONG_PROVIDER; return bad(C_WRONG_TYPE); }
        if (has_loans(a)) { extra6=R5_BORROW_CONFLICT; return bad(C_BORROW_CONFLICT); }
        if (drop_buffer(a,actor())) return 1;
        extra6=last_status;
        return bad(C_RUNTIME_VIOLATION);
    }
    case C_WORKERS: return start_workers() ? nworkers : bad(C_REGISTRATION_FAILED);
    case C_SHUTDOWN:
        if (current || stopping) return bad(C_RUNTIME_VIOLATION);
        for (Word i=0;i<group_count;++i) if (groups[i].id) return bad(C_INVALID_GROUP);
        for (Word i=0;i<port_count;++i) if (ports[i].id) return bad(C_RUNTIME_VIOLATION);
        for (Word i=0;i<cell_count;++i) if (cells[i].id) return bad(C_MUTEX_MISUSE);
        if (!trim_metadata()) return bad(C_RUNTIME_VIOLATION);
        stopping=1;
        pthread_cond_broadcast(&changed);
        pthread_mutex_unlock(&registry_lock);
        for (Word i=0;i<nworkers;++i) pthread_join(threads[i],NULL);
        pthread_mutex_lock(&registry_lock);
        free(threads); threads=NULL;
        free(ready); ready=NULL;
        free(cells); cells=NULL;
        free(ports); ports=NULL;
        free(tasks); tasks=NULL;
        free(groups); groups=NULL;
        queue_head=queue_count=group_count=task_count=port_count=cell_count=0;
        nworkers=stopping=peak=0;
        return 1;
    default: return bad(C_RUNTIME_VIOLATION);
    }
}
Word aura_r6(Word op,Word a,Word b,Word c,Word d,Word e) {
    if (op==C_STATUS) return status6;
    if (op==C_EXTRA) return extra6;
    pthread_mutex_lock(&registry_lock);
    status6=C_OK;
    extra6=0;
    Word out=stopping ? bad(C_RUNTIME_VIOLATION) :
             configure() ? dispatch(op,a,b,c,d,e) : bad(C_RESOURCE_LIMIT);
    pthread_mutex_unlock(&registry_lock);
    return out;
}
