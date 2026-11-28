#include "allocation.h"

#if !defined(__linux__) || !defined(__x86_64__)
#error "allocation/1 requires Linux x86-64"
#endif

typedef uint32_t Word;
typedef uint64_t Wide;
typedef unsigned char Byte;
enum { MAX_PROVIDERS = 32, MAX_BUFFERS = 512, MAX_VIEWS = 1024, MAX_POOL_SLOTS = 256 };
enum { PAGE_BYTES = 4096 };

typedef struct {
    Word id, kind, limit, slots, slot_bytes;
    Wide used, stride, mapping_bytes;
    Byte *mapping;
    Byte occupied[MAX_POOL_SLOTS];
} Provider;

typedef struct {
    Word token, bytes, slot;
    Byte *data;
} Block;

typedef struct {
    Word owner, provider, width, align, length, capacity;
    Block block;
} Buffer;

typedef struct {
    Word id, owner, parent, start, end, writable, children;
} View;

static Provider providers[MAX_PROVIDERS];
static Buffer buffers[MAX_BUFFERS];
static View views[MAX_VIEWS];
static Word last_status, last_right;
/* Tokens share a process-wide namespace and are never recycled, even after
   metadata table or pool slot reuse. At exhaustion creation fails closed. */
static Word issued;

static Word fail(Word status) {
    last_status = status;
    return 0;
}

static Word token(void) {
    if (issued == UINT32_MAX) return fail(R5_PROVIDER_REFUSED);
    return ++issued;
}

static Wide align_up(Wide value, Word alignment) {
    return (value + alignment - 1) & ~(Wide)(alignment - 1);
}

static int valid_width(Word width) { return width == 1 || width == 4; }

/* The only OS boundary. No application operation accepts a raw address. */
static Byte *map_bytes(Wide count) {
    long result;
    register long flags __asm__("r10") = 0x22; /* MAP_PRIVATE | MAP_ANONYMOUS */
    register long fd __asm__("r8") = -1;
    register long offset __asm__("r9") = 0;
    __asm__ volatile("syscall" : "=a"(result)
                     : "0"(9L), "D"(0L), "S"(count), "d"(3L),
                       "r"(flags), "r"(fd), "r"(offset)
                     : "rcx", "r11", "memory");
    if ((unsigned long)result >= (unsigned long)-4095L) {
        fail(result == -12 ? R5_OUT_OF_MEMORY : R5_PROVIDER_REFUSED);
        return 0;
    }
    return (Byte *)result;
}

static int unmap_bytes(Byte *base, Wide count) {
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "0"(11L), "D"(base), "S"(count)
                     : "rcx", "r11", "memory");
    if (result) { fail(R5_PROVIDER_REFUSED); return 0; }
    return 1;
}

static Provider *provider_by_id(Word id) {
    if (id) for (Word i = 0; i < MAX_PROVIDERS; ++i)
        if (providers[i].id == id) return providers+i;
    fail(R5_STALE_RESOURCE);
    return 0;
}

static Buffer *buffer_by_id(Word owner) {
    if (owner) for (Word i = 0; i < MAX_BUFFERS; ++i)
        if (buffers[i].owner == owner) return buffers+i;
    fail(R5_STALE_RESOURCE);
    return 0;
}

static View *view_by_id(Word id) {
    if (id) for (Word i = 0; i < MAX_VIEWS; ++i)
        if (views[i].id == id) return views+i;
    fail(R5_STALE_RESOURCE);
    return 0;
}

static Buffer *free_buffer(void) {
    for (Word i = 0; i < MAX_BUFFERS; ++i)
        if (!buffers[i].owner) return buffers+i;
    fail(R5_PROVIDER_REFUSED);
    return 0;
}

static Word provider_create(Word kind, Word limit, Word class_bytes) {
    if (kind != R5_HEAP && !limit) return fail(R5_INVALID_SIZE);
    if (kind == R5_POOL && !class_bytes) return fail(R5_INVALID_SIZE);
    if (kind == R5_POOL && limit > MAX_POOL_SLOTS) return fail(R5_PROVIDER_REFUSED);
    Provider *p = 0;
    for (Word i = 0; i < MAX_PROVIDERS; ++i)
        if (!providers[i].id) { p = providers+i; break; }
    if (!p) return fail(R5_PROVIDER_REFUSED);
    Word id = token();
    if (!id) return 0;
    Wide stride = kind == R5_POOL ? align_up(class_bytes, PAGE_BYTES) : 0;
    Wide total = kind == R5_POOL ? stride * limit : kind == R5_ARENA ? limit : 0;
    if (total > UINT32_MAX) return fail(R5_SIZE_OVERFLOW);
    Byte *mapping = total ? map_bytes(total) : 0;
    if (total && !mapping) return 0;
    *p = (Provider){.id=id, .kind=kind, .limit=limit,
                    .slots=kind==R5_POOL ? limit : 0, .slot_bytes=class_bytes,
                    .stride=stride, .mapping_bytes=total, .mapping=mapping};
    return id;
}

static int has_loans(Word owner) {
    for (Word i = 0; i < MAX_VIEWS; ++i)
        if (views[i].id && views[i].owner == owner) return 1;
    return 0;
}

static int conflict(Word owner, Word start, Word end, Word writable) {
    if (start == end) return 0;
    for (Word i = 0; i < MAX_VIEWS; ++i) {
        View *v = views+i;
        if (v->id && v->owner == owner && (v->writable || writable) &&
            v->start < v->end && start < v->end && v->start < end) return 1;
    }
    return 0;
}

static Word provider_end(Provider *p, int reset) {
    if (reset && p->kind != R5_ARENA) return fail(R5_PROVIDER_REFUSED);
    int live = 0;
    for (Word i = 0; i < MAX_BUFFERS; ++i) {
        if (buffers[i].owner && buffers[i].provider == p->id) {
            live = 1;
            if (has_loans(buffers[i].owner)) return fail(R5_BORROW_CONFLICT);
        }
    }
    if (live) return fail(R5_LIVE_RESOURCES);
    if (reset) { p->used = 0; return 1; }
    if (p->mapping && !unmap_bytes(p->mapping, p->mapping_bytes)) return 0;
    p->id = 0;
    return 1;
}

/* Prepare and commit run in the same synchronous operation. Preparing a
   pool slot or arena tail does not mutate provider state. The heap's fresh
   mapping stays private until commit. */
static int prepare(Provider *p, Word bytes, Word alignment, Block *out) {
    if (!bytes) return 1;
    out->bytes = bytes;
    out->token = token();
    if (!out->token) return 0;
    if (p->kind == R5_HEAP) {
        if (p->limit && p->used + bytes > p->limit) return fail(R5_OUT_OF_MEMORY);
        out->data = map_bytes(bytes);
        return out->data != 0;
    }
    if (p->kind == R5_ARENA) {
        Wide offset = align_up(p->used, alignment);
        if (offset + bytes > p->limit) return fail(R5_ARENA_EXHAUSTED);
        out->data = p->mapping + offset;
        return 1;
    }
    if (bytes > p->slot_bytes) return fail(R5_INSUFFICIENT_CAPACITY);
    for (Word i = 0; i < p->slots; ++i) {
        if (!p->occupied[i]) {
            out->slot = i;
            out->data = p->mapping + p->stride * i;
            return 1;
        }
    }
    return fail(R5_POOL_EXHAUSTED);
}

static void commit(Provider *p, const Block *b) {
    if (!b->token) return;
    if (p->kind == R5_ARENA) {
        p->used = (Wide)(b->data - p->mapping) + b->bytes;
    } else {
        p->used += b->bytes;
        if (p->kind == R5_POOL) p->occupied[b->slot] = 1;
    }
}

static int release(Provider *p, const Block *b) {
    if (!b->token || p->kind == R5_ARENA) return 1;
    if (p->kind == R5_HEAP && !unmap_bytes(b->data, b->bytes)) return 0;
    if (p->kind == R5_POOL) p->occupied[b->slot] = 0;
    p->used -= b->bytes;
    return 1;
}

static Word buffer_new(Provider *p, Word width, Word capacity, Word alignment) {
    if (!valid_width(width)) return fail(R5_ELEMENT_TYPE_MISMATCH);
    if (alignment < width || alignment > PAGE_BYTES || (alignment & (alignment-1)))
        return fail(R5_INVALID_ALIGNMENT);
    if (capacity > UINT32_MAX / width) return fail(R5_SIZE_OVERFLOW);
    Buffer *b = free_buffer();
    if (!b) return 0;
    Word owner = token();
    if (!owner) return 0;
    Block data = {0};
    if (!prepare(p, capacity*width, alignment, &data)) return 0;
    commit(p, &data);
    *b = (Buffer){.owner=owner, .provider=p->id, .width=width, .align=alignment,
                  .length=0, .capacity=capacity, .block=data};
    return owner;
}

static Word resize(Buffer *b, Word capacity) {
    if (!b->provider) return fail(R5_PROVIDER_REFUSED);
    if (capacity == b->capacity) return 1;
    if (has_loans(b->owner)) return fail(R5_BORROW_CONFLICT);
    if (capacity < b->length) return fail(R5_INSUFFICIENT_CAPACITY);
    if (capacity > UINT32_MAX / b->width) return fail(R5_SIZE_OVERFLOW);
    Provider *p = provider_by_id(b->provider);
    if (!p) return 0;
    Block fresh = {0};
    if (!prepare(p, capacity*b->width, b->align, &fresh)) return 0;
    Word count = b->length * b->width;
    for (Word i = 0; i < count; ++i) fresh.data[i] = b->block.data[i];
    if (!release(p, &b->block)) {
        if (p->kind == R5_HEAP && fresh.data) unmap_bytes(fresh.data, fresh.bytes);
        return 0;
    }
    commit(p, &fresh);
    b->block = fresh;
    b->capacity = capacity;
    return 1;
}

static Word buffer_free(Buffer *b, Word provider) {
    if (!provider || provider != b->provider) return fail(R5_WRONG_PROVIDER);
    if (has_loans(b->owner)) return fail(R5_BORROW_CONFLICT);
    Provider *p = provider_by_id(provider);
    if (!p || !release(p, &b->block)) return 0;
    b->owner = 0;
    return 1;
}

static Word read_at(Buffer *b, Word index) {
    if (b->width == 1) return b->block.data[index];
    return ((Word *)b->block.data)[index];
}

static Word write_at(Buffer *b, Word index, Word value) {
    if (b->width == 1) {
        if (value > UINT8_MAX) return fail(R5_ELEMENT_TYPE_MISMATCH);
        b->block.data[index] = (Byte)value;
    } else {
        ((Word *)b->block.data)[index] = value;
    }
    return 1;
}

static Word buffer_op(Word op, Buffer *b, Word arg, Word value) {
    switch (op) {
    case R5_LEN: return b->length;
    case R5_CAP: return b->capacity;
    case R5_EMPTY: return b->length == 0;
    case R5_RESIZE: return resize(b,arg);
    case R5_FREE: return buffer_free(b,arg);
    case R5_IDENTITY: return b->block.token;
    case R5_MOVE: {
        if (!b->provider) return fail(R5_PROVIDER_REFUSED);
        if (has_loans(b->owner)) return fail(R5_BORROW_CONFLICT);
        Word new_owner = token();
        if (new_owner) b->owner = new_owner;
        return new_owner;
    }
    case R5_STACK_END:
        if (b->provider) return fail(R5_WRONG_PROVIDER);
        if (has_loans(b->owner)) return fail(R5_BORROW_CONFLICT);
        b->owner = 0;
        return 1;
    case R5_PUSH:
        if (!b->provider) return fail(R5_PROVIDER_REFUSED);
        if (b->length == b->capacity) return fail(R5_INSUFFICIENT_CAPACITY);
        if (!write_at(b,b->length,arg)) return 0;
        ++b->length;
        return 1;
    case R5_POP:
        if (!b->provider) return fail(R5_PROVIDER_REFUSED);
        if (!b->length) return fail(R5_BOUNDS);
        for (Word i=0; i<MAX_VIEWS; ++i)
            if (views[i].id && views[i].owner==b->owner && views[i].end==b->length)
                return fail(R5_BORROW_CONFLICT);
        return read_at(b,--b->length);
    case R5_READ:
    case R5_WRITE:
        if (arg >= b->length) return fail(R5_BOUNDS);
        if (conflict(b->owner,arg,arg+1,op==R5_WRITE)) return fail(R5_BORROW_CONFLICT);
        return op==R5_WRITE ? write_at(b,arg,value) : read_at(b,arg);
    default: return fail(R5_PROVIDER_REFUSED);
    }
}

static View *free_view(const View *except) {
    for (Word i = 0; i < MAX_VIEWS; ++i)
        if (!views[i].id && views+i != except) return views+i;
    fail(R5_PROVIDER_REFUSED);
    return 0;
}

static Word borrow(Buffer *b, View *parent, Word start, Word end, Word mode) {
    if (mode > 1) return fail(R5_PROVIDER_REFUSED);
    Word length = parent ? parent->end - parent->start : b->length;
    if (start > end || end > length) return fail(R5_BOUNDS);
    if (parent) {
        if ((parent->writable && parent->children) || (mode && !parent->writable))
            return fail(R5_BORROW_CONFLICT);
        start += parent->start;
        end += parent->start;
    } else if (conflict(b->owner,start,end,mode)) {
        return fail(R5_BORROW_CONFLICT);
    }
    View *v = free_view(0);
    if (!v) return 0;
    Word id = token();
    if (!id) return 0;
    *v = (View){.id=id,.owner=b->owner,.parent=parent ? parent->id : 0,
                .start=start,.end=end,.writable=mode};
    if (parent) ++parent->children;
    return id;
}

static Word split(View *v, Word mid) {
    if (!v->writable || v->children) return fail(R5_BORROW_CONFLICT);
    if (mid > v->end - v->start) return fail(R5_BOUNDS);
    View *left=free_view(0);
    if (!left) return 0;
    View *right=free_view(left);
    if (!right) return 0;
    Word left_id=token(), right_id=token();
    if (!left_id || !right_id) return 0;
    Word pivot=v->start+mid;
    *left=(View){.id=left_id,.owner=v->owner,.parent=v->id,.start=v->start,.end=pivot,.writable=1};
    *right=(View){.id=right_id,.owner=v->owner,.parent=v->id,.start=pivot,.end=v->end,.writable=1};
    v->children=2;
    last_right=right_id;
    return left_id;
}

static Word view_op(Word op, View *v, Word arg, Word value) {
    if (op == R5_END) {
        if (v->children) return fail(R5_BORROW_CONFLICT);
        if (v->parent) {
            View *parent = view_by_id(v->parent);
            if (!parent) return 0;
            --parent->children;
        }
        v->id = 0;
        return 1;
    }
    if (op == R5_SPLIT) return split(v,arg);
    if (v->writable && v->children) return fail(R5_BORROW_CONFLICT);
    Word length=v->end-v->start;
    if (op == R5_VLEN) return length;
    if (op == R5_VEMPTY) return !length;
    if (op == R5_VWRITE && !v->writable) return fail(R5_BORROW_CONFLICT);
    if (arg >= length) return fail(R5_BOUNDS);
    Buffer *b=buffer_by_id(v->owner);
    if (!b) return 0;
    return op==R5_VREAD ? read_at(b,v->start+arg) : write_at(b,v->start+arg,value);
}

Word aura_r5(Word op, Word a, Word b, Word c, Word d, Word e) {
    (void)e;
    if (op == R5_STATUS) return last_status;
    if (op == R5_RIGHT) return last_right;
    if (op == R5_ABORT) {
        /* Compiler-only exit for an inconsistent implicit obligation. Keep
           normal provider failures on the application's typed Result path. */
        long exit_status = last_status ? 128 + last_status : 127;
        __asm__ volatile("syscall" : : "a"(60L), "D"(exit_status) : "rcx", "r11", "memory");
        __builtin_unreachable();
    }
    last_status=R5_OK;
    last_right=0;
    if (op>=R5_HEAP && op<=R5_ARENA) return provider_create(op,a,b);
    if ((op>=R5_RESET && op<=R5_NEW) || op==R5_PROBE) {
        Provider *p=provider_by_id(a);
        if (!p) return 0;
        if (op==R5_RESET || op==R5_CLOSE) return provider_end(p,op==R5_RESET);
        if (op==R5_USAGE) {
            if (p->used>UINT32_MAX) return fail(R5_SIZE_OVERFLOW);
            return (Word)p->used;
        }
        if (op==R5_NEW) return buffer_new(p,b,c,d);
        for (Word i=0; b && i<MAX_BUFFERS; ++i)
            if (buffers[i].owner && buffers[i].block.token==b)
                return buffers[i].provider==p->id ? 1 : fail(R5_WRONG_PROVIDER);
        return fail(R5_STALE_RESOURCE);
    }
    if ((op>=R5_LEN && op<=R5_IDENTITY) || op==R5_BORROW || op==R5_STACK_END) {
        Buffer *owner=buffer_by_id(a);
        if (!owner) return 0;
        if (op==R5_BORROW) return borrow(owner,0,b,c,d);
        return buffer_op(op,owner,b,c);
    }
    if (op>=R5_SUB && op<=R5_VWRITE) {
        View *v=view_by_id(a);
        if (!v) return 0;
        if (op==R5_SUB) {
            Buffer *owner=buffer_by_id(v->owner);
            return owner ? borrow(owner,v,b,c,d) : 0;
        }
        return view_op(op,v,b,c);
    }
    return fail(R5_PROVIDER_REFUSED);
}

/* Only compiler-generated calls use this private borrowed-stack entry point.
   A stack owner has no provider and cannot be resized, freed or moved. */
Word aura_r5_stack(void *base, Word length, Word width) {
    last_status=R5_OK;
    last_right=0;
    if (!valid_width(width)) return fail(R5_ELEMENT_TYPE_MISMATCH);
    if (!base || (uintptr_t)base % width) return fail(R5_INVALID_ALIGNMENT);
    if (length > UINT32_MAX/width) return fail(R5_SIZE_OVERFLOW);
    Buffer *b=free_buffer();
    if (!b) return 0;
    Word id=token();
    if (!id) return 0;
    *b=(Buffer){.owner=id,.width=width,.align=width,.length=length,
                .capacity=length,.block={.data=base,.bytes=length*width}};
    return id;
}
