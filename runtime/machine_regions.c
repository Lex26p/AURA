/* R14 extension of the single process-local R13 ownership registry. */
#include "regions.c"

void aura_machine_access(RWord *out,RWord id,RWord offset,RWord bytes,RWord rights) {
    Resource *r=lookup(id);
    RWord status=active(r,MAPPING);
    if (!status) {
        if (!rights || rights>5 || (r->rights&rights)!=rights) status=R_PERMISSION;
        else if (bytes>UINT64_MAX-offset) status=R_OVERFLOW;
        else if (offset>r->bytes || bytes>r->bytes-offset) status=R_BOUNDS;
    }
    *out=status;
}

void aura_machine_protect(RWord *out,RWord id,RWord rights) {
    Resource *r=lookup(id);
    RWord status=active(r,MAPPING);
    if (!status) {
        if (r->file_id || (rights!=1 && rights!=3 && rights!=5)) status=R_PERMISSION;
        else if (r->rights!=rights) {
            /* Only the unique, writable staging image may publish a final mode. */
            if (r->rights!=3) status=R_PERMISSION;
            else if (r->generation==UINT64_MAX) status=R_OVERFLOW;
            else {
                long rc=kernel(10,(long)r->base,r->bytes,rights,0,0,0);
                if (failed(rc)) status=linux_error(rc);
                else { r->rights=rights; r->generation++; }
            }
        }
    }
    *out=status;
}

typedef struct { RWord status,bytes,error; } IoResult;

/* File I/O cannot mutate or observe data behind an incompatible mapped loan,
   including a map issued through another fd of the same underlying file. */
static int busy_backing(const Resource *file,const struct stat *info,int write) {
    for (Block *b=&first;b;b=b->next)
        for (size_t i=0;i<24;i++) {
            Resource *r=&b->rows[i];
            if (r->id && r->kind==MAPPING && r->file_id &&
                (r->file_id==file->id || (r->device==(RWord)info->st_dev && r->inode==(RWord)info->st_ino)) &&
                (write || (r->rights&2))) return 1;
        }
    return 0;
}

void aura_machine_file_io(IoResult *out,RWord id,const RegionView *view,RWord count,RWord offset,RWord nr) {
    Resource *file=lookup(id);
    const int write=nr==1 || nr==18;
    const int positional=nr==17 || nr==18;
    *out=(IoResult){.status=active(file,FILE_OWNER)};
    if (out->status) return;
    if ((nr!=0 && nr!=1 && nr!=17 && nr!=18) || (write && !(file->rights&2))) {
        out->status=R_PERMISSION;
        return;
    }
    if (count>PTRDIFF_MAX || (positional && (offset>PTRDIFF_MAX || count>PTRDIFF_MAX-offset))) {
        out->status=R_OVERFLOW;
        return;
    }
    if (count>view->bytes) { out->status=R_BOUNDS; return; }
    struct stat info;
    long n=kernel(5,file->fd,(long)&info,0,0,0,0);
    if (!failed(n)) {
        if (busy_backing(file,&info,write)) { out->status=R_BORROWED; return; }
        n=kernel(nr,file->fd,(long)view->address,count,offset,0,0);
    }
    if (failed(n)) { out->status=linux_error(n); out->error=-n; }
    else out->bytes=(RWord)n;
}
