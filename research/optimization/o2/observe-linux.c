/* Measure regular-file reads and actual tool execs in a diagnostic Linux run. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum tool { OTHER, AS, LD };
struct process {
    pid_t pid;
    enum tool tool;
    uint64_t since;
    int pending;
    struct process *next;
};
static struct process *children;
static uint64_t reads, bytes, empty_reads, transfer_calls, transfer_bytes, execs[3], tool_ns[3];

static void fail(const char *where) { perror(where); exit(125); }

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) fail("clock_gettime");
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static struct process *process(pid_t pid) {
    for (struct process *p = children; p; p = p->next)
        if (p->pid == pid) return p;
    struct process *p = calloc(1, sizeof(*p));
    if (!p) fail("calloc");
    p->pid = pid; p->next = children; children = p;
    return p;
}

static void stop_tool(struct process *p) {
    if (p->tool != OTHER) tool_ns[p->tool] += now() - p->since;
    p->tool = OTHER;
}

static void tool_exec(struct process *p) {
    char proc[64], path[4096];
    snprintf(proc, sizeof(proc), "/proc/%d/exe", p->pid);
    ssize_t size = readlink(proc, path, sizeof(path)-1);
    if (size < 0) fail("readlink exe");
    path[size] = 0;
    const char *name = strrchr(path, '/');
    name = name ? name+1 : path;
    const char *last = strrchr(name, '-');
    const char *tool = last ? last+1 : name;
    stop_tool(p);
    if (!strcmp(tool,"as")) p->tool = AS;
    else if (!strcmp(tool,"ld") || !strcmp(tool,"ld.bfd") || !strcmp(tool,"ld.gold")) p->tool = LD;
    execs[p->tool]++;
    p->since = now();
}

#define ON_READ(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE)
static void watch_reads(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        ON_READ(SYS_read), ON_READ(SYS_pread64), ON_READ(SYS_readv),
        ON_READ(SYS_preadv), ON_READ(SYS_preadv2),
        ON_READ(SYS_sendfile), ON_READ(SYS_copy_file_range), ON_READ(SYS_splice),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog = {.len=sizeof(code)/sizeof(code[0]), .filter=code};
    if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) || prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&prog)) fail("read monitor");
}

static int on_regular(int pid, int fd) {
    char name[80];
    struct stat st;
    snprintf(name, sizeof(name), "/proc/%d/fd/%d", pid, fd);
    if (!stat(name,&st)) return S_ISREG(st.st_mode);
    if (errno == ENOENT) return 0; /* unsuccessful read on a closed descriptor */
    fail("stat descriptor"); return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr,"usage: observe-linux RESULT.json COMMAND [ARGS...]\n"); return 2; }
    pid_t root = fork();
    if (root < 0) fail("fork");
    if (!root) {
        if (ptrace(PTRACE_TRACEME,0,0,0) < 0) fail("TRACEME");
        raise(SIGSTOP);
        watch_reads();
        execvp(argv[2], argv+2); fail("execvp");
    }
    int status, result=125;
    if (waitpid(root,&status,0) != root || !WIFSTOPPED(status)) fail("initial stop");
    long options = PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC |
                   PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACESECCOMP;
    if (ptrace(PTRACE_SETOPTIONS,root,0,options) || ptrace(PTRACE_CONT,root,0,0)) fail("trace options");
    for (;;) {
        pid_t pid = waitpid(-1,&status,__WALL);
        if (pid < 0) { if (errno==ECHILD) break; if (errno==EINTR) continue; fail("waitpid"); }
        struct process *p = process(pid);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            stop_tool(p);
            if (pid == root) result = WIFEXITED(status) ? WEXITSTATUS(status) : 128+WTERMSIG(status);
            struct process **slot = &children;
            while (*slot != p) slot = &(*slot)->next;
            *slot = p->next; free(p);
            continue;
        }
        const unsigned event = (unsigned)status >> 16;
        const int sig = WSTOPSIG(status);
        int pass = 0;
        if (event == PTRACE_EVENT_EXEC) tool_exec(p);
        else if (event == PTRACE_EVENT_SECCOMP) {
            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS,pid,0,&regs)) fail("GETREGS entry");
            int transfer = regs.orig_rax==SYS_sendfile || regs.orig_rax==SYS_copy_file_range || regs.orig_rax==SYS_splice;
            int fd = regs.orig_rax==SYS_sendfile ? (int)regs.rsi : (int)regs.rdi;
            p->pending = on_regular(pid,fd) ? (transfer ? 2 : 1) : 0;
        } else if (sig == (SIGTRAP|0x80)) {
            struct user_regs_struct regs;
            if (!p->pending || ptrace(PTRACE_GETREGS,pid,0,&regs)) fail("GETREGS exit");
            if ((long)regs.rax >= 0) {
                reads++; bytes+=regs.rax; empty_reads+=(regs.rax==0);
                if (p->pending==2) { transfer_calls++; transfer_bytes+=regs.rax; }
            }
            p->pending = 0;
        } else if (!event && sig != SIGSTOP) pass = sig;
        if (ptrace(p->pending ? PTRACE_SYSCALL : PTRACE_CONT,pid,0,pass) && errno!=ESRCH) fail("resume");
    }
    FILE *file = fopen(argv[1],"w");
    if (!file) fail("result");
    fprintf(file,"{\"regularReadCalls\":%llu,\"logicalReadBytes\":%llu,\"regularEOFReads\":%llu,"
                 "\"kernelTransferCalls\":%llu,\"kernelTransferBytes\":%llu,"
                 "\"gnuAsExecs\":%llu,\"gnuLdExecs\":%llu,\"gnuAsLifetimeNs\":%llu,\"gnuLdLifetimeNs\":%llu}\n",
            (unsigned long long)reads,(unsigned long long)bytes,(unsigned long long)empty_reads,
            (unsigned long long)transfer_calls,(unsigned long long)transfer_bytes,
            (unsigned long long)execs[AS],(unsigned long long)execs[LD],
            (unsigned long long)tool_ns[AS],(unsigned long long)tool_ns[LD]);
    if (fclose(file)) fail("flush result");
    return result;
}
