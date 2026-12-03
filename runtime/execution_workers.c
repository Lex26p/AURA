/* The application owns dispatch, continuations, registration and completion.
 * This provider creates a joined pthread team and exposes wait/notify and
 * sealed input. The start gate makes a partially created team unobservable. */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>

typedef void (*AuraStep)(uint64_t *, const uint64_t **);
typedef struct {
    pthread_mutex_t gate;
    pthread_cond_t changed;
    int start;
    AuraStep entry;
} Team;
typedef struct {
    Team *team;
    pthread_t thread;
    uint64_t index, result;
} Worker;

static pthread_mutex_t wake_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake_event = PTHREAD_COND_INITIALIZER;
static uint64_t wake_generation;
static _Thread_local int is_worker;
static uint64_t *snapshot;
static size_t snapshot_words;
static int sealed, running, trace_fd = -1;

static void require(int ok) { if (!ok) _exit(78); }
static uint64_t nanos(clockid_t clock) {
    struct timespec now;
    require(clock_gettime(clock, &now) == 0);
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

uint64_t aura_exec_worker_cpu(void) { return nanos(CLOCK_THREAD_CPUTIME_ID); }
uint64_t aura_exec_worker_trace(uint64_t task, uint64_t phase) {
    if (trace_fd < 0) return 0;
    uint64_t row[] = { task, phase, (uint64_t)syscall(SYS_gettid),
                       nanos(CLOCK_MONOTONIC), nanos(CLOCK_THREAD_CPUTIME_ID) };
    ssize_t sent;
    do { sent = write(trace_fd, row, sizeof row); } while (sent < 0 && errno == EINTR);
    require(sent == sizeof row);
    return 0;
}

uint64_t aura_exec_group_epoch(void) {
    pthread_mutex_lock(&wake_lock);
    uint64_t value = wake_generation;
    pthread_mutex_unlock(&wake_lock);
    return value;
}
uint64_t aura_exec_group_notify(void) {
    pthread_mutex_lock(&wake_lock);
    require(wake_generation != UINT64_MAX);
    ++wake_generation;
    pthread_cond_broadcast(&wake_event);
    pthread_mutex_unlock(&wake_lock);
    return 0;
}
uint64_t aura_exec_group_wait(uint64_t observed) {
    pthread_mutex_lock(&wake_lock);
    while (wake_generation == observed) pthread_cond_wait(&wake_event, &wake_lock);
    pthread_mutex_unlock(&wake_lock);
    return 0;
}

uint64_t aura_exec_snapshot_open(uint64_t words) {
    require(!is_worker && !running && !snapshot);
    if (words > PTRDIFF_MAX / sizeof(uint64_t)) return 0;
    snapshot = calloc(words ? words : 1, sizeof(uint64_t));
    if (!snapshot) return 0;
    snapshot_words = words;
    return 1;
}
uint64_t aura_exec_snapshot_set(uint64_t index, uint64_t value) {
    require(!is_worker && !running && !sealed && index < snapshot_words);
    snapshot[index] = value;
    return 0;
}
uint64_t aura_exec_snapshot_seal(void) {
    require(!is_worker && !running && snapshot && !sealed);
    sealed = 1;
    return 0;
}
uint64_t aura_exec_snapshot_get(uint64_t index) {
    require(sealed && index < snapshot_words);
    return snapshot[index];
}
uint64_t aura_exec_snapshot_close(void) {
    require(!is_worker && !running);
    free(snapshot);
    snapshot = NULL;
    snapshot_words = 0;
    sealed = 0;
    return 0;
}

static void *enter(void *ptr) {
    Worker *w = ptr;
    Team *team = w->team;
    pthread_mutex_lock(&team->gate);
    while (!team->start) pthread_cond_wait(&team->changed, &team->gate);
    int start = team->start;
    pthread_mutex_unlock(&team->gate);
    if (start > 0) {
        const uint64_t *arg = &w->index;
        is_worker = 1;
        team->entry(&w->result, &arg);
    }
    return NULL;
}

uint64_t aura_exec_run(uint64_t count, AuraStep entry) {
    if (is_worker || running || !count || count > PTRDIFF_MAX / sizeof(Worker)) return EINVAL;
    Worker *workers = calloc(count, sizeof *workers);
    if (!workers) return ENOMEM;
    const char *fd_text = getenv("AURA_WORKER_TRACE_FD");
    trace_fd = -1;
    if (fd_text) {
        char *end = NULL;
        errno = 0;
        long fd = strtol(fd_text, &end, 10);
        if (errno || !*fd_text || *end || fd < 3 || fd > INT_MAX) {
            free(workers);
            return EINVAL;
        }
        trace_fd = (int)fd;
    }
    Team team = { .gate = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
                  .entry = entry };
    uint64_t started = 0;
    int error = 0;
    running = 1;
    while (started < count) {
        Worker *w = &workers[started];
        w->team = &team;
        w->index = started;
        error = pthread_create(&w->thread, NULL, enter, w);
        if (error) break;
        ++started;
    }
    pthread_mutex_lock(&team.gate);
    team.start = error ? -1 : 1;
    pthread_cond_broadcast(&team.changed);
    pthread_mutex_unlock(&team.gate);
    uint64_t result = (uint64_t)error;
    for (uint64_t i = 0; i < started; ++i) {
        require(pthread_join(workers[i].thread, NULL) == 0);
        if (!result) result = workers[i].result;
    }
    pthread_cond_destroy(&team.changed);
    pthread_mutex_destroy(&team.gate);
    running = 0;
    trace_fd = -1;
    free(workers);
    return result;
}
