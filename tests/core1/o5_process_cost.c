/* The small native parent keeps Python's resident set out of the child's
   wait4 high-water mark. Only fork/exec to wait4 belongs to the wall clock. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t ns(struct timeval t) {
    return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_usec * 1000;
}

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) _exit(120);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc != 2) return 121;
    uint64_t start = now();
    pid_t child = fork();
    if (child < 0) return 122;
    if (child == 0) {
        alarm(15);
        execl(argv[1], argv[1], (char *)NULL);
        _exit(123);
    }
    struct rusage used;
    int status;
    pid_t completed;
    do { completed = wait4(child, &status, 0, &used); } while (completed < 0 && errno == EINTR);
    uint64_t elapsed = now() - start;
    if (completed != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 124;
    fprintf(stderr, "%" PRIu64 " %" PRIu64 " %" PRIu64 " %ld %ld %ld\n", elapsed,
            ns(used.ru_utime), ns(used.ru_stime), used.ru_maxrss, used.ru_nvcsw, used.ru_nivcsw);
    return 0;
}
