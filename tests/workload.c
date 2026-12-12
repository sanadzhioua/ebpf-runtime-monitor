/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum operation { EXECVE, OPENAT, MPROTECT, PTRACE };

static int exercise(enum operation operation, const char *path, void *page, size_t size)
{
    switch (operation) {
    case EXECVE: {
        const char *const missing = "/proc/self/runtime-monitor-missing-fixture";
        const char *const args[] = {missing, NULL};
        const char *const env[] = {NULL};

        return syscall(SYS_execve, missing, args, env) == -1 && errno == ENOENT ? 0 : -1;
    }
    case OPENAT: {
        int fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);

        return fd >= 0 ? close(fd) : -1;
    }
    case MPROTECT:
        return syscall(SYS_mprotect, page, size, PROT_READ);
    case PTRACE:
        /* An invalid request with PID 0 creates an entry event without tracing a task. */
        return syscall(SYS_ptrace, -1L, 0L, 0L, 0L) == -1 ? 0 : -1;
    }
    return -1;
}

int main(int argc, char **argv)
{
    const char *const modes[] = {"execve", "openat", "mprotect", "ptrace"};
    struct timespec start, end;
    enum operation operation;
    void *page = NULL;
    size_t size = 0;
    char *remaining;

    if (argc < 3 || argc > 4)
        goto usage;
    for (operation = EXECVE; operation <= PTRACE; operation++) {
        if (strcmp(argv[1], modes[operation]) == 0)
            break;
    }
    errno = 0;
    long iterations = strtol(argv[2], &remaining, 10);
    if (operation > PTRACE || errno || *remaining || iterations < 1 ||
        ((operation == OPENAT) != (argc == 4)))
        goto usage;
    if (operation == MPROTECT) {
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0)
            return 1;
        size = page_size;
        page = mmap(NULL, size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) {
            perror("mmap");
            return 1;
        }
    }

    if (exercise(operation, argv[3], page, size) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        perror("prepare workload");
        return 1;
    }
    for (long i = 0; i < iterations; i++) {
        if (exercise(operation, argv[3], page, size) != 0) {
            perror("exercise workload");
            return 1;
        }
    }
    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0) {
        perror("read monotonic clock");
        return 1;
    }
    int64_t duration = (end.tv_sec - start.tv_sec) * INT64_C(1000000000) +
                       (end.tv_nsec - start.tv_nsec);
    printf("%" PRId64 "\n", duration);
    return 0;

usage:
    fputs("Usage: workload execve|openat|mprotect|ptrace ITERATIONS [OPENAT_FIXTURE]\n", stderr);
    return 2;
}
