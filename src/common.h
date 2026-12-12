/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RUNTIME_MONITOR_COMMON_H
#define RUNTIME_MONITOR_COMMON_H

#ifndef __BPF__
#include <linux/types.h>
#endif

#define COMM_BYTES 16
#define PATH_BYTES 96
#define RING_BYTES (1 << 20)
#define EVENT_VERSION 1

enum syscall_kind {
    KIND_EXECVE,
    KIND_OPENAT,
    KIND_MPROTECT,
    KIND_PTRACE,
    KIND_COUNT,
};

enum match_kind {
    MATCH_DISABLED,
    MATCH_ANY,
    MATCH_EXACT_PATH,
    MATCH_WRITE_EXEC,
};

struct syscall_rule {
    __u32 match;
    __u32 path_length;
    char path[PATH_BYTES];
};

struct runtime_policy {
    __u32 uid;
    __u32 all_users;
    __u32 generation;
    struct syscall_rule rules[KIND_COUNT];
};

struct syscall_stats {
    __u64 seen;
    __u64 matched;
    __u64 dropped;
    __u64 path_unavailable;
};

struct syscall_event {
    __u64 timestamp_ns;
    __u64 value;
    __u32 version;
    __u32 kind;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 generation;
    char comm[COMM_BYTES];
    char path[PATH_BYTES];
};

#endif
