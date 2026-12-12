/* SPDX-License-Identifier: GPL-2.0-only */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "common.h"

const volatile __u64 pidns_dev;
const volatile __u64 pidns_ino;

/* Replacing a hash entry publishes a complete policy to concurrent readers. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct runtime_policy);
} policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, KIND_COUNT);
    __type(key, __u32);
    __type(value, struct syscall_stats);
} counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BYTES);
} events SEC(".maps");

static __always_inline bool match_path(const struct syscall_rule *rule,
                                       const void *address, char *path,
                                       struct syscall_stats *stats)
{
    long size = bpf_probe_read_user_str(path, PATH_BYTES, address);

    /* A full buffer could contain a truncated path. Never match it. */
    if (size <= 0 || size >= PATH_BYTES) {
        stats->path_unavailable++;
        return false;
    }
    if (size != (long)rule->path_length + 1)
        return false;

#pragma clang loop unroll(disable)
    for (int i = 0; i < PATH_BYTES; i++) {
        if (path[i] != rule->path[i])
            return false;
        if (path[i] == '\0')
            return true;
    }
    return false;
}

static __always_inline int observe(__u32 kind, const void *address, __u64 value)
{
    __u32 zero = 0;
    __u32 counter_key = kind;
    const struct runtime_policy *active = bpf_map_lookup_elem(&policy, &zero);
    struct syscall_stats *stats;
    const struct syscall_rule *rule;
    struct syscall_event *event;
    struct bpf_pidns_info task_ids;
    char path[PATH_BYTES] = {};
    __u32 uid;

    if (!active)
        return 0;
    uid = (__u32)bpf_get_current_uid_gid();
    if (!active->all_users && active->uid != uid)
        return 0;
    if (bpf_get_ns_current_pid_tgid(pidns_dev, pidns_ino, &task_ids, sizeof(task_ids)) != 0)
        return 0;

    stats = bpf_map_lookup_elem(&counters, &counter_key);
    if (!stats)
        return 0;
    stats->seen++;
    rule = &active->rules[kind];
    switch (rule->match) {
    case MATCH_EXACT_PATH:
        if (!match_path(rule, address, path, stats))
            return 0;
        break;
    case MATCH_WRITE_EXEC:
        /* Linux UAPI PROT_WRITE | PROT_EXEC. */
        if ((value & 0x6) != 0x6)
            return 0;
        break;
    case MATCH_ANY:
        break;
    default:
        return 0;
    }

    stats->matched++;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        stats->dropped++;
        return 0;
    }

    event->timestamp_ns = bpf_ktime_get_ns();
    event->value = value;
    event->version = EVENT_VERSION;
    event->kind = kind;
    event->pid = task_ids.tgid;
    event->tid = task_ids.pid;
    event->uid = uid;
    event->generation = active->generation;
    __builtin_memset(event->comm, 0, COMM_BYTES);
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    __builtin_memcpy(event->path, path, PATH_BYTES);
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int on_execve(struct trace_event_raw_sys_enter *ctx)
{
    return observe(KIND_EXECVE, (const void *)ctx->args[0], 0);
}

SEC("tp/syscalls/sys_enter_openat")
int on_openat(struct trace_event_raw_sys_enter *ctx)
{
    return observe(KIND_OPENAT, (const void *)ctx->args[1], 0);
}

SEC("tp/syscalls/sys_enter_mprotect")
int on_mprotect(struct trace_event_raw_sys_enter *ctx)
{
    return observe(KIND_MPROTECT, 0, ctx->args[2]);
}

SEC("tp/syscalls/sys_enter_ptrace")
int on_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    return observe(KIND_PTRACE, 0, ctx->args[0]);
}

char LICENSE[] SEC("license") = "GPL";
