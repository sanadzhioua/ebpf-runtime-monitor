/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "output.h"
#include "policy.h"

static void json_string(FILE *out, const char *text, size_t capacity)
{
    fputc('"', out);
    for (size_t i = 0; i < capacity && text[i]; i++) {
        unsigned char ch = text[i];

        if (ch == '"' || ch == '\\')
            fprintf(out, "\\%c", ch);
        else if (ch < 0x20 || ch >= 0x7f)
            fprintf(out, "\\u%04x", ch);
        else
            fputc(ch, out);
    }
    fputc('"', out);
}

int write_event(void *output, void *data, size_t size)
{
    FILE *out = output;
    const struct syscall_event *event = data;

    if (size != sizeof(*event) || event->version != EVENT_VERSION ||
        event->kind >= KIND_COUNT)
        return -EPROTO;

    fprintf(out, "{\"version\":%u,\"event\":\"syscall_match\",\"syscall\":\"%s\","
            "\"ts_monotonic_ns\":%" PRIu64 ",\"pid\":%u,\"tid\":%u,\"uid\":%u,"
            "\"policy_generation\":%u,\"comm\":", event->version,
            syscall_names[event->kind], (uint64_t)event->timestamp_ns,
            event->pid, event->tid, event->uid, event->generation);
    json_string(out, event->comm, sizeof(event->comm));
    switch (event->kind) {
    case KIND_EXECVE:
    case KIND_OPENAT:
        fputs(",\"path\":", out);
        json_string(out, event->path, sizeof(event->path));
        break;
    case KIND_MPROTECT:
        fprintf(out, ",\"prot\":%" PRIu64, (uint64_t)event->value);
        break;
    case KIND_PTRACE:
        fprintf(out, ",\"request\":%" PRId64, (int64_t)event->value);
        break;
    }
    fputs("}\n", out);
    return ferror(out) ? -EIO : 0;
}

static int read_totals(int map_fd, struct syscall_stats totals[KIND_COUNT])
{
    int cpus = libbpf_num_possible_cpus();

    if (cpus <= 0)
        return cpus < 0 ? cpus : -EINVAL;
    struct syscall_stats *values = calloc(cpus, sizeof(*values));
    if (!values)
        return -ENOMEM;

    int result = 0;
    for (__u32 kind = 0; kind < KIND_COUNT; kind++) {
        if (bpf_map_lookup_elem(map_fd, &kind, values) != 0) {
            result = -errno;
            break;
        }
        for (int cpu = 0; cpu < cpus; cpu++) {
            totals[kind].seen += values[cpu].seen;
            totals[kind].matched += values[cpu].matched;
            totals[kind].dropped += values[cpu].dropped;
            totals[kind].path_unavailable += values[cpu].path_unavailable;
        }
    }
    free(values);
    return result;
}

int publish_metrics(int map_fd, const char *path)
{
    struct syscall_stats totals[KIND_COUNT] = {};
    int result = read_totals(map_fd, totals);
    char *temporary;

    if (result != 0)
        return result;
    if (asprintf(&temporary, "%s.XXXXXX", path) < 0)
        return -ENOMEM;

    int fd = mkstemp(temporary);
    if (fd < 0) {
        result = -errno;
        goto done;
    }
    FILE *file = fdopen(fd, "w");
    if (!file) {
        result = -errno;
        close(fd);
        goto remove_temporary;
    }
    if (fchmod(fd, 0644) != 0) {
        result = -errno;
        fclose(file);
        goto remove_temporary;
    }
    fputs("# TYPE ebpf_syscall_seen_total counter\n"
          "# TYPE ebpf_syscall_matched_total counter\n"
          "# TYPE ebpf_ring_dropped_total counter\n"
          "# TYPE ebpf_path_unavailable_total counter\n", file);
    for (int kind = 0; kind < KIND_COUNT; kind++) {
        const char *name = syscall_names[kind];
        const struct syscall_stats *stats = &totals[kind];

        fprintf(file, "ebpf_syscall_seen_total{syscall=\"%s\"} %" PRIu64 "\n",
                name, (uint64_t)stats->seen);
        fprintf(file, "ebpf_syscall_matched_total{syscall=\"%s\"} %" PRIu64 "\n",
                name, (uint64_t)stats->matched);
        fprintf(file, "ebpf_ring_dropped_total{syscall=\"%s\"} %" PRIu64 "\n",
                name, (uint64_t)stats->dropped);
        fprintf(file, "ebpf_path_unavailable_total{syscall=\"%s\"} %" PRIu64 "\n",
                name, (uint64_t)stats->path_unavailable);
    }
    if (ferror(file))
        result = -EIO;
    if (fclose(file) != 0 && result == 0)
        result = -errno;
    if (result == 0 && rename(temporary, path) != 0)
        result = -errno;
    if (result == 0)
        goto done;

remove_temporary:
    unlink(temporary);
done:
    free(temporary);
    return result;
}
