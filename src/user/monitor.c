/* SPDX-License-Identifier: GPL-2.0-only */
#define _POSIX_C_SOURCE 200809L
#include <bpf/bpf.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "monitor.skel.h"
#include "output.h"
#include "policy.h"

static volatile sig_atomic_t stop_requested;
static volatile sig_atomic_t reload_requested;

static void handle_signal(int signal_number)
{
    if (signal_number == SIGHUP)
        reload_requested = 1;
    else
        stop_requested = 1;
}

static int setup_signals(void)
{
    struct sigaction action = {.sa_handler = handle_signal};

    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) == -1 || sigaction(SIGTERM, &action, NULL) == -1 ||
        sigaction(SIGHUP, &action, NULL) == -1)
        return -1;
    action.sa_handler = SIG_IGN;
    return sigaction(SIGPIPE, &action, NULL);
}

static void reload_policy(int map_fd, const char *path, struct runtime_policy *active)
{
    struct runtime_policy candidate = *active;
    __u32 key = 0;

    if (active->generation == UINT32_MAX || read_policy(path, &candidate) != 0) {
        fprintf(stderr, "reload rejected; keeping generation %u\n", active->generation);
        return;
    }
    candidate.generation++;
    if (bpf_map_update_elem(map_fd, &key, &candidate, BPF_EXIST) != 0) {
        fprintf(stderr, "reload rejected; keeping generation %u (%s)\n",
                active->generation, strerror(errno));
        return;
    }
    *active = candidate;
    fprintf(stderr, "policy generation %u active\n", active->generation);
}

static int run(const char *policy_path, struct runtime_policy *policy, const char *metrics_path)
{
    struct runtime_bpf *bpf = NULL;
    struct ring_buffer *ring = NULL;
    struct timespec clock_now;
    struct stat pidns;
    time_t last_snapshot = 0;
    __u32 key = 0;
    const char *phase = "install signal handlers";
    int error;

    if (setup_signals() == -1) {
        error = -errno;
        goto done;
    }
    phase = "open BPF object";
    bpf = runtime_bpf__open();
    if (!bpf) {
        error = -errno;
        goto done;
    }
    phase = "identify the monitor PID namespace";
    if (stat("/proc/self/ns/pid", &pidns) == -1) {
        error = -errno;
        goto done;
    }
    bpf->rodata->pidns_dev = pidns.st_dev;
    bpf->rodata->pidns_ino = pidns.st_ino;
    phase = "load BPF object";
    error = runtime_bpf__load(bpf);
    if (error)
        goto done;

    int policy_fd = bpf_map__fd(bpf->maps.policy);
    int counters_fd = bpf_map__fd(bpf->maps.counters);
    phase = "install initial policy";
    if (bpf_map_update_elem(policy_fd, &key, policy, BPF_ANY) != 0) {
        error = -errno;
        goto done;
    }
    phase = "open ring buffer";
    ring = ring_buffer__new(bpf_map__fd(bpf->maps.events), write_event, stdout, NULL);
    if (!ring) {
        error = -errno;
        goto done;
    }
    phase = "attach syscall tracepoints";
    error = runtime_bpf__attach(bpf);
    if (error)
        goto done;

    if (metrics_path) {
        phase = "publish initial metrics";
        error = publish_metrics(counters_fd, metrics_path);
        if (error)
            goto done;
    }
    fprintf(stderr, "ready pid=%ld policy_generation=%u\n", (long)getpid(), policy->generation);
    while (!stop_requested) {
        if (reload_requested) {
            reload_requested = 0;
            reload_policy(policy_fd, policy_path, policy);
        }
        phase = "consume BPF events";
        error = ring_buffer__poll(ring, 200);
        if (error < 0 && error != -EINTR)
            goto done;
        if (fflush(stdout) == EOF) {
            error = -errno;
            goto done;
        }
        if (metrics_path && clock_gettime(CLOCK_MONOTONIC, &clock_now) == 0 &&
            clock_now.tv_sec > last_snapshot) {
            phase = "publish metrics";
            error = publish_metrics(counters_fd, metrics_path);
            if (error)
                goto done;
            last_snapshot = clock_now.tv_sec;
        }
    }

    runtime_bpf__detach(bpf);
    phase = "drain pending events";
    error = ring_buffer__consume(ring);
    if (error < 0)
        goto done;
    if (fflush(stdout) == EOF) {
        error = -errno;
        goto done;
    }
    phase = "publish final metrics";
    error = metrics_path ? publish_metrics(counters_fd, metrics_path) : 0;

done:
    if (error < 0)
        fprintf(stderr, "%s: %s\n", phase, strerror(-error));
    ring_buffer__free(ring);
    runtime_bpf__destroy(bpf);
    return error != 0;
}

static void usage(FILE *out)
{
    fputs("Usage: runtime-monitor (--uid UID | --all-users) [--policy FILE] [--metrics-file FILE]\n"
          "       runtime-monitor --check-policy [--policy FILE]\n"
          "Events use JSON Lines on stdout. Send SIGHUP to reload the policy.\n", out);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"policy", required_argument, NULL, 'p'},
        {"uid", required_argument, NULL, 'u'},
        {"all-users", no_argument, NULL, 'a'},
        {"metrics-file", required_argument, NULL, 'm'},
        {"check-policy", no_argument, NULL, 'c'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    const char *policy_path = "policies/syscalls.yaml";
    const char *metrics_path = NULL;
    struct runtime_policy policy = {.generation = 1};
    bool uid_set = false;
    bool validation_only = false;
    int option;

    while ((option = getopt_long(argc, argv, "p:u:am:ch", options, NULL)) != -1) {
        switch (option) {
        case 'p':
            policy_path = optarg;
            break;
        case 'u': {
            if (!*optarg || strspn(optarg, "0123456789") != strlen(optarg))
                goto invalid;
            errno = 0;
            unsigned long uid = strtoul(optarg, NULL, 10);
            if (errno || uid > UINT32_MAX)
                goto invalid;
            uid_set = true;
            policy.uid = uid;
            break;
        }
        case 'a':
            policy.all_users = 1;
            break;
        case 'm':
            metrics_path = optarg;
            break;
        case 'c':
            validation_only = true;
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            goto invalid;
        }
    }
    if (optind != argc ||
        (validation_only ? (uid_set || policy.all_users || metrics_path != NULL) :
         (uid_set == (bool)policy.all_users)))
        goto invalid;
    if (read_policy(policy_path, &policy) != 0)
        return 1;
    if (validation_only) {
        puts("policy valid");
        return 0;
    }
    return run(policy_path, &policy, metrics_path);

invalid:
    usage(stderr);
    return 2;
}
