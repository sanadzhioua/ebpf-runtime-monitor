# Architecture

```mermaid
flowchart LR
    subgraph User["User space"]
        YAML["YAML policy"] --> Monitor["C monitor and libbpf"]
        Monitor --> JSON["JSON Lines"]
        Monitor --> Prom["Prometheus textfile"]
        Launcher["Landlock launcher"] --> Workload["Workload with a write allowlist"]
    end
    subgraph Kernel["Linux kernel"]
        Hooks["Four syscall entry tracepoints"]
        Policy["Single-key policy hash map"] --> Hooks
        Hooks --> Counters["Per-CPU counters"]
        Hooks --> Ring["1 MiB BPF ring buffer"]
    end
    Monitor -- "Replace active policy" --> Policy
    Ring -- "Matched records" --> Monitor
    Counters -- "Periodic snapshot" --> Monitor
```

## Event lifecycle

The loader opens the CO-RE object and sets the PID namespace from `/proc/self/ns/pid`. It loads the programs, installs generation 1, opens the ring buffer and attaches the four tracepoints. The eBPF programs filter by the configured UID and the monitor's PID namespace. `--all-users` permits all UIDs in that namespace. `pid` is the thread group ID and `tid` is the task ID in that namespace. `ts_monotonic_ns` comes from the kernel's monotonic clock.

Each scoped call increments a per-CPU counter. A matching rule adds one record to the ring buffer. If the reservation fails, the lost-record counter increases without blocking the caller. The consumer emits versioned JSON Lines. It encodes non-ASCII bytes in paths or command names as `\u00XX` escapes to preserve valid JSON. Prometheus counters are summed across possible CPUs, refreshed roughly once per second and published through an atomic rename. The output file contains aggregate counts and can be read by a textfile collector with access to its parent directory.

The YAML parser accepts a single mapping with at most one rule per syscall. It rejects unknown keys, duplicate rules, unsupported matches and oversized files. On `SIGHUP`, the loader parses a candidate and replaces the single hash-map entry only on success. Concurrent readers see one full policy value per lookup. Records carry their generation because older matches can still be outstanding when an update completes.

## Interpretation

| Rule | What the record establishes | What to compare in an investigation |
| --- | --- | --- |
| `execve` path | A request to execute the supplied string | Expected binary, parent process and workload |
| `openat` path | A request to open the supplied string | Authorized service access and syscall outcome |
| `mprotect` with `write_exec` | A request combining writable and executable protection bits | Expected JIT and runtime behavior |
| `ptrace` | A ptrace request with its operation code | Expected debugger and tracing activity |

`openat` matching is lexical. Relative paths, alternate spellings and symlinks may refer to the same inode while yielding a different string. Faulting or truncated pathname reads are counted as unavailable. The four entry hooks cover only their named calls and cannot establish whether operations completed or whether observed behavior was malicious.

## Landlock lifecycle

The launcher opens the allowed directory, creates a ruleset for supported filesystem mutation rights, sets `no_new_privs`, restricts itself and executes the workload. The policy is inherited by its descendants. ABI 3 is required for refer and truncate rules. Existing discretionary permissions still apply. Reads and execution follow their existing permissions, and the launcher covers writes through supported filesystem operations. Already-open descriptors, network activity and operations outside the Landlock rights in use are outside its scope. The launcher is independent of alert handling. [Linux Landlock API](https://www.kernel.org/doc/html/v6.8/userspace-api/landlock.html)
