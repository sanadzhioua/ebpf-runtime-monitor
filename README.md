# eBPF Runtime Monitor

Linux syscall monitoring with eBPF and libbpf. Four tracepoints evaluate YAML rules in the kernel and stream matches as JSON Lines. A separate Landlock launcher restricts where a workload can write from the moment it starts.

| Feature | What to inspect |
| --- | --- |
| Syscall telemetry | `execve`, `openat`, `mprotect` and `ptrace`, with UID and PID namespace scoping |
| Live policy updates | `SIGHUP` publishes one complete policy generation. A rejected update keeps the current generation active. |
| Event accounting | Prometheus textfile counters report observed calls, matches, lost records and unavailable paths. |
| Filesystem sandbox | Landlock ABI 3 allows covered write operations under one directory. |
| Validation | Kernel smoke test, unprivileged tests and a paired benchmark with raw results. |

## Run the demo

The live demo passed on x86-64 with Ubuntu 24.04 under WSL2 (`6.6.87.2`) and in a QEMU/KVM guest booted with Ubuntu's `6.8.0-155-generic` kernel. Use a Linux host or VM with `/sys/kernel/btf/vmlinux`, syscall tracepoints and permission to load and attach eBPF programs.

```bash
sudo apt-get update
sudo apt-get install -y build-essential clang pkg-config libbpf-dev libelf-dev \
  libyaml-dev linux-tools-common linux-tools-generic python3
make -j2
make test
sudo make demo
```

The demo prints matches from all four tracepoints, then shows the new policy generation and a match after the invalid YAML update is rejected. It uses temporary files and harmless rejected requests for `mprotect` and `ptrace`.

```json
{"version":1,"event":"syscall_match","syscall":"execve","ts_monotonic_ns":555226136478,"pid":536,"tid":536,"uid":0,"policy_generation":1,"comm":"python3","path":"/usr/bin/id"}
```

## Run the monitor

```bash
./build/runtime-monitor --check-policy --policy policies/syscalls.yaml
sudo ./build/runtime-monitor --uid "$(id -u)" --policy policies/syscalls.yaml \
  --metrics-file "$PWD/runtime.prom" > events.jsonl
```

In a second terminal, run `/usr/bin/id` and inspect `events.jsonl` and `runtime.prom`. The startup line on stderr contains the monitor PID. To update the policy, replace the YAML file and send `sudo kill -HUP <monitor-pid>`. Use a directory controlled by the operator for policies and metrics. The monitor writes metrics atomically and sends diagnostics to stderr. Use Ctrl+C to detach its links and drain pending events. `sudo make load` runs the monitor in the foreground with the default policy and scopes it to the invoking user's UID.

| Tracepoint | Rule types | Matched value |
| --- | --- | --- |
| `execve`, `openat` | `exact` with an absolute `path`, or `disabled` | Path supplied by the caller |
| `mprotect` | `write_exec`, `any` or `disabled` | Requested protection bits |
| `ptrace` | `any` or `disabled` | Request code |

Omitted hooks still count observed calls within scope and emit zero matches. Path rules compare literal strings of up to 94 bytes. The monitor reads neither file contents nor command-line arguments. Entry events record requests, so even a failed system call may produce a match.

## Try the Landlock launcher

```bash
lab=$(mktemp -d)
mkdir "$lab/allowed"
./build/landlock-run --abi
./build/landlock-run --write-dir "$lab/allowed" -- touch "$lab/allowed/inside.txt"
./build/landlock-run --write-dir "$lab/allowed" -- touch "$lab/denied.txt"
```

The first `touch` succeeds. The second is denied. The launcher can preview the configured directory with `--dry-run`. Its scope and filesystem limitations are described in the [architecture notes](docs/architecture.md).

## Performance and project scope

On WSL2, median overhead ranged from **+1.7% to +205.2%** while counting calls and from **+61.0% to +806.4%** while emitting matching records. The 2% target was unmet across the four calls. `sudo make benchmark` reproduces the comparison. See [timings, methodology and raw data](docs/benchmarks.md).

This version covers syscall telemetry and launch-time filesystem sandboxing. BPF LSM enforcement, XDP traffic inspection and syscall return-value correlation are research follow-ups. The [architecture](docs/architecture.md) and [verifier notes](docs/ebpf_verifier_notes.md) document what was implemented and tested.

The [GitHub Actions workflow](.github/workflows/ci.yml) builds the project and runs the live smoke test on an Ubuntu runner. The [Dev Container](.devcontainer/devcontainer.json) provides an editing and build environment. `make BTF=/path/to/vmlinux` selects a BTF file when the container host does not expose one. Use the Linux test environment for privileged attachment and measurements.

Licensed under [GPL-2.0-only](LICENSE).
