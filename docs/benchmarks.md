# Syscall benchmark

## Measured on Ubuntu 24.04 under WSL2

The run used kernel `6.6.87.2-microsoft-standard-WSL2`, x86-64 and 16 visible logical CPUs. Each cell below summarizes seven pairs of 100,000 iterations per operation. The time columns are medians in microseconds per operation for the emit-matches comparison.

| Operation | Baseline median | Emit median | Count-only overhead | Emit-matches overhead |
| --- | ---: | ---: | ---: | ---: |
| `execve` | 43.85 µs | 70.73 µs | +1.7% | +61.0% |
| `openat` + `close` | 5.88 µs | 16.19 µs | +22.9% | +163.8% |
| `mprotect` | 0.80 µs | 5.47 µs | +131.0% | +556.1% |
| `ptrace` | 0.46 µs | 4.16 µs | +205.2% | +806.4% |

The run observed zero ring-buffer reservation failures across 2,801,734 matches. The 2% target was unmet across the tested calls. The [raw JSON](results/benchmark-wsl2.json) includes both timings and counters for each pair.

## Reproduce

```bash
make build/workload all
sudo python3 -m benchmarks.run --iterations 100000 --pairs 7 > timings.json
```

The workload times batches of repeated operations with `CLOCK_MONOTONIC` after one warm-up call. Each mode has seven pairs. A pair has a baseline with this monitor detached and a sample with it attached, in alternating order. The report uses the median of the paired overhead percentages, computed as `100 × (monitored / baseline − 1)`. The metric totals include warm-up calls and any other activity within the observed scope.

| Operation | Fixture |
| --- | --- |
| `execve` | Repeated requests for a nonexistent entry in `/proc/self` |
| `openat` | Read-only open of a temporary file followed by `close` |
| `mprotect` | Repeated `PROT_READ` on one private anonymous page |
| `ptrace` | An invalid request with PID 0, so no process is traced |

Count-only mode attaches all hooks with match rules disabled. Emit-matches mode sends the matching records through the ring buffer and JSON encoder, with stdout redirected to `/dev/null`. The benchmark therefore includes serialization but excludes downstream storage. This is a hot-syscall stress test on a virtualized host. Workload profiles, kernel versions, output destinations and CPU scheduling can change the ratios.
