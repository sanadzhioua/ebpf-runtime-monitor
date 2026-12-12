"""Compare paired syscall workloads with and without the monitor attached."""

import argparse
import json
import os
import platform
import statistics
import subprocess
import tempfile
from pathlib import Path

from tests.harness import WORKLOAD, counter, run_monitor

OPERATIONS = ("execve", "openat", "mprotect", "ptrace")
MODES = ("count_only", "emit_matches")


def sample(workload: tuple[str | Path, ...], iterations: int) -> dict[str, float]:
    return {
        operation: int(
            subprocess.check_output(
                [
                    WORKLOAD,
                    operation,
                    str(iterations),
                    *(workload if operation == "openat" else ()),
                ],
                timeout=120,
            )
        )
        / iterations
        for operation in OPERATIONS
    }


def measure(directory: Path, iterations: int, pairs: int) -> dict:
    fixture = directory / "read-only-fixture"
    fixture.touch()
    policies = {mode: directory / f"{mode}.yaml" for mode in MODES}
    policies["count_only"].write_text("{}\n", encoding="utf-8")
    policies["emit_matches"].write_text(
        "execve: {match: exact, path: /proc/self/runtime-monitor-missing-fixture}\n"
        f"openat: {{match: exact, path: {json.dumps(str(fixture))}}}\n"
        "mprotect: {match: any}\nptrace: {match: any}\n",
        encoding="utf-8",
    )
    metrics = directory / "benchmark.prom"
    log = directory / "monitor.log"
    measurements = {mode: [] for mode in MODES}

    for pair in range(pairs):
        modes = MODES if pair % 2 == 0 else MODES[::-1]
        for mode in modes:
            if pair % 2 == 0:
                baseline = sample((fixture,), iterations)
            with run_monitor(policies[mode], log, metrics):
                monitored = sample((fixture,), iterations)
            if pair % 2 != 0:
                baseline = sample((fixture,), iterations)
            measurements[mode].append(
                {
                    "baseline_ns_per_operation": baseline,
                    "monitored_ns_per_operation": monitored,
                    "overhead_percent": {
                        operation: 100
                        * (monitored[operation] / baseline[operation] - 1)
                        for operation in OPERATIONS
                    },
                    "matched": {
                        operation: counter(
                            metrics, "ebpf_syscall_matched_total", operation
                        )
                        for operation in OPERATIONS
                    },
                    "dropped": {
                        operation: counter(
                            metrics, "ebpf_ring_dropped_total", operation
                        )
                        for operation in OPERATIONS
                    },
                }
            )

    return {
        "os_release": platform.freedesktop_os_release().get("PRETTY_NAME", "unknown"),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "logical_cpus": len(os.sched_getaffinity(0)),
        "iterations": iterations,
        "pairs_per_mode": pairs,
        "clock": "CLOCK_MONOTONIC",
        "median_overhead_percent": {
            mode: {
                operation: statistics.median(
                    pair["overhead_percent"][operation] for pair in measurements[mode]
                )
                for operation in OPERATIONS
            }
            for mode in MODES
        },
        "samples": measurements,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100_000)
    parser.add_argument("--pairs", type=int, default=7)
    args = parser.parse_args()
    if args.iterations < 1 or args.pairs < 1:
        parser.error("--iterations and --pairs must be positive")
    if os.geteuid() != 0:
        parser.exit(2, "The live benchmark requires root on the Linux test host.\n")
    with tempfile.TemporaryDirectory(
        prefix="runtime-benchmark-", dir="/tmp"
    ) as directory:
        print(
            json.dumps(measure(Path(directory), args.iterations, args.pairs), indent=2)
        )


if __name__ == "__main__":
    main()
