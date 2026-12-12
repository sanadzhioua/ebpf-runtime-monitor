"""Exercise the four real tracepoints using harmless local fixtures."""

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from tests.harness import WORKLOAD, counter, run_monitor, wait_for_message

REJECTED_MPROTECT = """
import ctypes, errno, mmap
libc = ctypes.CDLL(None, use_errno=True)
# Address 1 is unaligned. The kernel rejects the request without changing any mapping.
assert libc.mprotect(ctypes.c_void_p(1), ctypes.c_size_t(4096), mmap.PROT_WRITE | mmap.PROT_EXEC) == -1
assert ctypes.get_errno() == errno.EINVAL
"""


def replace_policy(path: Path, watched: Path) -> None:
    candidate = path.with_suffix(".next")
    candidate.write_text(
        "execve: {match: exact, path: /usr/bin/id}\n"
        f"openat: {{match: exact, path: {json.dumps(str(watched))}}}\n"
        "mprotect: {match: write_exec}\n"
        "ptrace: {match: any}\n",
        encoding="utf-8",
    )
    candidate.replace(path)


def invoke(*args: str | Path, user: int | None = None) -> int:
    with subprocess.Popen(args, stdout=subprocess.DEVNULL, user=user) as process:
        try:
            returncode = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
        if returncode != 0:
            raise RuntimeError(f"Fixture failed: {args!r}")
        return process.pid


def smoke_test(directory: Path) -> list[dict]:
    policy = directory / "policy.yaml"
    log = directory / "monitor.log"
    metrics = directory / "runtime.prom"
    events_path = directory / "events.jsonl"
    first = directory / 'watched"file'
    second = directory / "next-file"
    other = directory / "unmatched-file"
    for path in (first, second, other):
        path.touch()
    replace_policy(policy, first)

    expected = []
    excluded = []
    with run_monitor(policy, log, metrics, events_path) as process:
        expected.append((invoke("/usr/bin/id"), "execve", 1, "path", "/usr/bin/id"))
        expected.append(
            (invoke(WORKLOAD, "openat", "1", first), "openat", 1, "path", str(first))
        )
        expected.append(
            (invoke(sys.executable, "-c", REJECTED_MPROTECT), "mprotect", 1, "prot", 6)
        )
        expected.append((invoke(WORKLOAD, "ptrace", "1"), "ptrace", 1, "request", -1))
        excluded.append((invoke(WORKLOAD, "openat", "1", other), "openat"))
        excluded.append((invoke(WORKLOAD, "mprotect", "1"), "mprotect"))
        excluded.append((invoke("/usr/bin/id", user=65534), "execve"))

        replace_policy(policy, second)
        process.send_signal(signal.SIGHUP)
        wait_for_message(process, log, "policy generation 2 active")
        excluded.append((invoke(WORKLOAD, "openat", "1", first), "openat"))
        expected.append(
            (invoke(WORKLOAD, "openat", "1", second), "openat", 2, "path", str(second))
        )

        policy.write_text("openat: {match: unsupported}\n", encoding="utf-8")
        process.send_signal(signal.SIGHUP)
        wait_for_message(process, log, "reload rejected; keeping generation 2")
        expected.append(
            (invoke(WORKLOAD, "openat", "1", second), "openat", 2, "path", str(second))
        )

    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
    ]
    demo_events = []
    for pid, syscall, generation, key, value in expected:
        evidence = next(
            (
                event
                for event in events
                if (
                    event["pid"],
                    event["syscall"],
                    event["policy_generation"],
                    event.get(key),
                )
                == (pid, syscall, generation, value)
            ),
            None,
        )
        assert evidence is not None, (
            f"Missing: {pid=} {syscall=} {generation=} {key=} {value=}"
        )
        assert evidence["version"] == 1 and evidence["event"] == "syscall_match"
        assert evidence["uid"] == os.getuid() and evidence["ts_monotonic_ns"] > 0
        demo_events.append(evidence)

    for pid, syscall in excluded:
        assert not any(
            event["pid"] == pid and event["syscall"] == syscall for event in events
        ), f"Unexpected match: {pid=} {syscall=}"

    for syscall in ("execve", "openat", "mprotect", "ptrace"):
        matched = counter(metrics, "ebpf_syscall_matched_total", syscall)
        seen = counter(metrics, "ebpf_syscall_seen_total", syscall)
        dropped = counter(metrics, "ebpf_ring_dropped_total", syscall)
        delivered = sum(event["syscall"] == syscall for event in events)
        assert 0 < matched <= seen, f"Invalid metrics for {syscall}"
        assert delivered == matched - dropped, (
            f"Record accounting mismatch for {syscall}"
        )
    return demo_events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--show-events", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(2, "The live smoke test requires root on the Linux test host.\n")
    with tempfile.TemporaryDirectory(
        prefix="runtime-monitor-", dir="/tmp"
    ) as directory:
        evidence = smoke_test(Path(directory))
    if args.show_events:
        for event in evidence:
            print(json.dumps(event, separators=(",", ":")))
    print(
        "PASS: four tracepoints, UID and path filtering, hot reload, rollback, metrics accounting"
    )


if __name__ == "__main__":
    main()
