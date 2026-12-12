"""Process control shared by the live smoke test and the Linux benchmark."""

import os
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "build/runtime-monitor"
WORKLOAD = ROOT / "build/workload"


def wait_for_message(
    process: subprocess.Popen[bytes], log: Path, message: str, timeout: float = 10
) -> None:
    deadline = time.monotonic() + timeout
    contents = ""
    while time.monotonic() < deadline:
        contents = log.read_text(encoding="utf-8", errors="replace")
        if message in contents:
            return
        if process.poll() is not None:
            break
        time.sleep(0.025)
    raise RuntimeError(f"Monitor did not report {message!r}\n{contents}")


@contextmanager
def run_monitor(
    policy: Path, log: Path, metrics: Path, events: Path | None = None
) -> Iterator[subprocess.Popen[bytes]]:
    with log.open("wb") as stderr, (events or Path(os.devnull)).open("wb") as stdout:
        process = subprocess.Popen(
            [
                MONITOR,
                "--uid",
                str(os.getuid()),
                "--policy",
                policy,
                "--metrics-file",
                metrics,
            ],
            stdout=stdout,
            stderr=stderr,
        )
        try:
            wait_for_message(process, log, "ready pid=")
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError("Monitor timed out during shutdown") from None
        if process.returncode != 0:
            raise RuntimeError(log.read_text(encoding="utf-8", errors="replace"))


def counter(metrics: Path, name: str, syscall: str) -> int:
    series = f'{name}{{syscall="{syscall}"}} '
    for line in metrics.read_text(encoding="utf-8").splitlines():
        if line.startswith(series):
            return int(line[len(series) :])
    raise ValueError(f"Missing Prometheus series {series.strip()}")
