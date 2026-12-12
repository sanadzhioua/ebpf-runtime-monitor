import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "build/runtime-monitor"


class PolicyTests(unittest.TestCase):
    def check(self, yaml_text: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="runtime-policy-") as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text(yaml_text, encoding="utf-8")
            return subprocess.run(
                [MONITOR, "--check-policy", "--policy", path],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )

    def test_default_policy_is_valid(self) -> None:
        result = self.check(
            (ROOT / "policies/syscalls.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "policy valid")

    def test_matches_and_path_boundary(self) -> None:
        for yaml_text in (
            "{}",
            "mprotect: {match: write_exec}\nptrace: {match: any}",
            "execve: {match: exact, path: /" + "a" * 93 + "}",
        ):
            with self.subTest(yaml=yaml_text):
                result = self.check(yaml_text)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_duplicate_or_unknown_keys_are_rejected(self) -> None:
        for yaml_text in (
            "openat: {match: disabled}\nopenat: {match: disabled}",
            "openat: {match: disabled, match: exact}",
            "openat: {match: disabled, filter: ignore}",
            "missing: {match: disabled}",
        ):
            with self.subTest(yaml=yaml_text):
                self.assertEqual(self.check(yaml_text).returncode, 1)

    def test_invalid_modes_and_paths_are_rejected(self) -> None:
        for yaml_text in (
            "openat: {match: any}",
            "ptrace: {match: write_exec}",
            "mprotect: {match: any, path: /unused}",
            "openat: {match: exact, path: relative}",
            'execve: {match: exact, path: "/null\\0byte"}',
            "execve: {match: exact, path: /" + "a" * 94 + "}",
        ):
            with self.subTest(yaml=yaml_text):
                self.assertEqual(self.check(yaml_text).returncode, 1)

    def test_malformed_or_oversized_documents_are_rejected(self) -> None:
        for yaml_text in ("", "openat: [", "{}\n---\n{}", "#" + "a" * 16384):
            with self.subTest(size=len(yaml_text)):
                self.assertEqual(self.check(yaml_text).returncode, 1)

    def test_observation_requires_explicit_scope(self) -> None:
        for args in ([], ["--uid", "-1"], ["--uid", "0", "--all-users"]):
            with self.subTest(args=args):
                result = subprocess.run(
                    [MONITOR, *args], check=False, capture_output=True, timeout=5
                )
                self.assertEqual(result.returncode, 2)

    def test_fifo_policy_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory(prefix="runtime-policy-") as directory:
            path = Path(directory) / "policy.yaml"
            os.mkfifo(path)
            result = subprocess.run(
                [MONITOR, "--check-policy", "--policy", path],
                check=False,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
