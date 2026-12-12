import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[1] / "build/landlock-run"


class LandlockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        result = subprocess.run(
            [LAUNCHER, "--abi"], check=False, capture_output=True, text=True, timeout=5
        )
        if result.returncode == 77:
            raise unittest.SkipTest(result.stderr.strip())
        result.check_returncode()
        if int(result.stdout) < 3:
            raise unittest.SkipTest("Landlock ABI 3 is required")

    def test_dry_run_reports_valid_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [LAUNCHER, "--dry-run", "--write-dir", directory],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
        self.assertIn(f"would allow filesystem writes under {directory}", result.stdout)

    def test_writes_stay_inside_allowed_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="runtime-landlock-") as directory:
            root = Path(directory)
            allowed = root / "allowed"
            allowed.mkdir()
            outside = root / "outside.txt"
            outside.write_text("readable", encoding="utf-8")
            code = """
import errno, os, pathlib, sys
allowed, outside = map(pathlib.Path, sys.argv[1:])
assert outside.read_text() == 'readable'
(allowed / 'created').write_text('allowed')
for operation in (
    lambda: os.open(outside, os.O_WRONLY),
    lambda: os.truncate(outside, 0),
    lambda: (outside.parent / 'new').write_text('denied'),
):
    try:
        operation()
    except OSError as exc:
        assert exc.errno == errno.EACCES, exc
    else:
        raise AssertionError('write outside the Landlock rule succeeded')
"""
            result = subprocess.run(
                [
                    LAUNCHER,
                    "--write-dir",
                    allowed,
                    "--",
                    sys.executable,
                    "-c",
                    code,
                    allowed,
                    outside,
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                (allowed / "created").read_text(encoding="utf-8"), "allowed"
            )
            self.assertEqual(outside.read_text(encoding="utf-8"), "readable")


if __name__ == "__main__":
    unittest.main(verbosity=2)
