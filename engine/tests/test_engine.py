#!/usr/bin/env python3
"""Contract tests for the C engine binary (run on Linux/CI and WSL)."""
from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get("VULN_SCANNER_BIN", ROOT / "engine" / "vuln-scanner"))


class EngineContractTests(unittest.TestCase):
    def run_engine(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(BINARY), *args],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_binary_exists(self) -> None:
        self.assertTrue(BINARY.is_file(), f"missing binary: {BINARY}")

    def test_udp_is_explicitly_unsupported(self) -> None:
        proc = self.run_engine("-U", "-p", "80-80", "127.0.0.1")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("UDP scanning is not supported", proc.stderr)

    def test_invalid_port_range_rejected(self) -> None:
        proc = self.run_engine("-p", "70000-70001", "127.0.0.1")
        self.assertEqual(proc.returncode, 2)
        proc = self.run_engine("-p", "443-80", "127.0.0.1")
        self.assertEqual(proc.returncode, 2)

    def test_invalid_target_rejected(self) -> None:
        proc = self.run_engine("-p", "80-80", "not-an-ip")
        self.assertEqual(proc.returncode, 2)
        proc = self.run_engine("-p", "80-80", "::1")
        self.assertEqual(proc.returncode, 2)

    def test_65535_range_does_not_crash(self) -> None:
        proc = self.run_engine("-p", "65530-65535", "127.0.0.1")
        # 0 (root with real scan) or 2 (no CAP_NET_RAW) are both fine; a
        # signal death (negative returncode) or hang is not.
        self.assertIn(proc.returncode, (0, 2))
        if proc.stdout.strip():
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema_version"], 1)

    @unittest.skipIf(
        getattr(os, "geteuid", lambda: 1)() == 0,
        "root has CAP_NET_RAW; error path not applicable",
    )
    def test_missing_capability_is_an_explicit_error(self) -> None:
        proc = self.run_engine("-p", "1-1", "127.0.0.1")
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["error_code"], 1)
        self.assertIn("CAP_NET_RAW", data["error_message"])
        self.assertEqual(data["ports"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
