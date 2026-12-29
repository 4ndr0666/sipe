#!/usr/bin/env python3
"""Unit tests for paper4/verify_v4_firewall.py."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PAPER4_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PAPER4_DIR))

import verify_v4_firewall as fw  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _init_mock_repo(root: Path) -> str:
    (root / "receipts_v4").mkdir(parents=True)
    f1 = root / "README.md"
    f2 = root / "receipts_v4" / "r1.json"
    f1.write_bytes(b"sipe v4.0.4 frozen\n")
    f2.write_bytes(b'{"ok": true}\n')

    (root / "MANIFEST.sha256").write_text(f"{_sha256(f1.read_bytes())}  README.md\n", encoding="utf-8")
    (root / "SHA256SUMS.v4").write_text(
        f"{_sha256(f2.read_bytes())}  receipts_v4/r1.json\n", encoding="utf-8"
    )

    subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), check=True)
    subprocess.run(["git", "add", "."], cwd=str(root), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "v4.0.4 baseline"], cwd=str(root), check=True)
    subprocess.run(["git", "tag", "v4.0.4"], cwd=str(root), check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(root), text=True).strip()
    return sha


class TestV4Firewall(unittest.TestCase):
    def test_clean_repo_with_paper4_files_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sha = _init_mock_repo(root)
            (root / "paper4").mkdir()
            (root / "paper4" / "notes.txt").write_text("isolated\n", encoding="utf-8")

            res = fw.run_firewall_checks(root, base_ref="v4.0.4", expected_sha=sha)
            self.assertEqual(res["status"], "PASS")
            self.assertTrue(res["planes"]["MANIFEST_V4_INTACT"]["ok"])
            self.assertTrue(res["planes"]["SHA256SUMS_V4_INTACT"]["ok"])
            self.assertTrue(res["planes"]["PIN_TAG_V4_INTACT"]["ok"])
            self.assertTrue(res["planes"]["DIFF_FIREWALL_CONFINED"]["ok"])

    def test_tampered_manifest_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sha = _init_mock_repo(root)
            (root / "README.md").write_bytes(b"tampered\n")

            res = fw.run_firewall_checks(root, base_ref="v4.0.4", expected_sha=sha)
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["planes"]["MANIFEST_V4_INTACT"]["ok"])
            self.assertFalse(res["planes"]["DIFF_FIREWALL_CONFINED"]["ok"])

    def test_tampered_v4_receipt_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sha = _init_mock_repo(root)
            (root / "receipts_v4" / "r1.json").write_bytes(b'{"ok": false}\n')

            res = fw.run_firewall_checks(root, base_ref="v4.0.4", expected_sha=sha)
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["planes"]["SHA256SUMS_V4_INTACT"]["ok"])

    def test_untracked_file_outside_paper4_fails_diff_firewall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sha = _init_mock_repo(root)
            (root / "stray.py").write_text("print(1)\n", encoding="utf-8")

            res = fw.run_firewall_checks(root, base_ref="v4.0.4", expected_sha=sha)
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(res["planes"]["MANIFEST_V4_INTACT"]["ok"])
            self.assertFalse(res["planes"]["DIFF_FIREWALL_CONFINED"]["ok"])
            self.assertTrue(any("stray.py" in e for e in res["planes"]["DIFF_FIREWALL_CONFINED"]["errors"]))

    def test_malformed_checksum_line_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "MANIFEST.sha256").write_text("not-a-sha  README.md\n", encoding="utf-8")
            (root / "SHA256SUMS.v4").write_text("", encoding="utf-8")

            res = fw.run_firewall_checks(root, no_git=True)
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["planes"]["MANIFEST_V4_INTACT"]["ok"])
            self.assertFalse(res["planes"]["SHA256SUMS_V4_INTACT"]["ok"])

    def test_cli_json_output_against_live_repo(self) -> None:
        repo_root = PAPER4_DIR.parent
        proc = subprocess.run(
            [sys.executable, str(PAPER4_DIR / "verify_v4_firewall.py"), "--repo-root", str(repo_root), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["planes"]["MANIFEST_V4_INTACT"]["checked"], 13)
        self.assertEqual(payload["planes"]["SHA256SUMS_V4_INTACT"]["checked"], 6)


if __name__ == "__main__":
    unittest.main()
