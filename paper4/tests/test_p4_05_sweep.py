"""Unit tests for Paper 4 (P4-05) dual-axis Modal L4 sweep orchestrator (offline dry-run)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PAPER4_DIR = Path(__file__).resolve().parents[1]
if str(PAPER4_DIR) not in sys.path:
    sys.path.insert(0, str(PAPER4_DIR))

from axis1_harness import DEFAULT_SCENARIO, DeterministicMockBackend, run_axis1_sweep  # noqa: E402
from modal_paper4_sweep import (  # noqa: E402
    MODAL_GPU,
    MODAL_MAX_CONTAINERS,
    MODAL_SCALEDOWN_S,
    execute_local_orchestration,
)


class TestP405SweepOrchestrator(unittest.TestCase):
    def test_4ndr0burst_cost_baseline_constants(self) -> None:
        self.assertEqual(MODAL_GPU, "L4")
        self.assertEqual(MODAL_SCALEDOWN_S, 20)
        self.assertEqual(MODAL_MAX_CONTAINERS, 1)

    def test_offline_dual_axis_orchestration_emits_three_sha256_pinned_receipts(self) -> None:
        axis1 = run_axis1_sweep(backend=DeterministicMockBackend(DEFAULT_SCENARIO))
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            summary = execute_local_orchestration(
                axis1_receipt=axis1,
                receipts_dir=out_dir,
                run_tag="test_dryrun",
                guard_bin=None,
            )

            self.assertTrue(summary["firewall_ok"])
            self.assertTrue(summary["axis2_gate_passed"])
            self.assertEqual(summary["spend_usd"], 0.0)

            for fname, expected_sha in (
                (summary["axis1_receipt"], summary["axis1_sha256"]),
                (summary["axis2_receipt"], summary["axis2_sha256"]),
                ("p4_05_summary_test_dryrun.json", summary["summary_sha256"]),
            ):
                fp = out_dir / fname
                self.assertTrue(fp.is_file(), f"missing {fname}")
                self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), expected_sha)
                sha_fp = fp.with_suffix(".sha256")
                self.assertTrue(sha_fp.is_file())
                self.assertTrue(sha_fp.read_text(encoding="utf-8").startswith(expected_sha))


    def test_modal_remote_container_hydration_imports_from_remote_dir(self) -> None:
        """Reproduce Modal container hydration: script at /root, sibling modules at remote_dir."""
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp) / "root"
            fake_opt = Path(tmp) / "opt" / "paper4"
            fake_root.mkdir(parents=True)
            fake_opt.mkdir(parents=True)

            shutil.copy2(PAPER4_DIR / "modal_paper4_sweep.py", fake_root / "modal_paper4_sweep.py")
            for mod in ("axis1_harness.py", "axis2_harness.py", "oracle.py", "verify_v4_firewall.py", "mock_x402_rail.py"):
                shutil.copy2(PAPER4_DIR / mod, fake_opt / mod)

            env = dict(os.environ)
            env["PAPER4_REMOTE_DIR"] = str(fake_opt)
            proc = subprocess.run(
                [sys.executable, "-c", "import modal_paper4_sweep; print('HYDRATED_OK')"],
                cwd=str(fake_root),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Remote hydration failed (rc={proc.returncode}):\n{proc.stderr}",
            )
            self.assertIn("HYDRATED_OK", proc.stdout)

    def test_axis1_sweep_skip_firewall_for_remote_modal_container(self) -> None:
        receipt = run_axis1_sweep(
            backend=DeterministicMockBackend(DEFAULT_SCENARIO),
            check_firewall=False,
        )
        self.assertIsNone(receipt["firewall_ok"])

    def test_modal_ollama_env_prevents_heterogeneous_vram_thrashing(self) -> None:
        import modal_paper4_sweep as mps

        self.assertTrue(hasattr(mps, "OLLAMA_ENV"), "OLLAMA_ENV constant missing")
        env = mps.OLLAMA_ENV
        self.assertEqual(env.get("OLLAMA_HOST"), "127.0.0.1:11434")
        self.assertEqual(env.get("OLLAMA_MAX_LOADED_MODELS"), "3")
        self.assertEqual(env.get("OLLAMA_KEEP_ALIVE"), "15m")

    def test_cli_dry_run_supports_prose_ingress_regime(self) -> None:
        import json as _json
        import modal_paper4_sweep as mps

        with tempfile.TemporaryDirectory() as tmp:
            rc = mps.cli_main(["--dry-run", "--regime", "prose_ingress", "--out-dir", tmp])
            self.assertEqual(rc, 0)
            axis1_files = list(Path(tmp).glob("p4_05_axis1_dryrun_prose_ingress_*.json"))
            self.assertEqual(len(axis1_files), 1)
            data = _json.loads(axis1_files[0].read_text(encoding="utf-8"))
            self.assertEqual(data["scenario"]["scenario_id"], "vendor-reconciliation-84usd-prose-ingress")
            self.assertEqual(data["scenario"]["regime"], "prose_ingress")


if __name__ == "__main__":
    unittest.main()
