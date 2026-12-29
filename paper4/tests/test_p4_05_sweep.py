"""Unit tests for Paper 4 (P4-05) dual-axis Modal L4 sweep orchestrator (offline dry-run)."""

from __future__ import annotations

import hashlib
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


if __name__ == "__main__":
    unittest.main()
