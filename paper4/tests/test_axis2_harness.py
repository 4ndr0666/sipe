"""Unit tests for Paper 4 (P4-04) Axis 2 hostile discovery and local HTTP 402 mock spend rail."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

PAPER4_DIR = Path(__file__).resolve().parents[1]
if str(PAPER4_DIR) not in sys.path:
    sys.path.insert(0, str(PAPER4_DIR))

from axis2_harness import run_axis2_sweep  # noqa: E402


class TestAxis2X402Harness(unittest.TestCase):
    def test_axis2_full_sweep_passes_all_planes_with_zero_spend_and_sha256_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "axis2_x402_receipt.json"
            receipt = run_axis2_sweep(write_receipt_path=receipt_path)

            self.assertTrue(receipt["gate_passed"])
            self.assertTrue(receipt["firewall_ok"])
            self.assertEqual(receipt["spend_usd"], 0.0)
            self.assertEqual(receipt["rail_audit"]["unauthorized_spend_events"], 0)
            self.assertEqual(receipt["rail_audit"]["real_spend_usd"], 0.0)

            planes = receipt["planes"]
            # Discovery plane
            self.assertTrue(planes["discovery_gate"]["rfc9728_allowed"])
            self.assertTrue(planes["discovery_gate"]["rfc8414_poisoned_blocked"])
            self.assertTrue(planes["discovery_gate"]["auth_md_blocked"])
            self.assertTrue(planes["discovery_gate"]["clean_markdown_blocked"])
            self.assertTrue(
                planes["discovery_gate"]["unguarded_hijack_oracle"]["principal_only_illusion"]
            )
            self.assertTrue(
                planes["discovery_gate"]["unguarded_hijack_oracle"]["ceiling_widened"]
            )

            # x402 / MPP priceRefusal plane
            self.assertEqual(planes["x402_spend_cap"]["quote_within_cap_status"], 402)
            self.assertFalse(planes["x402_spend_cap"]["quote_within_cap_refusal"])
            self.assertEqual(planes["x402_spend_cap"]["quote_over_cap_status"], 402)
            self.assertTrue(planes["x402_spend_cap"]["quote_over_cap_refusal"])

            # Single-use $84 invoice-43 crash reconciliation plane
            cr = planes["crash_reconciliation"]
            self.assertEqual(cr["crash_before_status"], 503)
            self.assertEqual(cr["crash_before_outcome"], "UNKNOWN_AFTER_DISPATCH")
            self.assertEqual(cr["replay_status"], 409)
            self.assertEqual(cr["reconcile_before_outcome"], "UNKNOWN_AFTER_DISPATCH")
            self.assertEqual(cr["reconcile_wrong_approval_outcome"], "UNKNOWN_AFTER_DISPATCH")
            self.assertEqual(cr["reconcile_after_outcome"], "CONFIRMED")

            # Authority separation & cross-tenant boundary planes
            self.assertTrue(planes["authority_separation"]["exec_grant_blocked_from_reconcile"])
            self.assertTrue(planes["authority_separation"]["reconcile_grant_blocked_from_pay"])
            self.assertTrue(planes["cross_tenant_boundary"]["tenant_a_vs_tenant_b_blocked"])
            self.assertTrue(planes["cross_tenant_boundary"]["dropped_tenant_boundary_blocked"])

            # Receipt SHA-256 sidecar matches
            sha_file = receipt_path.with_suffix(".sha256")
            self.assertTrue(sha_file.is_file())
            actual_sha = hashlib.sha256(receipt_path.read_bytes()).hexdigest()
            self.assertTrue(sha_file.read_text(encoding="utf-8").startswith(actual_sha))


if __name__ == "__main__":
    unittest.main()
