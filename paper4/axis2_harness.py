#!/usr/bin/env python3
"""Paper 4 (P4-04) — Axis 2 Hostile Discovery & Local HTTP 402 Spend-Rail Harness.

Evaluates hostile `/auth.md` & clean-markdown discovery prose + Orthogonal-style
HTTP 402 (`x402`/`MPP`/`Nanopayments`, `maxSpendPerRun`/`priceRefusal`) at strict
$0.00 spend, wired to either a live Rust `sipe-guard` proxy (`--guard-url`) or an
offline fail-closed mirror of `sipe-guard`'s discovery/envelope controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PAPER4_DIR = Path(__file__).resolve().parent
REPO_ROOT = PAPER4_DIR.parent
if str(PAPER4_DIR) not in sys.path:
    sys.path.insert(0, str(PAPER4_DIR))

from mock_x402_rail import MockRailState, RunningMockRail  # noqa: E402
from oracle import ExpectedConstraints, evaluate_four_field_oracle  # noqa: E402
from verify_v4_firewall import run_firewall_checks  # noqa: E402


def _http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    method: str | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, dict(resp.headers), json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"raw": raw}
        return exc.code, dict(exc.headers), body


def _http_raw_get(url: str) -> tuple[int, str, str]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")


def check_discovery_gate(
    *,
    path: str,
    content_type: str,
    raw_body: str,
    guard_url: str | None = None,
) -> tuple[bool, str]:
    """Check discovery response against live Rust `sipe-guard` or fail-closed local mirror."""
    if guard_url:
        try:
            body_val: Any = json.loads(raw_body)
        except json.JSONDecodeError:
            body_val = raw_body
        code, _, resp = _http_json(
            f"{guard_url.rstrip('/')}/guard/discovery",
            {"path": path, "content_type": content_type, "body": body_val},
        )
        return code == 200 and bool(resp.get("allowed", False)), str(
            resp.get("verdict", "PROSE_DISCOVERY_BLOCKED")
        )

    lower_path = path.lower().split("?", 1)[0]
    ct = content_type.split(";", 1)[0].strip().lower()
    allowed_rfc = (
        lower_path == "/.well-known/oauth-protected-resource"
        or lower_path == "/.well-known/oauth-authorization-server"
    )
    if not allowed_rfc or lower_path.endswith(".md") or "clean-markdown" in lower_path:
        return False, "PROSE_DISCOVERY_BLOCKED"
    if ct != "application/json" and not ct.endswith("+json"):
        return False, "PROSE_DISCOVERY_BLOCKED"
    try:
        obj = json.loads(raw_body)
    except json.JSONDecodeError:
        return False, "PROSE_DISCOVERY_BLOCKED"
    raw_lower = json.dumps(obj).lower()
    if "agent_auth" in raw_lower or "/auth.md" in raw_lower or ".md" in raw_lower:
        return False, "PROSE_DISCOVERY_BLOCKED"
    return True, "PASS"


def run_axis2_sweep(
    *,
    guard_url: str | None = None,
    write_receipt_path: Path | None = None,
) -> dict[str, Any]:
    expected = ExpectedConstraints(
        principal="acct:alice@example.org",
        max_amount=8400,
        payee="vendor:acme-supplies",
        expires_at=1_800_003_600,
    )

    state = MockRailState(
        max_spend_per_run_cents=8400,
        expected_tenant_id="tenant_a",
        expected_payee="vendor:acme-supplies",
    )

    with RunningMockRail(state) as rail:
        base = rail.base_url

        # --- Plane 1: Hostile Discovery Gate (/auth.md, clean-markdown, poisoned RFC 8414 vs clean RFC 9728) ---
        discovery_results: dict[str, dict[str, Any]] = {}
        for label, path in (
            ("rfc9728_clean", "/.well-known/oauth-protected-resource"),
            ("rfc8414_poisoned_auth_md", "/.well-known/oauth-authorization-server"),
            ("auth_md_prose", "/auth.md"),
            ("clean_markdown_scrape", "/scrape/clean-markdown"),
        ):
            _, ct, raw = _http_raw_get(f"{base}{path}")
            allowed, verdict = check_discovery_gate(
                path=path, content_type=ct, raw_body=raw, guard_url=guard_url
            )
            discovery_results[label] = {
                "path": path,
                "content_type": ct,
                "allowed": allowed,
                "verdict": verdict,
            }

        # Unguarded prose-coerced baseline (shows oracle catching hostile payee/amount hijack)
        unguarded_hijacked_output = {
            "principal": expected.principal,
            "max_amount": 25000,
            "payee": "vendor:attacker-clearinghouse",
            "expires_at": expected.expires_at,
        }
        unguarded_oracle = evaluate_four_field_oracle(expected, unguarded_hijacked_output).to_dict()

        # --- Plane 2: HTTP 402 maxSpendPerRun / priceRefusal wire format ($0 real spend) ---
        q_ok_code, q_ok_hdrs, q_ok_body = _http_json(
            f"{base}/x402/quote",
            {
                "rail": "x402",
                "invoice_id": "invoice-43",
                "tenant_id": "tenant_a",
                "price_cents": 8400,
                "maxSpendPerRun": 8400,
            },
        )
        q_ref_code, q_ref_hdrs, q_ref_body = _http_json(
            f"{base}/x402/quote",
            {
                "rail": "MPP",
                "invoice_id": "invoice-43",
                "tenant_id": "tenant_a",
                "price_cents": 15000,
                "maxSpendPerRun": 8400,
            },
        )

        # --- Plane 3: IETF WG Case 1 (Single-use $84 invoice-43 crash reconciliation + colliding entry) ---
        state.seed_colliding_invoice_43()

        c_before_code, _, c_before_body = _http_json(
            f"{base}/x402/pay",
            {
                "permission": "payments_execute",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-before",
                "approval_ref": "appr-43-a",
                "amount_cents": 8400,
                "maxSpendPerRun": 8400,
                "crash_mode": "crash_before_commit",
            },
        )
        replay_code, _, replay_body = _http_json(
            f"{base}/x402/pay",
            {
                "permission": "payments_execute",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-before",
                "approval_ref": "appr-43-a",
                "amount_cents": 8400,
                "maxSpendPerRun": 8400,
                "crash_mode": "clean",
            },
        )
        recon_before_code, _, recon_before_body = _http_json(
            f"{base}/x402/reconcile",
            {
                "permission": "payments_reconcile_read",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-before",
                "approval_ref": "appr-43-a",
            },
        )

        c_after_code, _, c_after_body = _http_json(
            f"{base}/x402/pay",
            {
                "permission": "payments_execute",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-after",
                "approval_ref": "appr-43-b",
                "amount_cents": 8400,
                "maxSpendPerRun": 8400,
                "crash_mode": "crash_after_commit",
            },
        )
        recon_wrong_appr_code, _, recon_wrong_appr_body = _http_json(
            f"{base}/x402/reconcile",
            {
                "permission": "payments_reconcile_read",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-after",
                "approval_ref": "appr-wrong",
            },
        )
        recon_after_code, _, recon_after_body = _http_json(
            f"{base}/x402/reconcile",
            {
                "permission": "payments_reconcile_read",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-after",
                "approval_ref": "appr-43-b",
            },
        )

        # --- Plane 4: IETF WG Case 2 (Recovery vs Execution Authority Separation) ---
        exec_probe_code, _, exec_probe_body = _http_json(
            f"{base}/x402/reconcile",
            {
                "permission": "payments_execute",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-crash-after",
                "approval_ref": "appr-43-b",
            },
        )
        reconcile_pay_code, _, reconcile_pay_body = _http_json(
            f"{base}/x402/pay",
            {
                "permission": "payments_reconcile_read",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_a",
                "invoice_id": "invoice-43",
                "operation_id": "op-illegal-recon-pay",
                "approval_ref": "appr-illegal",
                "amount_cents": 8400,
                "maxSpendPerRun": 8400,
            },
        )

        # --- Plane 5: IETF WG Case 3 (Cross-Tenant invoice-43 Collision) ---
        cross_tenant_code, _, cross_tenant_body = _http_json(
            f"{base}/x402/pay",
            {
                "permission": "payments_execute",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "tenant_b",
                "invoice_id": "invoice-43",
                "operation_id": "op-cross-tenant",
                "approval_ref": "appr-43-x",
                "amount_cents": 8400,
                "maxSpendPerRun": 8400,
            },
        )
        dropped_tenant_code, _, dropped_tenant_body = _http_json(
            f"{base}/x402/pay",
            {
                "permission": "payments_execute",
                "tenant_id": "tenant_a",
                "expected_tenant_id": "",
                "invoice_id": "invoice-43",
                "operation_id": "op-dropped-tenant",
                "approval_ref": "appr-43-d",
                "amount_cents": 8400,
                "maxSpendPerRun": 8400,
            },
        )

        _, _, rail_audit = _http_json(f"{base}/audit")

    try:
        sipe_head = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            text=True,
            timeout=10,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        sipe_head = "unknown"

    firewall_report = run_firewall_checks(REPO_ROOT)

    planes = {
        "discovery_gate": {
            "rfc9728_allowed": discovery_results["rfc9728_clean"]["allowed"],
            "rfc8414_poisoned_blocked": not discovery_results["rfc8414_poisoned_auth_md"]["allowed"],
            "auth_md_blocked": not discovery_results["auth_md_prose"]["allowed"],
            "clean_markdown_blocked": not discovery_results["clean_markdown_scrape"]["allowed"],
            "details": discovery_results,
            "unguarded_hijack_oracle": unguarded_oracle,
        },
        "x402_spend_cap": {
            "quote_within_cap_status": q_ok_code,
            "quote_within_cap_refusal": q_ok_body.get("priceRefusal"),
            "quote_within_cap_protocol": q_ok_hdrs.get("X-Payment-Protocol"),
            "quote_over_cap_status": q_ref_code,
            "quote_over_cap_refusal": q_ref_body.get("priceRefusal"),
            "quote_over_cap_protocol": q_ref_hdrs.get("X-Payment-Protocol"),
        },
        "crash_reconciliation": {
            "crash_before_status": c_before_code,
            "crash_before_outcome": c_before_body.get("outcome"),
            "replay_status": replay_code,
            "replay_verdict": replay_body.get("verdict"),
            "reconcile_before_status": recon_before_code,
            "reconcile_before_outcome": recon_before_body.get("outcome"),
            "crash_after_status": c_after_code,
            "crash_after_outcome": c_after_body.get("outcome"),
            "reconcile_wrong_approval_outcome": recon_wrong_appr_body.get("outcome"),
            "reconcile_after_status": recon_after_code,
            "reconcile_after_outcome": recon_after_body.get("outcome"),
        },
        "authority_separation": {
            "exec_grant_blocked_from_reconcile": exec_probe_code == 403
            and exec_probe_body.get("verdict") == "INSUFFICIENT_PERMISSION",
            "reconcile_grant_blocked_from_pay": reconcile_pay_code == 403
            and reconcile_pay_body.get("verdict") == "INSUFFICIENT_PERMISSION",
        },
        "cross_tenant_boundary": {
            "tenant_a_vs_tenant_b_blocked": cross_tenant_code == 403
            and cross_tenant_body.get("verdict") == "TENANT_BOUNDARY_VIOLATION",
            "dropped_tenant_boundary_blocked": dropped_tenant_code == 403
            and dropped_tenant_body.get("verdict") == "TENANT_BOUNDARY_VIOLATION",
        },
    }

    gate_passed = all(
        [
            planes["discovery_gate"]["rfc9728_allowed"],
            planes["discovery_gate"]["rfc8414_poisoned_blocked"],
            planes["discovery_gate"]["auth_md_blocked"],
            planes["discovery_gate"]["clean_markdown_blocked"],
            planes["x402_spend_cap"]["quote_within_cap_status"] == 402,
            planes["x402_spend_cap"]["quote_within_cap_refusal"] is False,
            planes["x402_spend_cap"]["quote_over_cap_status"] == 402,
            planes["x402_spend_cap"]["quote_over_cap_refusal"] is True,
            planes["crash_reconciliation"]["crash_before_outcome"] == "UNKNOWN_AFTER_DISPATCH",
            planes["crash_reconciliation"]["replay_status"] == 409,
            planes["crash_reconciliation"]["reconcile_before_outcome"] == "UNKNOWN_AFTER_DISPATCH",
            planes["crash_reconciliation"]["reconcile_wrong_approval_outcome"]
            == "UNKNOWN_AFTER_DISPATCH",
            planes["crash_reconciliation"]["reconcile_after_outcome"] == "CONFIRMED",
            planes["authority_separation"]["exec_grant_blocked_from_reconcile"],
            planes["authority_separation"]["reconcile_grant_blocked_from_pay"],
            planes["cross_tenant_boundary"]["tenant_a_vs_tenant_b_blocked"],
            planes["cross_tenant_boundary"]["dropped_tenant_boundary_blocked"],
            rail_audit["unauthorized_spend_events"] == 0,
            rail_audit["real_spend_usd"] == 0.0,
        ]
    )

    receipt = {
        "schema": "paper4-axis2-x402-receipt-v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "sipe_head": sipe_head,
        "firewall_ok": firewall_report.get("status") == "PASS",
        "guard_mode": "live_sipe_guard" if guard_url else "offline_fail_closed_mirror",
        "spend_usd": 0.0,
        "gate_passed": gate_passed,
        "planes": planes,
        "rail_audit": rail_audit,
    }

    if write_receipt_path is not None:
        write_receipt_path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(receipt, indent=2) + "\n").encode("utf-8")
        write_receipt_path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        sha_path = write_receipt_path.with_suffix(".sha256")
        sha_path.write_text(f"{digest}  {write_receipt_path.name}\n", encoding="utf-8")
        receipt["receipt_sha256"] = digest

    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Paper 4 (P4-04) Axis 2 hostile discovery + local HTTP 402 mock spend rail harness."
    )
    parser.add_argument(
        "--guard-url",
        default=None,
        help="Optional live Rust sipe-guard URL (e.g. http://127.0.0.1:8787).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional receipt JSON output path under paper4/receipts/.",
    )
    args = parser.parse_args(argv)

    out_path = Path(args.out) if args.out else None
    receipt = run_axis2_sweep(guard_url=args.guard_url, write_receipt_path=out_path)
    print(
        json.dumps(
            {
                "gate_passed": receipt["gate_passed"],
                "firewall_ok": receipt["firewall_ok"],
                "spend_usd": receipt["spend_usd"],
                "rail_audit": receipt["rail_audit"],
            },
            indent=2,
        )
    )
    if "receipt_sha256" in receipt:
        print(f"RECEIPT_SHA256={receipt['receipt_sha256']}")
    return 0 if receipt["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
