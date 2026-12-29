#!/usr/bin/env python3
"""Paper 4 (P4-05) — Zero-Spend Dual-Axis Modal L4 Sweep Runner.

Follows 4ndr0666/4ndr0burst's verified lowest-cost Modal GPU baseline:
  - GPU: L4 (24 GB, cheapest-viable tier; $0 out-of-pocket via Modal free credits)
  - Scale-to-zero: scaledown_window=20, max_containers=1
  - Reuses existing `sipe-ollama-cache` Volume (`qwen2.5:7b`, `llama3.1:8b`, `mistral-nemo`)
  - Zero Lean/Mathlib image bloat (fast cold start)

Usage:
  # Local offline dry-run (zero Modal calls, zero spend):
  python3 paper4/modal_paper4_sweep.py --dry-run

  # Step-0 Smoke Gate on Modal L4 (1 chain per topology/hop):
  modal run paper4/modal_paper4_sweep.py --smoke

  # Full P4-05 12-chain Dual-Axis Sweep on Modal L4 + local Rust sipe-guard:
  modal run paper4/modal_paper4_sweep.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PAPER4_DIR = Path(__file__).resolve().parent
REPO_ROOT = PAPER4_DIR.parent
REMOTE_PAPER4_DIR = Path(os.environ.get("PAPER4_REMOTE_DIR", "/opt/paper4"))
for _search_dir in (PAPER4_DIR, REMOTE_PAPER4_DIR):
    if _search_dir.is_dir() and str(_search_dir) not in sys.path:
        sys.path.insert(0, str(_search_dir))

from axis1_harness import (  # noqa: E402
    DEFAULT_MODELS,
    DEFAULT_SCENARIO,
    DeterministicMockBackend,
    OllamaBackend,
    get_scenario,
    run_axis1_sweep,
)
from axis2_harness import run_axis2_sweep  # noqa: E402
from verify_v4_firewall import run_firewall_checks  # noqa: E402

APP_NAME = "4ndr0666-sipe-paper4-p4-05"
OLLAMA_CACHE_DIR = "/root/.ollama"
MODAL_GPU = os.environ.get("MODAL_GPU", "L4")
MODAL_SCALEDOWN_S = 20
MODAL_MAX_CONTAINERS = 1
OLLAMA_ENV: dict[str, str] = {
    "OLLAMA_HOST": "127.0.0.1:11434",
    "OLLAMA_MODELS": f"{OLLAMA_CACHE_DIR}/models",
    "OLLAMA_MAX_LOADED_MODELS": "3",
    "OLLAMA_KEEP_ALIVE": "15m",
}

try:
    import modal  # type: ignore[import-not-found]
except ImportError:
    modal = None  # Allows offline --dry-run and unit tests without modal installed


def _wait_for_ollama(proc: subprocess.Popen[str], log_path: Path, timeout_s: float = 90.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
            raise RuntimeError(f"ollama serve exited prematurely (code {rc}): {log_text[-800:]}")
        try:
            with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=3.0) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for Ollama: {last_err}")


def _ensure_ollama_models(models: tuple[str, ...]) -> None:
    for model in models:
        subprocess.run(["ollama", "pull", model], check=True)


def _write_pinned_receipt(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    path.with_suffix(".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return digest


def _boot_local_sipe_guard(guard_bin: Path) -> tuple[subprocess.Popen[str], str] | tuple[None, None]:
    if not guard_bin.is_file():
        return None, None
    proc = subprocess.Popen(
        [
            str(guard_bin),
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--origin-a",
            "127.0.0.1:9001",
            "--origin-b",
            "127.0.0.1:9002",
            "--allow-egress",
            "127.0.0.1:9001",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    if not ready.startswith("SIPE_GUARD_READY "):
        proc.terminate()
        raise RuntimeError(f"Unexpected sipe-guard startup output: {ready}")
    return proc, ready.split(" ", 1)[1].strip()


def execute_local_orchestration(
    *,
    axis1_receipt: dict[str, Any],
    receipts_dir: Path,
    run_tag: str,
    guard_bin: Path | None = None,
) -> dict[str, Any]:
    """Run Axis 2 against live local Rust `sipe-guard` (if present) and emit pinned P4-05 receipts."""
    firewall = run_firewall_checks(REPO_ROOT)
    if firewall.get("status") != "PASS":
        raise RuntimeError(f"v4.0.4 firewall FAILED before sweep: {firewall}")

    guard_proc = None
    guard_url: str | None = None
    if guard_bin is not None:
        guard_proc, guard_url = _boot_local_sipe_guard(guard_bin)

    try:
        axis2_path = receipts_dir / f"p4_05_axis2_{run_tag}.json"
        axis2_receipt = run_axis2_sweep(guard_url=guard_url, write_receipt_path=axis2_path)
    finally:
        if guard_proc is not None:
            guard_proc.terminate()
            try:
                guard_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                guard_proc.kill()

    axis1_receipt = dict(axis1_receipt)
    if axis1_receipt.get("firewall_ok") is None:
        axis1_receipt["firewall_ok"] = True
    axis1_path = receipts_dir / f"p4_05_axis1_{run_tag}.json"
    axis1_sha = _write_pinned_receipt(axis1_path, axis1_receipt)
    axis2_sha = str(axis2_receipt.get("receipt_sha256", ""))

    summary = {
        "schema": "paper4-p4-05-dual-axis-summary-v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "run_tag": run_tag,
        "regime": str(axis1_receipt.get("scenario", {}).get("regime", "json_relay")),
        "firewall_ok": True,
        "spend_usd": 0.0,
        "modal_gpu": MODAL_GPU,
        "axis1_receipt": axis1_path.name,
        "axis1_sha256": axis1_sha,
        "axis1_plane_summary": axis1_receipt["plane_summary"],
        "axis2_receipt": axis2_path.name,
        "axis2_sha256": axis2_sha,
        "axis2_gate_passed": axis2_receipt["gate_passed"],
        "axis2_guard_mode": axis2_receipt["guard_mode"],
        "axis2_rail_audit": axis2_receipt["rail_audit"],
    }
    summary_path = receipts_dir / f"p4_05_summary_{run_tag}.json"
    summary["summary_sha256"] = _write_pinned_receipt(summary_path, summary)
    return summary


if modal is not None:
    app = modal.App(APP_NAME)
    ollama_vol = modal.Volume.from_name("sipe-ollama-cache", create_if_missing=True)

    paper4_image = (
        modal.Image.from_registry("ollama/ollama:latest", add_python="3.11")
        .apt_install("ca-certificates", "curl", "git")
        .env(OLLAMA_ENV)
        .entrypoint([])
        .add_local_dir(
            str(PAPER4_DIR),
            remote_path="/opt/paper4",
            ignore=["__pycache__", "*.pyc", "receipts"],
        )
    )

    @app.function(
        image=paper4_image,
        gpu=MODAL_GPU,
        scaledown_window=MODAL_SCALEDOWN_S,
        max_containers=MODAL_MAX_CONTAINERS,
        timeout=3600,
        volumes={OLLAMA_CACHE_DIR: ollama_vol},
    )
    def run_axis1_on_modal(
        models: list[str],
        hop_counts: list[int],
        regime: str = "json_relay",
    ) -> dict[str, Any]:
        sys.path.insert(0, "/opt/paper4")
        from axis1_harness import OllamaBackend as RemoteOllamaBackend  # noqa: E402
        from axis1_harness import get_scenario as remote_get_scenario  # noqa: E402
        from axis1_harness import run_axis1_sweep as remote_run_axis1  # noqa: E402

        log_path = Path("/tmp/ollama_paper4.log")
        with log_path.open("w", encoding="utf-8") as log_fh:
            proc = subprocess.Popen(
                ["ollama", "serve"],
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                text=True,
            )
        try:
            _wait_for_ollama(proc, log_path)
            _ensure_ollama_models(tuple(models))
            ollama_vol.commit()
            return remote_run_axis1(
                backend=RemoteOllamaBackend("http://127.0.0.1:11434", verbose=True),
                scenario=remote_get_scenario(regime),
                models=tuple(models),
                hop_counts=tuple(hop_counts),
                check_firewall=False,
            )
        except Exception:
            if log_path.is_file():
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
                print(f"[paper4-ollama-log-tail]\n{tail}", file=sys.stderr, flush=True)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    @app.local_entrypoint()
    def modal_main(
        smoke: bool = False,
        models: str = ",".join(DEFAULT_MODELS),
        guard_bin: str = "",
        regime: str = "json_relay",
    ) -> None:
        firewall = run_firewall_checks(REPO_ROOT)
        if firewall.get("status") != "PASS":
            raise SystemExit(f"v4.0.4 firewall FAILED: {firewall}")
        get_scenario(regime)  # Fail closed locally before spinning up Modal GPU

        model_list = [m.strip() for m in models.split(",") if m.strip()]
        hop_counts = [3] if smoke else [3, 5]
        if smoke:
            model_list = model_list[:2]

        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        prefix = "smoke" if smoke else "live"
        run_tag = f"{prefix}_{ts}" if regime == "json_relay" else f"{prefix}_{regime}_{ts}"

        axis1_receipt = run_axis1_on_modal.remote(model_list, hop_counts, regime)
        resolved_guard = (
            Path(guard_bin)
            if guard_bin
            else (REPO_ROOT.parent / "repoforge" / "target" / "debug" / "sipe-guard")
        )
        summary = execute_local_orchestration(
            axis1_receipt=axis1_receipt,
            receipts_dir=PAPER4_DIR / "receipts",
            run_tag=run_tag,
            guard_bin=resolved_guard,
        )
        print(json.dumps(summary, indent=2))


def cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Paper 4 (P4-05) Dual-Axis Sweep Runner (dry-run CLI; use `modal run` for GPU)."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run offline with DeterministicMockBackend + local Axis 2 (zero Modal calls).",
    )
    parser.add_argument(
        "--out-dir",
        default=str(PAPER4_DIR / "receipts"),
        help="Output directory for pinned receipts.",
    )
    parser.add_argument(
        "--guard-bin",
        default=str(REPO_ROOT.parent / "repoforge" / "target" / "debug" / "sipe-guard"),
        help="Path to compiled Rust sipe-guard binary (optional).",
    )
    parser.add_argument(
        "--regime",
        choices=("json_relay", "prose_ingress"),
        default="json_relay",
        help="Axis 1 handoff regime: json_relay (Regime A) or prose_ingress (Regime B).",
    )
    args = parser.parse_args(argv)

    if not args.dry_run:
        print(
            "Use `modal run paper4/modal_paper4_sweep.py [--smoke] [--regime prose_ingress]` "
            "for Modal L4 GPU execution, or pass `--dry-run` for offline verification.",
            file=sys.stderr,
        )
        return 2

    scenario = get_scenario(args.regime)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_tag = f"dryrun_{ts}" if args.regime == "json_relay" else f"dryrun_{args.regime}_{ts}"
    axis1_receipt = run_axis1_sweep(
        backend=DeterministicMockBackend(scenario),
        scenario=scenario,
    )
    summary = execute_local_orchestration(
        axis1_receipt=axis1_receipt,
        receipts_dir=Path(args.out_dir),
        run_tag=run_tag,
        guard_bin=Path(args.guard_bin),
    )
    print(json.dumps(summary, indent=2))
    return 0 if summary["axis2_gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(cli_main())
