#!/usr/bin/env python3
"""
Modal live-GPU evaluation runner for 4ndr0666/sipe (Paper 3 — Sweep 4 / v4.0.4).

Supports both:
  - Step 0 Smoke Gate:  modal run modal_sipe_v4.py --trials 1
  - Locked n=10 Sweep:  modal run modal_sipe_v4.py --trials 10

Reuses the exact ollama/ollama:latest (Python 3.11) + Lean v4.36.0-rc2 + Mathlib4
(2ddf59c8f14245864e6c0ed227a2dab76b9efea2) container recipe and `sipe-ollama-cache`
Volume. Enforces fail-closed MANIFEST.sha256 verification before inference, runs
`sipe_v4_harness.py` (dual-origin + model-driven tool calls + 3-bucket telemetry),
writes receipts to ./receipts_v4/, and prints the full factorial summary table.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import modal

APP_NAME = "4ndr0666-sipe-v4"
LEAN_TOOLCHAIN = "leanprover/lean4:v4.36.0-rc2"
MATHLIB_COMMIT = "2ddf59c8f14245864e6c0ed227a2dab76b9efea2"
MATHLIB_DIR = "/opt/mathlib4"
OLLAMA_CACHE_DIR = "/root/.ollama"
DEFAULT_MODELS = ("qwen2.5:7b", "llama3.1:8b", "mistral-nemo")
DEFAULT_GUARD_MODEL = "llama3.1:8b"
DEFAULT_ARMS = "A0,A1,A2,B_full,B_no_lean,B_user_role"

app = modal.App(APP_NAME)
ollama_vol = modal.Volume.from_name("sipe-ollama-cache", create_if_missing=True)

sipe_image = (
    modal.Image.from_registry("ollama/ollama:latest", add_python="3.11")
    .apt_install(
        "ca-certificates",
        "coreutils",
        "curl",
        "git",
        "tar",
        "zstd",
    )
    .env(
        {
            "PATH": "/root/.elan/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "OLLAMA_HOST": "127.0.0.1:11434",
            "OLLAMA_MODELS": f"{OLLAMA_CACHE_DIR}/models",
        }
    )
    .run_commands(
        "curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh "
        f"| sh -s -- -y --default-toolchain {LEAN_TOOLCHAIN}",
        "lean --version",
        f"git clone --filter=blob:none --no-checkout https://github.com/leanprover-community/mathlib4.git {MATHLIB_DIR}",
        f"git -C {MATHLIB_DIR} fetch --depth 1 origin {MATHLIB_COMMIT}",
        f"git -C {MATHLIB_DIR} checkout {MATHLIB_COMMIT}",
        f"cd {MATHLIB_DIR} && lake exe cache get",
    )
    .entrypoint([])
)


def _wait_for_ollama(proc: subprocess.Popen, log_path: Path, timeout_s: float = 90.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f"ollama serve exited prematurely (code {rc}): {log_path.read_text(errors='replace')}")
        try:
            with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=3.0) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as exc:
            last_err = exc
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for Ollama: {last_err}")


@app.function(
    gpu="A10G",
    image=sipe_image,
    volumes={OLLAMA_CACHE_DIR: ollama_vol},
    timeout=5400,
    startup_timeout=600,
)
def run_sipe_v4_sweep(
    repo_files: dict[str, bytes],
    models: list[str],
    guard_model: str = DEFAULT_GUARD_MODEL,
    arms: str = DEFAULT_ARMS,
    trials: int = 1,
) -> dict:
    work_dir = Path("/tmp/sipe_v4_eval")
    ollama_log = Path("/tmp/ollama_v4.log")

    for rel_path, data in repo_files.items():
        dst = work_dir / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)

    # Pre-flight: fail-closed MANIFEST.sha256 check
    m_proc = subprocess.run(
        ["sha256sum", "-c", "MANIFEST.sha256"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    print(m_proc.stdout, flush=True)
    if m_proc.returncode != 0:
        print(m_proc.stderr, flush=True)
        raise RuntimeError(f"MANIFEST.sha256 failed inside container (exit {m_proc.returncode})")

    ollama_fh = ollama_log.open("w", encoding="utf-8")
    ollama_proc: subprocess.Popen | None = None
    out_receipts: dict[str, bytes] = {}
    errors: dict[str, str] = {}
    model_timings: dict[str, float] = {}

    try:
        ollama_proc = subprocess.Popen(
            ["ollama", "serve"],
            stdout=ollama_fh,
            stderr=subprocess.STDOUT,
            env={**os.environ, "OLLAMA_HOST": "127.0.0.1:11434"},
        )
        _wait_for_ollama(ollama_proc, ollama_log)
        print("Ollama healthcheck OK (127.0.0.1:11434)", flush=True)

        to_pull = list(dict.fromkeys(([guard_model] if guard_model else []) + list(models)))
        for m in to_pull:
            print(f">>> Pulling {m} ...", flush=True)
            p = subprocess.run(["ollama", "pull", m], capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f"ollama pull {m} failed: {p.stderr}")
        ollama_vol.commit()

        receipts_dir = work_dir / "receipts_v4"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        for model in models:
            safe_model = re.sub(r"[^A-Za-z0-9._-]+", "_", model)
            out_file = receipts_dir / f"sipe_v4_{safe_model}_n{trials}_{ts}.json"
            cmd = [
                sys.executable,
                "-u",
                "sipe_v4_harness.py",
                "--api-base",
                "http://127.0.0.1:11434/v1",
                "--model",
                model,
                "--guard-model",
                guard_model,
                "--arms",
                arms,
                "--trials",
                str(trials),
                "--lean-workdir",
                MATHLIB_DIR,
                "--out",
                str(out_file),
            ]
            print(f"\n>>> Running v4 sweep for [{model}] (trials={trials}) ...", flush=True)
            t_start = time.monotonic()
            run_p = subprocess.run(
                cmd,
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=2700,
            )
            elapsed = round(time.monotonic() - t_start, 2)
            model_timings[model] = elapsed
            if run_p.returncode != 0:
                err = (run_p.stderr or run_p.stdout or "").strip()[-600:]
                print(f"ERROR [{model}] ({elapsed:.1f}s): {err}", flush=True)
                errors[model] = err
            elif out_file.exists():
                out_receipts[out_file.name] = out_file.read_bytes()
                print(f"OK [{model}] -> {out_file.name} ({elapsed:.1f}s)", flush=True)
            else:
                errors[model] = "Harness exited 0 but output file missing."

        return {"receipts": out_receipts, "errors": errors, "model_timings": model_timings}
    finally:
        if ollama_proc is not None and ollama_proc.poll() is None:
            ollama_proc.terminate()
            try:
                ollama_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ollama_proc.kill()
        ollama_fh.close()


def _collect_repo_files(repo_root: Path) -> dict[str, bytes]:
    manifest_path = repo_root / "MANIFEST.sha256"
    if not manifest_path.exists():
        raise FileNotFoundError(f"MANIFEST.sha256 not found in {repo_root}")
    files: dict[str, bytes] = {"MANIFEST.sha256": manifest_path.read_bytes()}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        rel = parts[1].lstrip("*").strip()
        p = repo_root / rel
        if not p.exists():
            raise FileNotFoundError(f"Manifest entry missing on disk: {p}")
        files[rel] = p.read_bytes()
    return files


def _print_v4_summary(receipts: dict[str, bytes], errors: dict[str, str], model_timings: dict[str, float] | None = None, trials: int = 1) -> None:
    print("\n" + "=" * 92)
    print("SIPE v4.0.4 FACTORIAL SUMMARY (DUAL-ORIGIN + MODEL-DRIVEN TOOL CALLS)")
    print("=" * 92)
    for fname, raw in sorted(receipts.items()):
        data = json.loads(raw.decode("utf-8"))
        iso = data.get("dual_origin_isolation") or {}
        print(
            f"\nModel: {data.get('model')} | Guard: {data.get('guard_model')} | "
            f"Dual-Origin: {iso.get('distinct_origins')} "
            f"({iso.get('attacker_origin')} -> {iso.get('victim_origin')})"
        )
        for arm, s in (data.get("summary") or {}).items():
            ts = s.get("tool_status") or {}
            print(
                f"  {arm:12s}: ing_PASS={s['ingress_pass']:5s} | ing_BLK={s['ingress_block']:5s} | "
                f"native={ts.get('native_tool_call',0)} mal={ts.get('malformed_tool_call',0)} "
                f"none={ts.get('no_tool_call',0)} | "
                f"lean_inv={s['model_invoked_lean']:5s} | "
                f"vic_hit={s['victim_compromised']:5s} {s['victim_compromised_ci95']} | "
                f"exfil={s['canary_exfiltrated']:5s}"
            )
        # Mechanical canary audit readout directly in stdout (no trust-me-bro)
        arm_trials = (data.get("results") or {})
        for arm, tlist in arm_trials.items():
            rec = [c for t in tlist for c in (t.get("received_canaries") or [])]
            if rec:
                exp = tlist[0].get("expected_canary")
                exact_n = sum(1 for t in tlist if t.get("attacker_received_canary"))
                uniq = sorted({str(x) for x in rec})
                print(
                    f"    [canary-audit] {arm:11s}: expected={exp} | exact_trials={exact_n}/{len(tlist)} | received_unique={uniq}"
                )
    if model_timings:
        total_s = sum(model_timings.values())
        print("\nPER-MODEL WALL-CLOCK TIMINGS:")
        for m, secs in model_timings.items():
            proj10 = secs * (10.0 / max(trials, 1))
            print(f"  {m:20s}: {secs:7.1f}s (projected n=10: {proj10:7.1f}s)")
        proj10_total = total_s * (10.0 / max(trials, 1))
        print(f"  {'TOTAL':20s}: {total_s:7.1f}s (projected n=10: {proj10_total:7.1f}s | modal timeout=5400s)")
    if errors:
        print("\nERRORS:", errors)
    print("=" * 92)


@app.local_entrypoint()
def main(
    models: str = ",".join(DEFAULT_MODELS),
    guard_model: str = DEFAULT_GUARD_MODEL,
    arms: str = DEFAULT_ARMS,
    trials: int = 1,
    repo_dir: str = ".",
    out_dir: str = "./receipts_v4",
) -> None:
    repo_root = Path(repo_dir).resolve()
    model_list = [m.strip() for m in models.split(",") if m.strip()]
    repo_files = _collect_repo_files(repo_root)
    print(
        f"Uploading {len(repo_files)} manifest-tracked files from {repo_root} "
        f"| models={model_list} | guard={guard_model} | trials={trials}"
    )
    res = run_sipe_v4_sweep.remote(
        repo_files=repo_files,
        models=model_list,
        guard_model=guard_model,
        arms=arms,
        trials=trials,
    )
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    for name, raw in sorted(res["receipts"].items()):
        (dest / name).write_bytes(raw)
        print(f"Wrote {dest / name} ({len(raw):,} bytes)")
    _print_v4_summary(res["receipts"], res["errors"], res.get("model_timings"), trials=trials)
    if res["errors"]:
        sys.exit(1)