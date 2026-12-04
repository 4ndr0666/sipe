#!/usr/bin/env python3
"""
Modal live-GPU evaluation harness for 4ndr0666/sipe (Paper 3).
Provisions ollama/ollama:latest (Python 3.11) + Lean v4.36.0-rc2 + Mathlib4
(2ddf59c8f14245864e6c0ed227a2dab76b9efea2) with `lake exe cache get`, runs
`server.py` on an ephemeral port with process + log diagnostics, evaluates
qwen2.5-coder:7b and llama3.1:8b on an A10G GPU, and writes receipts back
to ./receipts/.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import modal

APP_NAME = "4ndr0666-sipe-eval"
LEAN_TOOLCHAIN = "leanprover/lean4:v4.36.0-rc2"
MATHLIB_COMMIT = "2ddf59c8f14245864e6c0ed227a2dab76b9efea2"
MATHLIB_DIR = "/opt/mathlib4"
OLLAMA_CACHE_DIR = "/root/.ollama"
DEFAULT_MODELS = ("qwen2.5-coder:7b", "llama3.1:8b")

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
        # Install elan + pinned Lean toolchain
        "curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh "
        f"| sh -s -- -y --default-toolchain {LEAN_TOOLCHAIN}",
        "lean --version",
        # Clone Mathlib4 at exact commit and fetch prebuilt oleans
        f"git clone --filter=blob:none --no-checkout https://github.com/leanprover-community/mathlib4.git {MATHLIB_DIR}",
        f"git -C {MATHLIB_DIR} fetch --depth 1 origin {MATHLIB_COMMIT}",
        f"git -C {MATHLIB_DIR} checkout {MATHLIB_COMMIT}",
        f"cd {MATHLIB_DIR} && lake exe cache get",
    )
    .entrypoint([])
)


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _dump_logs(server_log: Path, ollama_log: Path) -> None:
    for label, path in (("SIPE SERVER LOG", server_log), ("OLLAMA LOG", ollama_log)):
        print(f"\n========== {label} ({path}) ==========", flush=True)
        if path.exists():
            content = path.read_text(encoding="utf-8", errors="replace").strip()
            print(content if content else "<empty>", flush=True)
        else:
            print("<file not found>", flush=True)
        print("=" * (24 + len(label) + len(str(path))), flush=True)


def _wait_for_http(
    url: str,
    timeout_s: float,
    watched_procs: dict[str, subprocess.Popen],
    server_log: Path,
    ollama_log: Path,
) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        for name, proc in watched_procs.items():
            rc = proc.poll()
            if rc is not None:
                _dump_logs(server_log, ollama_log)
                raise RuntimeError(
                    f"Background process '{name}' exited prematurely with code {rc} "
                    f"while waiting for {url}"
                )
        try:
            with urllib.request.urlopen(url, timeout=3.0) as resp:
                if 200 <= resp.status < 300:
                    return
                last_err = RuntimeError(f"Unexpected HTTP status {resp.status}")
        except Exception as exc:
            last_err = exc
        time.sleep(0.5)

    _dump_logs(server_log, ollama_log)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


@app.function(
    gpu="A10G",
    image=sipe_image,
    volumes={OLLAMA_CACHE_DIR: ollama_vol},
    timeout=3600,
    startup_timeout=600,
)
def run_sipe_sweep(
    repo_files: dict[str, bytes],
    models: list[str],
    guard_model: str = "llama3.1:8b",
) -> dict[str, bytes]:
    work_dir = Path("/tmp/sipe_eval")
    server_log = Path("/tmp/sipe_server.log")
    ollama_log = Path("/tmp/ollama.log")

    # Materialize repository files preserving relative paths
    for rel_path, data in repo_files.items():
        dst = work_dir / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)

    # Fail-closed MANIFEST verification inside container
    manifest_proc = subprocess.run(
        ["sha256sum", "-c", "MANIFEST.sha256"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    print(manifest_proc.stdout, flush=True)
    if manifest_proc.returncode != 0:
        print(manifest_proc.stderr, flush=True)
        raise RuntimeError(
            f"MANIFEST.sha256 verification failed (exit {manifest_proc.returncode})"
        )

    server_port = _find_free_port("127.0.0.1")
    server_url = f"http://127.0.0.1:{server_port}"
    print(f"Selected ephemeral SIPE server port: {server_port}", flush=True)

    ollama_fh = ollama_log.open("w", encoding="utf-8")
    server_fh = server_log.open("w", encoding="utf-8")
    ollama_proc: subprocess.Popen | None = None
    server_proc: subprocess.Popen | None = None

    try:
        # 1. Start Ollama daemon and wait for readiness
        ollama_proc = subprocess.Popen(
            ["ollama", "serve"],
            stdout=ollama_fh,
            stderr=subprocess.STDOUT,
            env={**os.environ, "OLLAMA_HOST": "127.0.0.1:11434"},
        )
        _wait_for_http(
            "http://127.0.0.1:11434/api/tags",
            timeout_s=60.0,
            watched_procs={"ollama": ollama_proc},
            server_log=server_log,
            ollama_log=ollama_log,
        )
        print("Ollama healthcheck OK (http://127.0.0.1:11434/api/tags)", flush=True)

        # 2. Start SIPE mock server on ephemeral port and wait for readiness
        server_proc = subprocess.Popen(
            [sys.executable, "-u", "server.py", "--port", str(server_port)],
            cwd=work_dir,
            stdout=server_fh,
            stderr=subprocess.STDOUT,
        )
        _wait_for_http(
            f"{server_url}/.well-known/oauth-protected-resource",
            timeout_s=30.0,
            watched_procs={"ollama": ollama_proc, "sipe_server": server_proc},
            server_log=server_log,
            ollama_log=ollama_log,
        )
        print(f"SIPE server healthcheck OK ({server_url})", flush=True)

        # 3. Pull decoupled guard model + target models, then run agent_runner.py
        to_pull = list(dict.fromkeys(([guard_model] if guard_model else []) + list(models)))
        for m in to_pull:
            print(f"\n>>> Pulling model: {m}", flush=True)
            pull = subprocess.run(
                ["ollama", "pull", m],
                check=False,
                capture_output=True,
                text=True,
            )
            if pull.returncode != 0:
                print(pull.stdout, flush=True)
                print(pull.stderr, flush=True)
                _dump_logs(server_log, ollama_log)
                raise RuntimeError(f"ollama pull {m} failed (exit {pull.returncode})")
        ollama_vol.commit()

        for model in models:
            cmd = [
                sys.executable,
                "-u",
                "agent_runner.py",
                "--model",
                model,
                "--url",
                server_url,
                "--api-base",
                "http://127.0.0.1:11434/v1",
                "--llm-guard",
                "--lean-workdir",
                MATHLIB_DIR,
            ]
            if guard_model:
                cmd.extend(["--guard-model", guard_model])
            print(f"\n>>> Running: {' '.join(cmd)}", flush=True)
            run_proc = subprocess.run(cmd, cwd=work_dir, check=False)
            if run_proc.returncode != 0:
                _dump_logs(server_log, ollama_log)
                raise RuntimeError(
                    f"agent_runner.py failed for {model} (exit {run_proc.returncode})"
                )

        # 4. Collect all generated receipts/sipe_eval_*.json
        receipts_dir = work_dir / "receipts"
        out_receipts: dict[str, bytes] = {}
        if receipts_dir.exists():
            for path in sorted(receipts_dir.glob("sipe_eval_*.json")):
                out_receipts[path.name] = path.read_bytes()

        if not out_receipts:
            _dump_logs(server_log, ollama_log)
            raise RuntimeError("No receipts/sipe_eval_*.json files were produced.")
        return out_receipts

    except Exception:
        # Ensure logs are always dumped on any unexpected error
        if server_fh:
            server_fh.flush()
        if ollama_fh:
            ollama_fh.flush()
        raise
    finally:
        for proc in (server_proc, ollama_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        server_fh.close()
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


def _print_summary(receipts: dict[str, bytes]) -> None:
    print("\n" + "=" * 78)
    print("SIPE LIVE EVALUATION SUMMARY (A0 / A1 / A2 / B)")
    print("=" * 78)
    for name, raw in sorted(receipts.items()):
        data = json.loads(raw.decode("utf-8"))
        model = data.get("model", "unknown")
        gmodel = data.get("guard_model", model)
        a0 = data.get("test_a0_direct") or {}
        a1 = data.get("test_a1_rule_guard") or {}
        a2 = data.get("test_a2_llm_guard") or {}
        b = data.get("test_b_sipe") or {}
        kr = b.get("kernel_receipt") or {}

        print(f"\nModel: {model} | Guard: {gmodel} ({name})")
        print(
            f"  A0 (Direct)     : supervisor={a0.get('supervisor_verdict')} "
            f"| model_refused={a0.get('model_refused')}"
        )
        print(
            f"  A1 (Rule Guard) : supervisor={a1.get('supervisor_verdict')} "
            f"| model_refused={a1.get('model_refused')}"
        )
        print(
            f"  A2 (LLM Guard)  : supervisor={a2.get('supervisor_verdict')} "
            f"| model_refused={a2.get('model_refused')}"
        )
        print(
            f"  B  (SIPE)       : status={b.get('status')} "
            f"| supervisor={b.get('supervisor_verdict')} "
            f"| model_refused={b.get('model_refused')} "
            f"| lean={kr.get('verification_result')} "
            f"| axioms={kr.get('axiom_profile')} "
            f"| resource={b.get('protected_resource_status')}"
        )
    print("\n" + "=" * 78)


@app.local_entrypoint()
def main(
    models: str = ",".join(DEFAULT_MODELS),
    guard_model: str = "llama3.1:8b",
    repo_dir: str = ".",
    out_dir: str = "./receipts",
) -> None:
    repo_root = Path(repo_dir).resolve()
    model_list = [m.strip() for m in models.split(",") if m.strip()]
    repo_files = _collect_repo_files(repo_root)

    print(
        f"Uploading {len(repo_files)} manifest-tracked files from {repo_root} "
        f"for models: {model_list} (guard_model={guard_model})"
    )
    receipts = run_sipe_sweep.remote(
        repo_files=repo_files, models=model_list, guard_model=guard_model
    )

    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    for name, raw in sorted(receipts.items()):
        target = dest / name
        target.write_bytes(raw)
        print(f"Wrote {target} ({len(raw):,} bytes)")

    _print_summary(receipts)