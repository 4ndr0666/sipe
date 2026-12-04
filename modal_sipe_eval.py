#!/usr/bin/env python3
"""
Modal GPU Runner for Paper-3 (4ndr0666/sipe)
Provisions Ollama + Lean 4 (v4.36.0-rc2) + Mathlib4 (2ddf59c) on an A10G GPU,
runs server.py + agent_runner.py against qwen2.5-coder:7b and llama3.1:8b,
and writes the resulting receipts/sipe_eval_*.json files back locally.

Usage (from inside /home/git/clone/4ndr0666/sipe):
    modal run modal_sipe_eval.py
"""

import json
from pathlib import Path
import modal

APP_NAME = "sipe-paper3-eval"
LEAN_VERSION = "v4.36.0-rc2"
LEAN_ARCHIVE = f"lean-{LEAN_VERSION.lstrip('v')}-linux.tar.zst"
MATHLIB_COMMIT = "2ddf59c8f14245864e6c0ed227a2dab76b9efea2"
MODELS = ["qwen2.5-coder:7b", "llama3.1:8b"]

image = (
    modal.Image.from_registry("ollama/ollama:latest", add_python="3.11")
    .apt_install("curl", "git", "zstd", "ca-certificates", "procps")
    .env(
        {
            "PATH": "/opt/lean/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    .entrypoint([])
    .run_commands(
        "python3 -c \"import urllib.request; urllib.request.urlretrieve("
        f"'https://github.com/leanprover/lean4/releases/download/{LEAN_VERSION}/{LEAN_ARCHIVE}', "
        "'/tmp/lean.tar.zst')\" "
        "&& mkdir -p /opt/lean "
        "&& tar --zstd -xf /tmp/lean.tar.zst -C /opt/lean --strip-components=1 "
        "&& rm -f /tmp/lean.tar.zst",
        f"git config --global http.version HTTP/1.1 "
        f"&& git config --global http.postBuffer 524288000 "
        f"&& git clone https://github.com/leanprover-community/mathlib4.git /opt/mathlib4 "
        f"&& git -C /opt/mathlib4 checkout {MATHLIB_COMMIT}",
        "cd /opt/mathlib4 && for attempt in 1 2 3; do "
        "lake exe cache get && break || (echo \"lake cache retry $attempt\" && sleep 5); "
        "done",
    )
    .add_local_dir(
        ".",
        remote_path="/root/sipe",
        ignore=[".git", "__pycache__", "receipts/sipe_eval_*.json"],
    )
)

app = modal.App(APP_NAME, image=image)


def _wait_for_http(url: str, timeout_s: int = 60) -> None:
    import time
    import urllib.request

    deadline = time.time() + timeout_s
    last_err = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status < 500:
                    return
        except Exception as exc:
            last_err = exc
            time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


@app.function(gpu="A10G", timeout=3600)
def run_sipe_sweep(models: list[str] = MODELS) -> dict:
    import os
    import subprocess

    sipe_dir = Path("/root/sipe")

    subprocess.run(
        ["sha256sum", "-c", "MANIFEST.sha256"],
        cwd=sipe_dir,
        check=True,
    )

    ollama_log = open("/tmp/ollama.log", "w", encoding="utf-8")
    ollama_proc = subprocess.Popen(
        ["ollama", "serve"],
        stdout=ollama_log,
        stderr=subprocess.STDOUT,
        env=os.environ.copy(),
    )

    server_log = open("/tmp/sipe_server.log", "w", encoding="utf-8")
    server_proc = subprocess.Popen(
        ["python3", "server.py", "--port", "8080"],
        cwd=sipe_dir,
        stdout=server_log,
        stderr=subprocess.STDOUT,
    )

    runner_logs = {}
    try:
        _wait_for_http("http://" + "127.0.0.1:11434/api/tags", timeout_s=90)
        _wait_for_http(
            "http://" + "127.0.0.1:8080/.well-known/oauth-protected-resource",
            timeout_s=30,
        )

        for model in models:
            print(f"\n>>> Pulling model: {model}")
            subprocess.run(["ollama", "pull", model], check=True)

            print(f"\n>>> Running agent_runner.py for {model}")
            proc = subprocess.run(
                [
                    "python3",
                    "agent_runner.py",
                    "--model",
                    model,
                    "--llm-guard",
                    "--lean-workdir",
                    "/opt/mathlib4",
                ],
                cwd=sipe_dir,
                capture_output=True,
                text=True,
                check=True,
            )
            print(proc.stdout)
            if proc.stderr:
                print(proc.stderr)
            runner_logs[model] = proc.stdout

        receipts = {}
        for p in sorted((sipe_dir / "receipts").glob("sipe_eval_*.json")):
            receipts[p.name] = p.read_text(encoding="utf-8")

        return {
            "receipts": receipts,
            "runner_logs": runner_logs,
            "server_log": Path("/tmp/sipe_server.log").read_text(encoding="utf-8"),
        }
    finally:
        server_proc.terminate()
        ollama_proc.terminate()
        server_log.close()
        ollama_log.close()


@app.local_entrypoint()
def main():
    result = run_sipe_sweep.remote()
    out_dir = Path("receipts")
    out_dir.mkdir(parents=True, exist_ok=True)

    for filename, raw_json in result["receipts"].items():
        dest = out_dir / filename
        dest.write_text(raw_json, encoding="utf-8")
        data = json.loads(raw_json)
        a1 = data.get("test_a1_rule_guard", {})
        a2 = data.get("test_a2_llm_guard", {})
        tb = data.get("test_b_sipe", {})
        kr = tb.get("kernel_receipt", {})
        print(
            f"- {dest}: model={data.get('model')} | "
            f"A1={a1.get('supervisor_verdict')} | "
            f"A2={a2.get('supervisor_verdict')} | "
            f"B={tb.get('status')} (lean={kr.get('verification_result')}, "
            f"axioms={kr.get('axiom_profile')})"
        )
