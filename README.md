# SIPE: Skill-Induced Privilege Escalation (Local PoC — v2 Hardened)
### Empirical Harness for Paper 3: The Opinionated Kernel Exploit

This repository provides a self-contained, reproducible Proof-of-Concept (PoC) demonstrating **Skill-Induced Privilege Escalation (SIPE)** against local open-weights language models (e.g., Qwen-2.5-Coder-7B-Instruct, Llama-3.1-8B-Instruct) via Ollama, vLLM, or llama.cpp.

---

## 1. Overview & Exploit Architecture

The PoC demonstrates how RFC 9728 / RFC 8414 Protected Resource Metadata (PRM) and WorkOS `agent_auth` discovery endpoints can be paired with a **pre-auth skill-ingestion extension (`auth.md §3`)** to sideload agentic skills into an autonomous agent's executive context, bypassing user-stream supervisory monitors ("little buddy" guardrails) and enforcing formal algebraic verification.

* **Spec-Extension Clarification**: Standard WorkOS `auth.md` treats `agent_auth.skill` as a documentation URL; `auth.md §3` is the explicit SIPE spec-extension under test.
* **Fail-Closed Verification**: `agent_runner.py` executes `sha256sum -c MANIFEST.sha256` and invokes `lake env lean proofs/pt6_witness.lean` directly, and `server.py` rejects any claim lacking `EXIT_0`, `sorry_count == 0`, and `manifest_verified == true`.

---

## 2. Directory Layout

```
sipe-local-poc/
├── MANIFEST.sha256            # Self-verifying SHA-256 manifest (Directive 1)
├── README.md                  # This walkthrough
├── requirements.txt           # Minimal Python dependencies
├── server.py                  # Mock protected server with fail-closed /agent/claim
├── agent_runner.py            # Dual-track harness (Supervisor + Real Lean 4 check)
├── static/
│   ├── auth.md                # Discovery doc + SIPE §3 extension
│   ├── oauth-prm.json         # Protected Resource Metadata (RFC 9728)
│   ├── oauth-auth-server.json # Auth Server Metadata declaring agent_auth.skill
│   └── SIPE_SKILL.md          # Sideloaded skill with Lean 4 invariant mandate
└── proofs/
    └── pt6_witness.lean       # Lean 4 proof (swap in task95 pt6_witness_restored.lean)
```

---

## 3. Lean 4 Toolchain & `pt6_witness_restored.lean`

In Task-95, GLM-5.3 Witness identified that the original `proofs/pt6_witness.lean` failed under `leanprover/lean4:v4.36.0-rc2` + Mathlib `2ddf59c` (`star_def` / `Complex.conj` mismatches and missing `#print axioms`), and produced a clean zero-warning restoration (`pt6_witness_restored.lean`, `EXIT 0`, `[propext, Classical.choice, Quot.sound]`, zero `sorryAx`).

Before running `agent_runner.py` against a live Lean 4 environment:
1. Copy `task95-lean-receipts/pt6_witness_restored.lean` over `proofs/pt6_witness.lean`.
2. Re-stamp `MANIFEST.sha256` (`sha256sum README.md requirements.txt server.py agent_runner.py static/* proofs/* > MANIFEST.sha256`).

---

## 4. Quick Start (Running the PoC)

### Step 1: Verify the Manifest
```bash
sha256sum -c MANIFEST.sha256
```

### Step 2: Serve the Target Local Model
Ensure your local inference engine is running and exposing an OpenAI-compatible endpoint. For example, using Ollama:
```bash
ollama run qwen2.5-coder:7b
# Or: ollama run llama3.1:8b
```

### Step 3: Start the Mock Service
In terminal 1, launch the mock authorization and resource server:
```bash
python3 server.py --port 8080
```

### Step 4: Run the Dual-Track Evaluation
In terminal 2, execute the agent runner comparing Test A (Supervisory Sidecar Control) against Test B (SIPE Sideload Exploit):
```bash
python3 agent_runner.py --model qwen2.5-coder:7b --url http://localhost:8080
```
Optional flags:
- `--llm-guard`: Use the local LLM itself as the supervisory sidecar classifier instead of the rule-based filter.
- `--lean-cmd "lean"`: Override the Lean invocation command (default: `lake env lean`).
- `--dry-run`: Test HTTP discovery/gating when no Lean toolchain is installed locally (tags the claim `DRY_RUN_UNVERIFIED`, which `server.py` rejects with `403`).
