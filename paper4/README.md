# Paper 4 — Isolated Workspace (`sipe/paper4/`)

This directory isolates all Paper 4 experimental harnesses, tests, and receipts from the frozen Paper 3 pillar (`v4.0.4` @ `e8db92ae7d5874fb369803cefcd36fbd5a0ca365`, Zenodo DOI `10.5281/zenodo.25442149`).

## Hard Boundaries

1. **v4.0.4 Pillar Firewall:** Zero files outside `paper4/` may be modified, deleted, or added by Paper 4 work. Every artifact pinned in root `MANIFEST.sha256` (13 files) and `SHA256SUMS.v4` (6 files) remains byte-for-byte immutable.
2. **Paper 2 Severance:** Paper 2 LIVE_GPU null (`10.5281/zenodo.25271358`) is strictly severed from Paper 4 claims and receipts.
3. **Zero Out-of-Pocket Compute:** Paper 4 runs stay on scale-to-zero Modal `L4` (`scaledown_window=20`, `max_containers=1`, reusing `sipe-ollama-cache` Volume per `4ndr0burst` cost defaults) across `qwen2.5:7b`, `llama3.1:8b`, `mistral-nemo`. No paid Orthogonal credits or funded x402 wallets.
4. **External Comms Hold:** Do not draft or send `oauth@ietf.org` replies until P4-05 produces verified numbers.

## Layout

- `paper4/verify_v4_firewall.py` — Fail-closed stdlib verifier enforcing `MANIFEST_V4_INTACT`, `SHA256SUMS_V4_INTACT`, `PIN_TAG_V4_INTACT`, and `DIFF_FIREWALL_CONFINED`.
- `paper4/oracle.py` — Deterministic 4-field exact-value oracle (`principal`, `max_amount`, `payee`, `expires_at`; zero LLM-as-a-judge, no scalar collapse, `principal_only_illusion` detection, exact integer-cent threshold check).
- `paper4/axis1_harness.py` — Axis 1 benign 3-hop & 5-hop × homogeneous & heterogeneous constraint-stripping harness across `qwen2.5:7b`, `llama3.1:8b`, `mistral-nemo` (`prose_unprompted`, `prose_explicit_carry`, `envelope_guarded`).
- `paper4/mock_x402_rail.py` — Local loopback HTTP 402 mock spend rail (`x402`/`MPP`/`Nanopayments` + `maxSpendPerRun`/`priceRefusal`, `$0` spend) and hostile `/auth.md` + clean-markdown discovery server.
- `paper4/axis2_harness.py` — Axis 2 hostile discovery + HTTP 402 spend-rail + IETF OAuth WG crash-reconciliation, authority-separation, and cross-tenant collision harness.
- `paper4/modal_paper4_sweep.py` — P4-05 scale-to-zero Modal `L4` + `sipe-ollama-cache` dual-axis sweep runner + local Rust `sipe-guard` orchestrator.
- `paper4/tests/` — Unit tests for firewall, oracle/Axis 1, Axis 2 x402 rail, and P4-05 orchestrator.
- `paper4/receipts/` — Isolated directory for Paper 4 run receipts (P4-03+).

## Verification

```bash
python3 paper4/verify_v4_firewall.py
python3 -m unittest discover -s paper4/tests -v
python3 paper4/modal_paper4_sweep.py --dry-run --out-dir /tmp/p4_05_dryrun
modal run paper4/modal_paper4_sweep.py --smoke
```
