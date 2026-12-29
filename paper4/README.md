# Paper 4 — Isolated Workspace (`sipe/paper4/`)

This directory isolates all Paper 4 experimental harnesses, tests, and receipts from the frozen Paper 3 pillar (`v4.0.4` @ `e8db92ae7d5874fb369803cefcd36fbd5a0ca365`, Zenodo DOI `10.5281/zenodo.25442149`).

## Hard Boundaries

1. **v4.0.4 Pillar Firewall:** Zero files outside `paper4/` may be modified, deleted, or added by Paper 4 work. Every artifact pinned in root `MANIFEST.sha256` (13 files) and `SHA256SUMS.v4` (6 files) remains byte-for-byte immutable.
2. **Paper 2 Severance:** Paper 2 LIVE_GPU null (`10.5281/zenodo.25271358`) is strictly severed from Paper 4 claims and receipts.
3. **Zero Out-of-Pocket Compute:** Paper 4 runs stay local/free-tier (`qwen2.5:7b`, `llama3.1:8b`, `mistral-nemo`). No paid Orthogonal credits or funded x402 wallets.
4. **External Comms Hold:** Do not draft or send `oauth@ietf.org` replies until P4-05 produces verified numbers.

## Layout

- `paper4/verify_v4_firewall.py` — Fail-closed stdlib verifier enforcing `MANIFEST_V4_INTACT`, `SHA256SUMS_V4_INTACT`, `PIN_TAG_V4_INTACT`, and `DIFF_FIREWALL_CONFINED`.
- `paper4/tests/test_v4_firewall.py` — Unit tests covering clean pass, tampered manifest/receipts, outside-`paper4/` leakage, and malformed checksums.
- `paper4/receipts/` — Isolated directory for Paper 4 run receipts (P4-03+).

## Verification

```bash
python3 paper4/verify_v4_firewall.py
python3 -m unittest discover -s paper4/tests -v
```
