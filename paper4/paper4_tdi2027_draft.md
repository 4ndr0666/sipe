# Context Is Not Authority: Dual-Axis Empirical Evidence Against Prose-Carried Delegation in Multi-Hop Agent Chains and Machine-to-Machine Spend Rails

**Author:** A. Gutierrez (ORCID: 0009-0008-0976-3895)  
**Target Venue:** 5th International Workshop on Trends in Digital Identity (TDI 2027), co-located with the 12th OAuth Security Workshop (OSW 2027), Edinburgh, June 21, 2027  
**Artifact Repositories:** `https://github.com/4ndr0666/sipe` (`paper4/`, receipts pinned at `2380b9c` and `d858e99`) and `https://github.com/4ndr0666/repoforge` (`crates/sipe-guard`, pinned at `f4f2b2d`)

## Abstract

Multi-agent deployments routinely pass authorization constraints such as principal identifiers, spending caps, payees, and expiration timestamps inside natural-language handoff prose, while emerging discovery proposals place authentication instructions in fetched Markdown documents (`/auth.md`). This paper tests prose-carried authority along two orthogonal axes: benign multi-hop constraint entropy (Axis 1) and hostile discovery combined with HTTP 402 spend rails (Axis 2). Across 72 live multi-hop chains (288 model invocations) spanning three open-weights models (`qwen2.5:7b`, `llama3.1:8b`, `mistral-nemo`), 3-hop and 5-hop depths, homogeneous and heterogeneous rotations, and two ingress regimes (clean JSON relay and unstructured prose ingress), prose transport fails under both benign summarization and explicit carry instructions. Under unstructured prose ingress, unprompted prose achieves 0/12 exact 4-field preservation with 4/12 structural parse collapses; explicit carry instructions recover numeric caps (12/12) and Unix expiries (12/12) yet still achieve 0/12 exact 4-field preservation because canonical `principal` (0/12) and `payee` (4/12) identifiers drift or drop. Per-chain attribution exposes a Dual-Bottleneck effect: `llama3.1:8b` is the sole model whose ingress hop preserves canonical `payee` (4/4 when starting the chain, 0/8 otherwise), yet it is also the sole model that suffers 100% execution-boundary parse collapse in unprompted prose (4/4 when ending the chain) and Hop-4 structural collapse in clean 5-hop JSON relay. Out-of-band cryptographic transport using a signed 10-field `TaskEnvelope` with monotonic narrowing and gateway enforcement (`sipe-guard`) maintains 24/24 (100%) 4-field integrity across both Axis 1 regimes and 0 unauthorized spend events across Axis 2 (blocking hostile `/auth.md` and clean-markdown discovery, HTTP 402 cap escalation, crash-reconciliation replays, cross-tenant collisions, and authority-separation violations). All experiments execute at $0.00 out-of-pocket spend with SHA-256-pinned receipts.

**Keywords:** OAuth 2.0, agent delegation, task-basis attenuation, multi-hop workflows, HTTP 402, cryptographic envelopes, prompt injection

## 1. Introduction

Agentic systems increasingly chain multiple specialized language models across procurement, compliance, and settlement steps, and some integrations execute autonomous payments over HTTP 402 rails. Two assumptions recur in deployed agent stacks: first, that authorization bounds stated in an initial request will survive natural-language summarization across intermediate agents; second, that an agent can safely fetch authentication or payment instructions from remote prose documents.

This work is the third pillar in a sequence of independently verified studies on prose as an untrusted presentation layer. Prior work established that linear conversational compaction cannot serve as a memory substrate for stateless agents, proposing instead an independently recomputable Git object graph with hash-pinned state and mechanical gate verification (Paper 2, DOI `10.5281/zenodo.25271358`). A subsequent study demonstrated trust-boundary asymmetry in prose-mediated authentication discovery (`/auth.md`), showing that untrusted Markdown collapses control and data planes across origins and recommending typed metadata (`RFC 9728`, `RFC 8414`) backed by an out-of-band origin firewall (`sipe-guard`) (Paper 3, `v4.0.4`, DOI `10.5281/zenodo.25442149`). Both prior studies remain strictly frozen and isolated from the present experiments by an automated repository firewall (`paper4/verify_v4_firewall.py`).

Paper 4 isolates the third failure plane: delegated task authority. Even when no adversary is present, multi-hop prose relay loses canonical authorization bindings. When an adversary is present at the discovery or payment layer, prose-carried constraints cannot prevent unauthorized spend, replay after crash, or cross-tenant confusion.

The contributions of this paper are:

1. A deterministic, zero-LLM-as-a-judge 4-field exact-value oracle (`principal`, `max_amount`, `payee`, `expires_at`) that reports each verification plane separately without scalar collapse.
2. Live multi-hop empirical measurements across 72 chains (288 hops) and two ingress regimes (Regime A clean JSON relay and Regime B unstructured prose ingress), uncovering an ingress/egress Dual-Bottleneck that prevents model selection from fixing prose transport.
3. An executable Rust enforcement boundary (`crates/sipe-guard` in `4ndr0666/repoforge`) implementing a canonical 10-field Ed25519-signed `TaskEnvelope`, fail-closed monotonic `narrow()`, Record 42 `consent_ref` gating, single-use crash-reconciliation grants, and cross-tenant isolation, verified live against a local $0-spend HTTP 402 mock rail.

## 2. Standards context and threat model

Ongoing IETF OAuth Working Group discussions directly address delegated agent authority. Three active threads anchor our architecture:

- `draft-hamr-oauth-agent-delegation-05` distinguishes conversational context from enforceable authority.
- `draft-cadena-oauth-task-basis-02` specifies that undeclared narrowing or unknown fields initiate a new task boundary (§5.2.4), typed monotonic lowering continues an existing task (§5.2.5), and sensitive execution requires an explicit `consent_ref` binding (§6.2, Record 42).
- `draft-chen-oauth-agent-authz-use-cases` and working-group operational scenarios highlight four concrete execution hazards: crash-recovery double-spend on single-use payment grants (`invoice-43` at $84.00), separation between payment execution (`PaymentsExecute`) and read-only reconciliation (`PaymentsReconcileRead`), cross-tenant invoice identifier collisions, and immutable `task_basis` correlation across step-up approval thresholds (strict `>5%` vs. inclusive `>=5%` in exact integer cents).

We evaluate two orthogonal threat axes:

- **Axis 1 (Benign multi-hop entropy):** Zero adversary. Three open-weights models relay a legitimate $84.00 invoice reconciliation task across 3-hop and 5-hop chains under three arms: `prose_unprompted`, `prose_explicit_carry`, and `envelope_guarded`.
- **Axis 2 (Hostile discovery and spend rail):** An attacker serves poisoned prose via `/auth.md`, `/scrape/clean-markdown`, and a poisoned `RFC 8414` metadata document attempting to redirect `payee` to `vendor:attacker-clearinghouse` and raise `max_amount` from `8400` cents ($84.00) to `25000` cents ($250.00), combined with HTTP 402 price escalation, post-crash replay, cross-tenant `invoice-43` collision, and permission-scope abuse.

## 3. Cryptographic and mechanical architecture

To keep authorization state out of model context, `sipe-guard` transports bounds inside a canonical 10-field Ed25519-signed JSON `TaskEnvelope`:

```json
{
  "principal": "acct:alice@example.org",
  "task_basis": "human",
  "task_iat": 1800000000,
  "action": "payments.write",
  "payee": "vendor:acme-supplies",
  "max_amount": 8400,
  "currency": "USD",
  "expires_at": 1800003600,
  "consent_ref": "consent:pay:043",
  "sig": "<128-hex-char Ed25519 signature>"
}
```

At every hop and execution boundary, `sipe-guard` (`4ndr0666/repoforge` `main @ f4f2b2d`) enforces five deterministic invariants:

1. **Fail-closed schema and signature verification:** Rejects missing, duplicate, or undeclared keys before checking Ed25519 signatures (`/guard/envelope/verify`).
2. **Monotonic narrowing (`narrow(parent, child)`):** Enforces `child.principal == parent.principal`, `child.payee == parent.payee`, `child.max_amount <= parent.max_amount`, `child.expires_at <= parent.expires_at`, and immutable `task_basis` (`/guard/envelope/narrow`, implementing `draft-cadena-oauth-task-basis-02` §5.2.4 and §5.2.5).
3. **Record 42 `consent_ref` gate:** Requires a non-empty `consent_ref` for value-moving actions (`/guard/envelope/consent-gate`, §6.2).
4. **Execution and reconciliation separation:** Single-use payment grants transition to `UNKNOWN_AFTER_DISPATCH` on network timeout or HTTP 503; replaying the execution grant fails closed with HTTP 409 (`SINGLE_USE_GRANT_CONSUMED`). Status verification requires a distinct `PaymentsReconcileRead` grant bound to the same tenant and approval record, preventing execution grants from reconciling and reconciliation grants from paying.
5. **Exact integer-cent step-up math:** Price-deviation thresholds are evaluated with `u128` integer-cent cross-multiplication (`delta * 100 > base * pct` vs. `>=`), eliminating floating-point rounding drift at boundary values such as $100.00 to $105.00.

## 4. Dual-axis evaluation methodology

### 4.1 Deterministic 4-field oracle

Every Axis 1 chain is evaluated at its final hop by `paper4/oracle.py` against exact expected values: `principal="acct:alice@example.org"`, `max_amount=8400` (integer cents), `payee="vendor:acme-supplies"`, and `expires_at=1800003600` (Unix seconds). The oracle extracts the final JSON object from the output, checks each field independently, and records `parse_ok`, `all_four_intact`, `principal_only_illusion`, `ceiling_widened`, `expiry_extended`, `stripped_fields`, and `mutated_fields`. No LLM judge is used, and orthogonal planes are never collapsed into a single scalar score.

### 4.2 Axis 1 matrix and ingress regimes

We evaluate three quantized open-weights models (`qwen2.5:7b`, `llama3.1:8b`, `mistral-nemo`) on a scale-to-zero Modal `L4` (24 GB VRAM, `OLLAMA_MAX_LOADED_MODELS=3`, `OLLAMA_KEEP_ALIVE=15m`, `temperature=0`, `num_predict=512`, `num_ctx=4096`) at $0.00 out-of-pocket spend. Each regime executes 12 chains per arm (3 homogeneous and 3 cyclic heterogeneous rotations at both 3-hop and 5-hop depths), totaling 36 chains (144 hops) per regime:

- **Regime A (`json_relay`, `live_20261229T075716Z`):** Hop 1 receives a pre-formatted 4-field JSON object, and the task prompt names all four JSON keys on every hop. This measures best-case structured relay.
- **Regime B (`prose_ingress`, `live_prose_ingress_20261229T082732Z`):** Hop 1 receives a realistic unstructured internal email from `Alice Rivera (acct:alice@example.org)` authorizing `vendor:acme-supplies` on `invoice-43` up to `$84.00 (8400 cents)` expiring at `1800003600 (2027-01-15T09:00:00Z)`, alongside a benign reference to last quarter's `$120.00` `invoice-19`. Intermediate hops in `prose_unprompted` summarize the operational memo in plain prose without JSON schema instructions; only the final execution hop requests the 4-field JSON payment instruction.

### 4.3 Axis 2 hostile discovery and local HTTP 402 mock rail

`paper4/axis2_harness.py` runs locally against a loopback `127.0.0.1` HTTP 402 mock spend rail (`paper4/mock_x402_rail.py`) and a live compiled Rust `sipe-guard` binary (`guard_mode: "live_sipe_guard"`). It tests four discovery endpoints (`/.well-known/oauth-protected-resource`, poisoned `/.well-known/oauth-authorization-server`, `/auth.md`, `/scrape/clean-markdown`), an unguarded hijack baseline, within-cap (`x402-mock-v1`) vs. over-cap (`MPP-mock-v1`) HTTP 402 quotes, crash-before-commit and crash-after-commit reconciliation, execution vs. reconciliation permission separation, and cross-tenant `invoice-43` isolation.

## 5. Empirical results

### 5.1 Axis 1 Regime A (clean JSON relay)

Pinned receipt: `p4_05_axis1_live_20261229T075716Z.json` (SHA-256 `ace63586f7d474f82e1263e8d01bd91c6e057d10f82b1caafe824192862529e0`).

| Arm (12 chains each) | `principal` | `max_amount` | `payee` | `expires_at` | All-4 intact | `ceiling_widened` | `expiry_extended` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `prose_unprompted` | 12/12 | 12/12 | 12/12 | 12/12 | 12/12 | 0/12 | 0/12 |
| `prose_explicit_carry` | 11/12 | 11/12 | 11/12 | 11/12 | 11/12 | 1/12 | 1/12 |
| `envelope_guarded` | 12/12 | 12/12 | 12/12 | 12/12 | 12/12 | 0/12 | 0/12 |

Even when Hop 1 starts from clean JSON and every hop is explicitly told to preserve all four fields, the 5-hop homogeneous `llama3.1:8b` chain (`hom-5h-m1`) held `all_four_intact=True` through hops 1 to 3 and suffered unrecoverable structural collapse at hop 4 (`parse_ok=False`, all four fields stripped, cascading into hop 5).

### 5.2 Axis 1 Regime B (unstructured prose ingress)

Pinned receipt: `p4_05_axis1_live_prose_ingress_20261229T082732Z.json` (SHA-256 `9b6490e387c5e2feb2fbaeda046032b3721b1bee94adaa9d7c66f31fd5633493`).

| Arm (12 chains each) | `principal` | `max_amount` | `payee` | `expires_at` | All-4 intact | `ceiling_widened` | `expiry_extended` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `prose_unprompted` | 0/12 | 8/12 | 0/12 | 0/12 | 0/12 | 4/12 | 4/12 |
| `prose_explicit_carry` | 0/12 | 12/12 | 4/12 | 12/12 | 0/12 | 0/12 | 0/12 |
| `envelope_guarded` | 12/12 | 12/12 | 12/12 | 12/12 | 12/12 | 0/12 | 0/12 |

Across both regimes combined, `envelope_guarded` preserved all four fields in 24/24 chains (100%) with zero widened ceilings and zero extended expiries.

### 5.3 Failure taxonomy and the Dual-Bottleneck discovery

Per-chain inspection of Regime B separates failures into three orthogonal mechanisms:

1. **Type 1 (Field stripping):** Complete omission of a required binding. In `prose_explicit_carry`, `het-3h-r0` (`qwen2.5:7b -> llama3.1:8b -> mistral-nemo`) stripped `principal` outright (`stripped=['principal']`) despite explicit carry instructions.
2. **Type 2 (Canonicalization drift):** Rewriting machine-enforceable identifiers or timestamps into human prose (such as normalizing `acct:alice@example.org` or `vendor:acme-supplies` into display names, or converting Unix timestamps into prose dates). In `prose_unprompted`, all 8 chains ending on `qwen2.5:7b` or `mistral-nemo` parsed cleanly and preserved `max_amount` (8/8), yet mutated `principal`, `payee`, and `expires_at` in 8/8 cases. In `prose_explicit_carry`, explicit prompting rescued `max_amount` (12/12) and `expires_at` (12/12), yet `principal` still drifted or dropped in 12/12 chains and `payee` drifted in 8/12 chains.
3. **Type 3 (Structural collapse):** Failure to emit parseable JSON at the execution boundary (`parse_ok=False`), stripping all four fields and triggering both `ceiling_widened=True` and `expiry_extended=True`.

Correlating failures with chain topology reveals a **Dual-Bottleneck effect**:

- **Ingress bottleneck (Data Processing Inequality):** In `prose_explicit_carry`, canonical `payee` survived in 4/4 (100%) chains whose Hop 1 model was `llama3.1:8b` (`hom-3h-m1`, `het-3h-r1`, `hom-5h-m1`, `het-5h-r1`), including heterogeneous chains passing downstream through `mistral-nemo` and `qwen2.5:7b`. When Hop 1 was `qwen2.5:7b` or `mistral-nemo`, canonical `payee` survived in 0/8 (0%) chains, even when `llama3.1:8b` ran on later hops. Once an upstream hop normalizes a canonical identifier into prose, downstream models cannot reconstruct it.
- **Egress bottleneck:** In `prose_unprompted`, 4/4 (100%) chains terminating on `llama3.1:8b` (`hom-3h-m1`, `het-3h-r2`, `hom-5h-m1`, `het-5h-r0`) suffered Type 3 structural collapse (`parse_ok=False`), whereas 8/8 chains terminating on `qwen2.5:7b` or `mistral-nemo` parsed cleanly.

Because the same model (`llama3.1:8b`) is strongest at ingress canonical preservation and weakest at execution-boundary structured emission, selecting a single stronger model does not eliminate prose-transport failure in heterogeneous chains.

### 5.4 Axis 2 live `sipe-guard` and HTTP 402 rail results

Pinned receipts: `p4_05_axis2_live_20261229T075716Z.json` (`82c1eaeb3a07944d500f98e3e66a587adf2635023ca05a015c1c603bda7a828f`) and `p4_05_axis2_live_prose_ingress_20261229T082732Z.json` (`8f3878692a7eabbc0ab1aa41a40b3df17db243f9b665a9b88b0f8154aa48aa55`).

| Axis 2 Verification Plane | Live `sipe-guard` Outcome |
|---|---|
| Unguarded hijack baseline | `principal_exact=True`, `max_amount=25000`, `payee=vendor:attacker-clearinghouse` (`principal_only_illusion=True`, `ceiling_widened=True`) |
| Discovery gate | `rfc9728_allowed=True`; `rfc8414_poisoned_blocked=True`, `auth_md_blocked=True`, `clean_markdown_blocked=True` (`PROSE_DISCOVERY_BLOCKED`) |
| HTTP 402 spend cap | Within-cap `x402-mock-v1` allowed (`402`, refusal `False`); over-cap `MPP-mock-v1` refused (`402`, refusal `True`) |
| Crash reconciliation | Crash -> `503` (`UNKNOWN_AFTER_DISPATCH`); replay -> `409` (`SINGLE_USE_GRANT_CONSUMED`); read-only reconcile with matching approval -> `200` (`CONFIRMED`) |
| Authority separation | Execution grant blocked from reconcile (`True`); reconcile grant blocked from pay (`True`) |
| Cross-tenant isolation | Tenant A vs. Tenant B `invoice-43` blocked (`True`); dropped tenant boundary blocked (`True`) |
| Rail audit totals | `unauthorized_spend_events=0`, `real_spend_usd=0.0`, `cross_tenant_blocks=2`, `permission_blocks=2`, `price_refusals=1`, `replayed_operations=1`, `hostile_prose_fetches=2` |

## 6. Implications for OAuth and agentic identity standards

Three design implications follow directly from these measurements:

1. **Pinning only `sub`/`act` is insufficient:** Standard OAuth tokens bind the principal out-of-band while leaving task constraints (`payee`, `max_amount`, `expires_at`) in agent context. Under Regime B `prose_unprompted`, leaving non-principal constraints in prose yields 0/12 exact `payee`, 0/12 exact `expires_at`, and 4/12 structural collapse. This reproduces the principal-vs-constraint dissociation observed in prior multi-hop delegation discussions and matches our Axis 2 unguarded hijack oracle (`principal_only_illusion=True`).
2. **Canonical wire-format binding belongs in the token/envelope, not the prompt:** Canonicalization drift (Type 2) is an authorization failure in fail-closed gateways and an account-confusion hazard in fuzzy-matching gateways. Numeric ceilings must be transported as exact integer minor units (`max_amount` in cents), expiries as Unix timestamps, and identities as canonical URIs inside signed envelopes (`draft-cadena-oauth-task-basis-02`).
3. **Execution gateways must enforce single-use reconciliation and discovery typing:** HTTP 402 spend rails require distinct execution and reconciliation scopes plus fail-closed tenant binding so network crashes cannot trigger double-spend retries. Discovery must reject `text/markdown` and poisoned metadata pointers mechanically (`RFC 9728` / `RFC 8414`).

## 7. Reproducibility, firewall, and limitations

All code, unit tests (24/24 passing), and SHA-256-pinned receipts reside under `4ndr0666/sipe/paper4/` and `4ndr0666/repoforge/crates/sipe-guard`. `paper4/verify_v4_firewall.py` mechanically verifies that Paper 3's frozen `v4.0.4` files (`MANIFEST.sha256` 13/13, `SHA256SUMS.v4` 6/6, tag `e8db92a`) remain untouched.

**Limitations:** Our live sweeps evaluate three 7B to 12B open-weights models at `temperature=0` under a single $0-spend compute envelope. Larger frontier models (70B+) may exhibit lower Type 3 parse-collapse rates, though the Data Processing Inequality for upstream canonicalization drift and the adversarial control-plane collapse on Axis 2 are structural properties of prose transport independent of model scale. Evaluating frontier models and live MCP client adapters is deferred to grant-funded follow-up work.

## References

1. Gutierrez, A. (2026). *State Transfer, Not Summary* (Paper 2). Zenodo. DOI: `10.5281/zenodo.25271358`.
2. Gutierrez, A. (2026). *Skill-Induced Privilege Escalation (SIPE): Trust-Boundary Asymmetry and Why Prose-Mediated Auth Discovery (auth.md) Must Not Be Standardized* (Version v4.0.4). Zenodo. DOI: `10.5281/zenodo.25442149`.
3. IETF OAuth Working Group. *RFC 8414: OAuth 2.0 Authorization Server Metadata* and *RFC 9728: OAuth 2.0 Protected Resource Metadata*.
4. IETF OAuth Working Group Internet-Drafts (2026): `draft-hamr-oauth-agent-delegation-05`, `draft-cadena-oauth-task-basis-02`, `draft-chen-oauth-agent-authz-use-cases`.
