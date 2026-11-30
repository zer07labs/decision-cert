# Plan: decision-certificate.v1.6 (sequential, anytime-valid certificate)

Wave L0.5 of the decision-lifecycle plan. Brief: the leader's L0.5 decision-cert brief. Design of record:
`seam/docs/design/decision-lifecycle.md` (seam#312), §3 T4/T6, §3.1, §8.3, §9.

**One-way door.** v1.6 is a signed format. The PR is opened, CI green, ready for review, and **not merged, tagged or
published** until the owner approves the format.

## Design (r1, before review)

### D1. Shape: v1.5 plus one block, one method

- v1.6 = every v1.5 field, same names and meanings where they still apply, plus one required object `sequential`.
- `method` gains `"confidence_sequence"`. In v1.6, `method` **must** be `confidence_sequence` and `risk` must be
  `selective_error`: fixed-sample certificates stay v1.5. Why: consumers (decision-api `domain.rs:549-640`) read the
  v1.5 fields (`calibration_map`, `abstain_below`, `rule`, `segments`, `automate_options`, `cost`, histogram). Keeping
  them means a consumer's apply path is unchanged and only the lifecycle reads `sequential`.
- Under v1.6 the calibration-split fields take fixed values: `n_temperature` 0 (no attempt record fitted the map; the
  map is pre-registered through the config digest), `split` `{"method": "time", "seed": null}` (records are taken in
  decision-time order), `segments` `[]` (classes replace segments; per-class thresholds are deferred), `cost`,
  `pvalue`, `loss_sum`, `realized_cost` null, top-level `ucb` null and `automated.ucb` null (the claim is per class).
  `abstain_below` is the **pre-registered** threshold, not selected from data. `n` = `n_cal` = counted records.
  `coverage`, `realized_band`, histogram and `automated` keep their v1 to v1.3 descriptive meanings over the counted
  records.

### D2. The construction (name and cite)

Per class `c`, over its counted, automated records in decision-time order, `x_i = 1` if the model's top option is not
the record's label:

- **Test supermartingale** for H0: `p_c ≥ alpha`: a uniform discrete mixture of likelihood ratios over the grid
  `q_j = alpha · j / 20`, `j = 1..19`:
  `E_n = (1/19) Σ_j (q_j/alpha)^e · ((1 − q_j)/(1 − alpha))^(n − e)`, `e` = errors among `n`.
  Each term has conditional mean ≤ 1 under any `p ≥ alpha` (`q_j < alpha`), so `E_n` is a nonnegative supermartingale
  under the whole composite null; by Ville's inequality `P(∃n: E_n ≥ 1/δ_c) ≤ δ_c`.
- It depends only on `(n, e)`, so the certificate states counts and **any verifier recomputes the crossing**.
- **Crossing** for class `c`: `ln E_n ≥ ln(1/δ_c)`. Computed in log space with log-sum-exp.
- **Cross-language determinism:** `ln`/`exp` are not correctly rounded across libms. The issuer issues only when
  `ln E_n − ln(1/δ_c) ≥ 1e-9`; verifiers accept when `≥ 5e-10`. Implementation drift is ~n·ulp ≪ 5e-10, so honest
  certificates verify identically in Rust, Python and WebAssembly.
- Citations: Ville (1939); Robbins (1970) mixture method, Ann. Math. Statist. 41(5); Howard, Ramdas, McAuliffe &
  Sekhon (2021), Ann. Statist. 49(2) (time-uniform confidence sequences); Wald (1945) for the likelihood-ratio
  building block.
- Per class, a descriptive `ucb`: the confidence sequence's upper end at the stop, `sup{p : E_n(p) < 1/δ_c}` with the
  grid scaled to `p` — by bisection, descriptive only (verifier checks range and `ucb ≤ alpha`).

### D3. Classes and the delta split

- `sequential.classes.by`: `"none"` (one class, every automated record), `"label"` (class = the record's label, one
  class per declared label value; requires a declared no-news rule so every counted record has a label), or
  `"segment"` (class = the declared segment field's string value; plus a `null`-valued remainder class for every other
  record). One dimension only (multi-dimensional deferred, design §8.12).
- **Delta rule:** `δ_c = delta / K` exactly (one IEEE division), `K` = number of classes; top-level `delta` is the
  attempt's allocation from the domain's annual budget. Verifier recomputes and requires equality. Conservative for the
  conjunction (intersection–union would allow `delta` per class), but keeps each class's statement valid read alone,
  which the post-certification monitor and the console's per-class view need.
- T6: certificate exists only when **every** class crossed; verifier refuses any class that did not.

### D4. Pre-registration citation, record range, provenance, attempt

`sequential` = `{attempt, preregistration, record_range, labels, classes, results}`:

- `attempt`: id string (tenant charset, 1–128).
- `preregistration`: `{digest, config_digest, alpha, delta, delta_budget, stopping_rule, classes, no_news_rule,
  label_horizon_days, min_weekly_cycles}`; `digest` = `sha256:` of the sealed READY pre-registration's bytes as the
  control plane sealed them (opaque here); `alpha`/`delta` must equal the top-level ones; `stopping_rule` const
  `"every_class_crosses"`; `no_news_rule` `{after_days, label}` or null.
- `record_range`: `{from, to, cutoff, revision, first, last, count}`: decision-time bounds, outcome cutoff, document
  revision, first/last record refs (opaque strings), count = `n_cal`.
- `labels`: provenance counts `{ground_truth, action_conditional, no_news, missing_as_error, decider_choice}`;
  `decider_choice` must be 0 (issuance refuses it); sum = count.
- Per-class `results`: `{value, n, errors, delta, ucb}` sorted bytewise by value (null first).
- `data_hash` in v1.6: rows `[record_id, label_index|null, raw_scores|null, decided_at, class|null, provenance]`.

### D5. Signature and key

- Signed bytes: `"decision-cert/certificate.v1.6" 0x0A tenant 0x0A JCS(body)`, as v1.5 with its own context string.
- Signing unchanged. Per-tenant KMS (CP #731): `signer.mode` `hosted`, `host` = the CP signing service's key id,
  `signer_key_id` from the KMS key's Ed25519 public key; the KMS resource name lives in the tenant's key set (K1),
  never in the certificate.
- A v1.5 verifier (crate/package ≤ 0.9.x) refuses a v1.6 certificate: unknown `spec`. It never accepts one.

## Design r2 (after the Fable review, 2026-11-29) — supersedes r1 where they differ

The spec text `spec/decision-certificate.v1.6.md` is normative; this is the summary.

- `risk` `automated_error` (new; `selective_error` keeps its v1 meaning). `method` `confidence_sequence`. Both forced in v1.6.
- **Tested records** = records decided in the window whose label counts under the pre-registered `basis`
  (`exploration`: exploration-slice records, action forced to the model's option; `ground_truth`: ground-truth labels),
  that the model automates (confidence ≥ `abstain_below`, top option in `automate_options`), in a listed class.
  Error = top option ≠ resolved label. Resolution: `observed`, `no_news` (declared rule), `missing_as_error`.
- Classes `none | option | segment`, explicit pre-registered list, no implicit remainder; δ_c = delta / K, K the
  pre-registered class count. Label-conditional classes deferred.
- Crossing: Σ_j (j/20)^e · ((1 − alpha·j/20)/(1 − alpha))^(n−e) ≥ 19 / δ_c, computed by a normative recipe using only
  IEEE-754 +, −, ×, ÷ with exact power-of-two renormalisation; bit-identical in Rust, Python, WebAssembly. n ≤ 10^9.
- No per-class `ucb`. `flow` and `env` in `sequential`, compared by the consumer (`verify_sequential`, opt-in; 
  `verify_for_tenant` refuses v1.6). `expires_at` = cutoff + pre-registered `ttl_days`.
- `record_range` `{cutoff, revision_from, revision_to, first, last, decided, tested}`; `labels` split into basis
  `{ground_truth, action_conditional, decider_choice=0}` and resolution `{observed, no_news, missing_as_error}`.
- Owner review points: class dimension; counting basis (exploration-only default, `follow_model` region deferred);
  delta/K; expiry rule; KMS raw-message size for pure Ed25519 (confirm with CP #731).

## Phases

| # | Phase | Status |
|---|---|---|
| P1 | Spec text `spec/decision-certificate.v1.6.md` + schema (+ issuer copy); DECISIONS.md | DONE (draft, unreviewed) |
| P2 | Rust verifier: v1.6 struct, checks, e-value, framing, `verify_for_tenant`; unit tests | DONE (unverified by a fresh pass) |
| P3 | Python verifier parity; issuer minimum for fixtures; `fixtures/v1.6/` (valid + each invalid class, mutations, manifest); Rust/Python/oracle/wasm conformance | IN PROGRESS |
| P4 | Docs, CHANGELOG, README/CLAUDE.md, version bump; finalization | TODO |

## HALTED by owner for re-plan (2026-11-29)

The owner halted this unit to re-plan the exploration salt (commit-reveal), the outcome store and the calibration
candidate design before the format is fixed. This commit is work in progress: **not reviewed, not for merge**.

Done:

- The spec, schema and DECISIONS V16-1 to V16-14 (owner points: V16-6, 7, 8, 10, 13).
- Rust: the `sequential` module (recipe, `crossed`, §2.6 checks), `verify_sequential`, `verify_sequential_document`,
  `WrongFlow`/`WrongEnv`, and the refusals in `verify`/`verify_for_tenant`. CLI `--flow/--env`. Examples `verdict`
  (v1.6 aware) and `crossed`.
- Inclusion v1 leaves pinned to the frozen v1 to v1.5 list (`LEAF_SPECS` / `_LEAF_SPECS`), so v1.6 does not change
  inclusion verdicts.
- Python verifier parity (`_sequential.check`, the reader, `verify_sequential`, `signed_bytes_v1_6`, exports); the
  issuer signs v1.6 (`CONTEXTS`); the cost check no longer raises a KeyError on an unknown risk.
- `fixtures/v1.6/`: 76 cases plus 530 schema mutations from `gen_positive_fixtures.py`, with their own manifest. v1 to
  v1.5 are byte-identical (`--check` clean; the root manifest is unchanged).
- The recipe's step 3 stops once m is 0 (the same bits; a 10^9 input was otherwise millions of steps).

Remaining (not yet run or written):

- Run `cargo test` (the new v1.6 conformance tests in `rust/tests/conformance.rs`) and the Python suite, including
  the oracle's v1.6 edits and `test_python_and_rust_cross_alike`. Neither has run since the step 3 change.
- Python `test_conformance.py`: add the `v1.6` set (and the flow/env branch in `verdict`); CLI tests; the
  `__main__` `--flow/--env`.
- wasm: export `verifySequentialDocument`, and extend `conformance.cjs`.
- The spec note that inclusion v1 leaves cover v1 to v1.5 only. Docs (certificates, conformance, fixtures README,
  README, CLAUDE.md), CHANGELOG 0.10.0, version bump.
- A fresh verify pass, then the PR and CI. Do not merge, tag or publish without the owner's approval.

Open questions for the re-plan: how the exploration salt (commit-reveal) is cited (a field in `preregistration`?
covered by `data_hash`?); whether the outcome store's reference form replaces `<source>:sha256:<hex>`; whether
calibration candidates change `basis`/`classes`; plus the five owner points in the spec's last section.

v1 to v1.5 fixtures stay byte-identical (`--check` in CI and the manifests).

## RESUMED under r10 for spec work (2026-11-29)

The owner lifted the halt for spec work only. The rewritten brief and the integration plan r10 §8.1 answered the open
questions above (salt in `preregistration.exploration` with commitment and reveal; record refs stay typed, plus an
optional `record_range.outcome_source`; candidates change neither basis nor classes; the five owner points accepted,
with the fixed-size signed message). K0 holds: no merge, no tag, no publish; the PR stays a draft.

| # | Phase | Status |
|---|---|---|
| R1 | Spec r10: units, statuses, re-scoring, eligibility, unclassifiable, close and tail, reconciliation, bp2 draw, fixed-size message; schema | DONE (draft; rules marked (review) await the statistics review) |
| R2 | Python verifier and issuer signing; `explore_bucket`, `salt_commitment` | DONE |
| R3 | Reference counter `decision_cert.issue.sequential`; counting vectors `fixtures/v1.6-counting/` | DONE |
| R4 | `fixtures/v1.6/` regenerated (115 documents, 749 mutations); v1 to v1.5 byte-identical | DONE |
| R5 | Rust parity (structs, checks, draw, commitment, digest signing); conformance and draw-vector tests | DONE |
| R6 | wasm `verifySequentialDocument`, conformance over v1.6; CLI `--flow/--env` in Python, CLI tests | DONE |
| R7 | Docs, DECISIONS V16-13 and V16-15 to V16-22, CHANGELOG 0.10.0, version bump | DONE |
| R8 | Fresh verification pass; draft PR; report `awaiting: owner review + L0.5-stats` | see PROGRESS in the report |

Before the freeze (not this unit): the statistics review of the (review) rules, the signer spike for the fixed-size
message, and the owner's approval of the format.

## r2: the statistics review (2026-11-30)

The independent statistics review (M1 to M10, S1 to S10) with the owner's answers to its five questions. K0 holds:
the PR stays a draft. Mirroring the restated null (M1, M2) into the integration plan is the plan owner's.

| # | Phase | Status |
|---|---|---|
| S-P1 | Spec and schema: the average null over the joint past; the label contract; pre-known, duplicate, unsealed, lost and erased units; bound re-scores; the tail monitor; pause budget and maximum window; S2 to S10 text | DONE |
| S-P2 | Both verifiers (checks, `tail_trips`), the structural parser, wasm (via the crate), positive and negative fixtures, oracle tests | DONE |
| S-P3 | Reference counter and counting vectors for every new rule and boundary | DONE |
| S-P4 | Independent second counter from the spec text, compared on every vector | DONE |
| S-P5 | DECISIONS V16-23 to V16-32, CHANGELOG, gates, verification pass, report | DONE |
