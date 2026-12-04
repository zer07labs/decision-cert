# Plan: decision-certificate.v1.7 (challenger attempts, release trains, the delta budget)

Sources: the decision lifecycle design (releases against continuous promotion, the delta account, challenger
attempts; one challenger split per certified domain; only a sealed attempt promotes; 0.1 per rolling year, 0.02 per
READY, no refunds). No challenger field was reserved in v1.6, so challengers take v1.7.

**One-way door.** v1.7 is a signed format. Merge after CI is green and ONE independent format review's blocking
findings are fixed (owner, 2026-12-04). No tag or publish without an explicit go.

**Never changes:** v1.6's spec text, schema, fixtures, counting vectors, verdicts or verifier behaviour. A v1.6
certificate verifies exactly as before; `verify_sequential` keeps refusing every spec but v1.6.

## Design

### D1. Shape

- v1.7 = every v1.6 field and rule, plus two required objects in `sequential`: `challenger` (null for a standalone
  attempt) and `budget`. `spec` `decision-certificate.v1.7`; signed message as v1.6 §3 with the context string
  `decision-cert/certificate.v1.7` (a v1.7 signature never verifies as v1.6, or the reverse).
- `sequential.role`: `"standalone"` (no certified champion in force beside the attempt: an initial certification or a
  re-measure after Held/Lapsed) or `"challenger"` (runs beside a certified champion; `challenger` not null).

### D2. `sequential.challenger`

`{champion: {certificate_id, spec, attempt, preregistration_digest, experiment_id, model_id, manifest_hash,
expires_at}, changes: [...]}`.

- `champion` cites the certificate in force when the challenger was pre-registered (v1.6 or v1.7).
- `changes`: sorted, distinct, from the closed vocabulary `abstain_below`, `alpha`, `automate_options`,
  `calibration_map`, `classes`, `configuration`, `eligibility`, `model_release`, `rule`. Empty = a renewal (the
  champion's configuration re-measured; its `config_digest` equals the champion's).
- Verifier checks (alone): `sealed_at` < `champion.expires_at`; `attempt` and `preregistration.digest` differ from the
  champion's; experiment ids differ when both exist; `model_release` listed ⇔ (`model_id`, `manifest_hash`) differ
  from the champion's.
- Promotion checks (with the champion certificate, `verify_promotion`): every cited field equals the champion's;
  same tenant, flow, env, domain, decision, options; each named change listed ⇔ it differs; `alpha` never loosens;
  changes empty ⇒ equal `config_digest`; `configuration` listed ⇒ different `config_digest`; `sealed_at` ≥ champion
  `fitted_at`; `now` before both certificates' `expires_at`.

### D3. Counting for a challenger (spec §1)

- `exploration`: the challenger's own slice (own experiment id, salt, commitment); v1.6's rules with "the model" =
  the challenger's release. **Precedence**: on a unit the challenger draw selects, no other split, holdout or
  thinning applies and the champion never automates it; slice units outside the challenger's automated region take
  the interim rule. So the champion's automated set stays a random subset of its measured region (its monitor leaves
  the slice out). A slice unit where the champion's or another action executed is `not_executed` (v1.6 rule).
- `ground_truth` (pure shadow): every eligible record scored by the challenger in shadow. A **shadow score** is bound
  (signed by the decision service from the sealed case under the challenger's release digest) and received before any
  outcome of the record; otherwise it is treated as missing: re-scored (`recompute`) or unclassifiable (`receipt`).
- The champion leaving force closes the challenger's enrollment; counts unchanged; the certificate is then not
  promotable (only the lifecycle's ordinary publication can adopt it).

### D4. `sequential.budget` (the delta ledger)

`{window_days, total_ppm, spent_ppm, debit_ppm}`, integers, sealed in the pre-registration. Checks: `delta` =
`debit_ppm` ÷ 10⁶ (one IEEE-754 division); `spent_ppm` + `debit_ppm` ≤ `total_ppm` < 10⁶. Statement: over every
attempt of (tenant, env, domain) READY in any `window_days` window, the debits sum to at most `total_ppm`, so a union
bound gives the cross-attempt statement (rests on the control plane's ledger, not checkable by a verifier).

### D5. Promotion and expiry (spec §4)

- In force only from promotion (`domain.promote_challenger`, one revision swapping the certificate id) until its own
  `expires_at` (cutoff + ttl) or its monitor trips; the champion stops at promotion.
- Promoted challenger's monitor: its slice units after `record_range.last`, then every record automated under it
  from the promotion revision (shadow: from the promotion revision).

### D6. API

- Rust/Python: `verify_attempt(v, tenant, keys, flow, env)` (v1.7 only), `verify_promotion(challenger, champion,
  tenant, keys, flow, env, now)`. wasm: `verifyAttemptDocument`, `verifyPromotionDocument`.
- Fixtures: `fixtures/v1.7/` (positives + negatives + manifest), `fixtures/v1.7-promotion/` (pairs and verdicts).

## Phases

| # | Phase | Status |
|---|---|---|
| P1 | Spec text + schema; DECISIONS (V17-1 to V17-13) | DONE |
| P2 | Rust verifier (`verify_attempt`, `verify_promotion`), conformance tests | DONE |
| P3 | Python verifier parity; reference signing; fixtures v1.7 (57 + 115 mutations) + promotion (28); manifests; wasm exports + conformance | DONE |
| P4 | Docs, CHANGELOG, README/CLAUDE.md, version 0.11.0; gates; independent format review (B1/B2 fixed, V17-13); PR #83 merged; tag v0.11.0 awaits the owner | DONE |

Owner rule (2026-12-04): a control plane's READY refuses delta > 0.02, so every v1.7 fixture (and the v1.6
champion beside it) seals delta = 0.02, debit 20000 ppm of 100000 per 365 days (V17-9).
