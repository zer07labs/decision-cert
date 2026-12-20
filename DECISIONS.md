# Decisions

Format decisions with their reasons. The frozen specs and [`spec/ERRATA.md`](spec/ERRATA.md) are normative; this file
records why a choice was made, so a later reader does not reopen it without the reason in hand.

## decision-certificate.v1.7 (frozen 2026-12-04)

Design of record: the decision lifecycle design, challenger attempts and release trains (one challenger split per
certified domain; only a sealed attempt promotes; a delta account of 0.1 per rolling year and 0.02 per READY, with no
refunds). A one-way door: merged on green CI and one independent format review, its blocking findings fixed (owner,
2026-12-04).

- **V17-1. v1.6 plus three fields in `sequential`.** `role`, `challenger` and `budget` are required. The v1.6 checks
  apply unchanged; v1.7 adds its own after them. No field was reserved in v1.6 for this, so a new `spec` value carries
  it. *Why:* a frozen spec's fields never change; one block keeps the v1.6 reader and its messages as they are.
- **V17-2. Read apart from the v1.6 block.** The verifiers remove the three fields before reading `sequential` as
  v1.6, and read them as their own structure. *Why:* a v1.6 certificate then reads, and is refused, byte for byte as
  before, and a v1.6 certificate carrying them is still `unknown field`.
- **V17-3. Its own context string.** The signed message is v1.6's with `decision-cert/certificate.v1.7`. *Why:* a v1.7
  signature never verifies as v1.6, or the reverse, so a v1.7 body cannot be passed off under a v1.6 reader.
- **V17-4. `verify_attempt` only.** `verify`, `verify_for_tenant` and `verify_sequential` refuse a v1.7 certificate.
  *Why:* the precedent of V16 (a v1.6 certificate needs the flow and environment); a consumer that only upgrades the
  crate cannot read a challenger's certificate as if it were in force.
- **V17-5. A challenger cites its champion by id and values.** `certificate_id`, `spec`, `attempt`,
  `preregistration_digest`, `experiment_id`, `model_id`, `manifest_hash` and `expires_at`. *Why:* the certificate
  alone can then be checked for the rules that need no champion (dates, distinct attempt and slice, the release
  change), and `verify_promotion` checks the rest against the champion's own certificate.
- **V17-6. A closed vocabulary of changes.** Nine names, sorted and distinct; an empty list is a renewal, which
  pre-registers the champion's `config_digest`. `configuration` stands for what the certificate cannot compare (the
  frozen configuration behind the digest). *Why:* a release train states what moved; promotion checks each named
  change against the two certificates, so an unlisted change cannot ride along.
- **V17-7. A challenger's records are its own slice.** Under `exploration` the challenger has its own experiment and
  draw; on a unit it selects no other split applies and the champion never automates it. Under `ground_truth` a shadow
  score counts only when bound and received before any outcome. *Why:* outside the slice the decisions carry the
  champion's scores, and a score seen after the outcome is not a prediction. No new counting vectors: v1.6's rules
  cover the counts, as spec §7 states.
- **V17-8. The budget in parts per million.** Integers `window_days`, `total_ppm`, `spent_ppm`, `debit_ppm`; `delta` is
  exactly `debit_ppm` ÷ 10⁶ as binary64, and `spent_ppm` + `debit_ppm` ≤ `total_ppm`. *Why:* integer sums are exact in
  every implementation; one division gives the same binary64 everywhere. The statement across attempts is a union
  bound that rests on the control plane's account, which no verifier can see (spec §5).
- **V17-9. A per-READY limit is policy.** The format allows a debit up to 999999 ppm; a control plane may refuse a
  READY above its own limit (0.02 in this lifecycle). Every fixture seals 0.02. *Why:* the limit may change without a
  new spec; fixtures at the live limit are what a lifecycle consumer meets.
- **V17-10. Promotion is checked against both certificates.** `verify_promotion` checks the challenger, the champion
  (v1.6 or v1.7) for the same tenant, flow and environment, the citation, the shared domain, decision and options,
  the champion issued before the challenger was pre-registered, the declared changes, `alpha` never raised, and `now`
  before both expiries. A refusal is `NotPromotable` with its reason; the challenger's own failure is returned as it
  is. *Why:* one function gives every consumer the same answer for the swap.
- **V17-11. Whether the champion is in force is the caller's.** The certificates cannot show the revisions; the
  control plane's revision history does. A champion that leaves force closes the challenger's enrollment, and that
  challenger is not promotable. *Why:* a verifier holds no state and calls no network service.
- **V17-12. A superseded champion is never restored; the promoted challenger's monitor starts in its slice.** *Why:*
  restoring would put back a certificate whose measurement no longer describes the decisions; the monitor continues
  over the records the challenger decided, then over every record automated under it.
- **V17-13. One account per (tenant, environment, domain), and its window pinned.** Every v1.7 attempt of an account
  states the same `window_days` and `total_ppm`; the window is (`sealed_at` − `window_days` days, `sealed_at`], a READY
  in the same second counted; a v1.6 attempt debits the least whole ppm at or above its `delta`. Promotion checks the
  one READY it holds: the same account values as a v1.7 champion, and a `spent_ppm` that includes the champion's debit
  when the champion was sealed in the window (§4.2 check 8). *Why:* the format review found that, with per-certificate
  account values and an unstated window, the statement across attempts did not follow from what the format fixes,
  and that promotion held a READY it did not check; both would change verdicts if added after the freeze.

## decision-certificate.v1.6 (proposed 2026-11-29; frozen 2026-11-30)

Design of record: the decision lifecycle design (tenant × domain), §3 T4/T6, §3.1, §8.3, §9. The design (r1) was
reviewed before implementation, and these decisions take that review's findings. Entries marked **owner** are listed
for the owner's review in the spec's last section.

- **V16-1. v1.5 plus one block.** v1.6 keeps every v1.5 field and adds `sequential`. Consumers already read the v1.5
  fields (map, threshold, rule, `automate_options`), so their apply path stays the same; the fields that describe a
  calibration split take fixed values the verifier checks (`n_temperature` 0, `split` time/null, `segments` empty,
  top-level `ucb` null). In v1.6 the method is always `confidence_sequence`: fixed-sample certificates stay v1.5.
- **V16-2. A new risk, `automated_error`.** v1's `selective_error` means the error among the answered cases over a
  calibration split, and v1.3 §1.6 says the automated share carries no bound. v1.6's claim is about the automated
  region, so it gets its own name, as v1.4's `selective_cost` did.
- **V16-3. The construction: a grid mixture of Bernoulli likelihood ratios.** The test supermartingale for "conditional
  error probability ≥ alpha" is the uniform mixture over qⱼ = alpha·j/20, j = 1..19. It is valid under the composite
  null (each term is a fixed negative bet), depends only on (n, errors), so verifiers recompute it from counts, and
  needs no special function. A continuous beta mixture would need the incomplete beta function, and a predictable
  betting sequence (Waudby-Smith & Ramdas) depends on the order of the records, so no verifier could recompute it
  from counts. In simulation at alpha 0.05, 4 to 39 grid points were within noise of each other and close to a
  fixed-sample oracle; 19 is frozen.
- **V16-4. A normative recipe in IEEE-754 basic arithmetic.** Logarithms and exponentials round differently between
  maths libraries, so a verdict computed with them could differ between the Rust crate, the WebAssembly build and the
  Python package at the margin. The recipe uses only +, −, ×, ÷ in a fixed order, with exact power-of-two
  renormalisation, so it gives the same bits everywhere and the verdict needs no tolerance. Its rounding is
  immaterial to the statement (relative error far below 10⁻⁶ for n ≤ 10⁹, the cap).
- **V16-5. No per-class upper bound in the certificate.** A bound found by bisection is a signed number no verifier
  could recompute exactly. Anyone can derive it from (n, errors, alpha, δ_c); the console computes it.
- **V16-6 (owner). Classes `none`, `option`, `segment`.** The design names per-class bounds and Mondrian treatment.
  Over the automated region a label class is degenerate: with `automate_options` a subset, every automated record of
  the other label is an error, so that class never crosses. The model's top option is observable and closes the
  per-option gap v1.3 §1.6 warns about. Classes are listed explicitly at READY; there is no implicit remainder, which
  could block certification forever with few records, and a case of an unlisted class is never automated.
- **V16-7 (owner). δ_c = delta ÷ K.** As the design says. For the conjunction "every class crosses" the split is
  conservative (each class alone is valid at delta), but it keeps a class's statement valid when read alone. K is the
  pre-registered class count. Kept on the statistics review (2026-11-30, owner): the certificate-level bound would
  hold at `delta` without the split; the split is what makes one class's statement hold at δ_c when it is read alone.
- **V16-8 (owner). Counting basis `exploration` or `ground_truth`.** Under selective labels the outcome of an option
  not taken is not observed, so counting only the records where the agent happened to agree with the model would
  select them. The exploration slice is random and its action is forced to the model's option. The `follow_model`
  observed region is not counted in v1.6: its caps select the records.
- **V16-9. Labels resolved at the horizon, two axes of counts.** Every decided record is resolved at its horizon, so
  an early chargeback cannot make a record count sooner than a record with no news. Counts are split into basis
  (`ground_truth`, `action_conditional`, `decider_choice` = 0) and resolution (`observed`, `no_news`,
  `missing_as_error`), so each can be checked against the pre-registered rule. A `decider_choice` label refuses the
  attempt; it is never silently left out.
- **V16-10 (owner). `expires_at` from the outcome cutoff.** v1's rule (window end + TTL) would expire a certificate at
  issue once the label horizon is longer than the TTL. `expires_at` = cutoff + the pre-registered `ttl_days`, checked
  exactly.
- **V16-11. `flow` and `env` in the signed body; `verify_sequential` is opt-in.** The lifecycle is per (tenant, flow,
  env, domain), and a Sandbox certificate must not verify for Live. `verify_for_tenant` refuses v1.6, so a consumer
  that only upgrades the library cannot accept one without the flow and environment checks.
- **V16-12. Each attempt counts only its own records.** `window.start` is not before the pre-registration was sealed,
  so re-measurement never reuses an earlier attempt's records, and the attempts' deltas compose by the union bound
  the control plane accounts.
- **V16-13 (owner, accepted 2026-11-29). Pure Ed25519 over a fixed-size message.** The signed bytes are
  `"decision-cert/certificate.v1.6" 0x0A tenant 0x0A` and the 32 raw bytes of SHA-256(JCS(body)), at most 192 bytes.
  A KMS Ed25519 key in RAW mode signs a bounded message, and a v1.6 body grows with its classes, so the whole body
  could exceed it. The digest is inside the pure Ed25519 message, so no pre-hash mode (Ed25519ph) is involved, and
  the context string keeps a v1.5 signature from verifying as v1.6. A signature over the v1.6 prefix and the whole
  JCS is refused (fixture `invalid_signed_over_whole_document`). Whether each named signer accepts the message is
  confirmed by the signer spike before the freeze.
- **V16-14. Record references are typed but not tied to one service.** `first` and `last` are
  `<source>:sha256:<hex>`, which admits the decision service's audit-line reference without freezing this format to
  that service's own (separately reviewed) reference form.
- **V16-15. The salt is revealed in the certificate, and the verifier checks it.** `preregistration.exploration`
  carries the salt's commitment (sealed before the window) and the salt (revealed after the barrier), so anyone
  can recompute every draw. The field is `string | null` in the schema, the shape the owner approved, but the
  verifier refuses null under `exploration`: an exploration certificate whose draw no one can recompute is not one
  this format issues.
- **V16-16. bp2, the existing bucket function.** The draw is the bucket function the sealing system's experiments
  already use (HMAC-SHA-256, first eight bytes big-endian, modulo 10000), with its own commitment domain. Sharing it
  means one golden set checks both. The rate is a whole number of basis points, checked exactly
  (`r / 10000 == exploration_rate` in one IEEE division). The crate computes HMAC-SHA-256 by hand over its
  existing `sha2` dependency rather than adding a crate; the golden vectors and the counting vectors hold it to
  the formula.
- **V16-17. The unit is the tested item.** A decision may be refused and re-asked. Counting records would let a
  decider drop a forced option and retry until it is not selected. The unit (`decision_id`, or a business event id's
  digest) is drawn once, tested once, and is an error unless a record within the resolution window sealed the
  model's option, nothing earlier executed another action, and execution was confirmed by the horizon.
- **V16-18. Unclassifiable units are errors in every class.** A selected unit with no score (the decision service
  never saw it, its release cannot be run again, or the release is a receipt) cannot be put in a class. Charging it
  to every class is the only choice that cannot favour a class, so `Σ results.n = tested + (K − 1)·unclassifiable`,
  bounded by the pre-registered `limits.unclassifiable`.
- **V16-19. Fields added for verifiability.** `resolution_window_hours`, `model_verification`, `eligibility`, `limits`,
  `record_range.outcome_source` (required, nullable) and `reconciliation` make each count checkable against a
  pre-registered rule or the attempt's health artifact. Eligibility rules are named, not parameterised, in the
  certificate: the parameters are in the sealed configuration its digest cites. `lost_draws` is a generic name for
  draws the gap reconciliation could not account for.
- **V16-20. Status counts use each unit's first record.** The first record fixes the unit's draw and its case, so
  counting it is stable however many retries follow. The draft dropped an inequality between forced errors and
  non-executed statuses: it does not hold when a refusal is followed by compliance, so it would refuse valid
  certificates.
- **V16-21. A feed outage voids no-news.** `missing_as_error` is allowed under a no-news rule: a unit whose horizon
  the outcome feed's completeness watermark does not cover cannot take the no-news label.
- **V16-22. The counting rules are data.** The rules marked (review) in the spec await the statistics review; the
  reference counter (`decision_cert.issue.sequential`) and its vectors (`fixtures/v1.6-counting/`) fix the draft so
  that the review and any issuer elsewhere work from the same cases.

### The statistics review (2026-11-30)

An independent statistics review of the (review) rules returned ten required and ten advised changes. The owner
answered its five questions (keep δ/K; a tripped tail monitor refuses; a non-personal tombstone after erasure;
duplicates collapse to the earliest unit, with a limit; a pre-registered pause budget under an owner ceiling). These
entries record what changed and why.

- **V16-23. The null is about an average, over the joint past.** "Every unit's conditional error is at least alpha"
  is a null that a single easy unit refutes, so its rejection said little. The null is now that the class's average
  conditional error over its tested units up to the stop is at least alpha, each conditioned on everything before
  the unit's first time in every class (the operator's information included), so pausing, abandoning and the stop
  may depend on that past. The mixture's factorisation gives Ville's bound for the average null directly (§1.2 to
  §1.4). The estimand is the attempt's own average, not a population rate (§5).
- **V16-24. Outcomes by receipt time, after the decision; pre-known units charged.** A back-dated or pre-decision
  outcome could choose a label. An outcome counts only when received after the executing record's decision and by
  the horizon. A unit whose outcome could be known before the attempt (a record or outcome before the seal, or the
  exclusion ledger keyed on the unit) is an error, counted and limited, never dropped.
- **V16-25. Unsealed and lost draws are charged.** Letting a revealed answer expire unsealed, or losing its draw
  record, removed a unit after its draw was seen. An answer is released only after a seal; an unsealed answered draw
  in the automated region is a tested `not_executed` error, and each lost draw is an unclassifiable error in every
  class from the first unit on. `results[].unsealed` states them, so Σ status + unsealed = n.
- **V16-26 (owner). One case, one unit.** A case resubmitted under a new decision id or business event id bought a
  fresh draw. Units with the same case digest collapse into the earliest, whose draw stands; duplicates are counted
  and limited.
- **V16-27. One label-resolution contract.** Settled outcomes only, the latest per source event, a contested unit
  kept in the count and resolved by a blind, pre-registered adjudication within `adjudication_days`, else an error.
  No-news only after an action in `observable_options`. Counted as `labels.contested` and `labels.adjudicated`.
- **V16-28 (owner). The tail monitor refuses.** The certificate's counts stop at the first crossing, so later errors
  never moved them. The tail's resolved units now run a mirrored grid mixture (the null "average at most alpha") at
  the pre-registered `tail_level`; a trip refuses issuance, and the certificate states the tail's resolved units and
  errors so a holder recomputes it. Units not resolved by the cutoff fall to the post-certification monitor, which
  the certificate's force depends on (§4). A count-only mixture rather than the decision service's betting monitor,
  because a verifier must recompute it from two numbers.
- **V16-29 (owner). The pause budget and the maximum window.** A pause is fixed before the records it affects, so it
  keeps validity, but an operator who pauses on bad early signals changes the estimand. The count and total seconds
  of pauses are pre-registered under an owner ceiling, stated, and refused above the budget; the statement covers
  un-paused time. `max_window_days` bounds the attempt: no crossing by then closes it unissued.
- **V16-30. Re-scores are bound and sampled.** A re-score is computed after the outcomes are known. It must carry the
  sealed case digest and the pre-registered release digest, a `recompute` release is checked bit for bit on a
  pre-registered `fidelity_sample`, and selected units a re-score moved out of the automated region are counted
  (`rescored_untested`).
- **V16-31 (owner, subject to counsel). Erasure leaves a tombstone.** A per-unit row with no case bytes (keyed unit
  digest, draw, class, tested flag, resolution, error bit) survives erasure, and `data_hash` stays recomputable from
  the rows (a thirteenth row entry, `erased`). A unit erased before it matured is an error; erased units are counted
  and limited.
- **V16-33 (owner, 2026-11-30). The unit digest is keyed per tenant, with a key id.** The business-event unit digest
  is HMAC-SHA-256 under the tenant's unit key over `"decision-cert.unit.v1"` ‖ LF ‖ tenant ‖ LF ‖ business event id,
  and the certificate names the key in `exploration.unit_key_id` (null under `decision_id` units). This replaces the
  draft's per-subject key, which would have put a per-subject key store on the decision path; the key follows the
  pattern of the platform's per-tenant subject commitments. A per-attempt key was rejected because the exclusion
  ledger must match a unit across attempts, so the key is not rotated while the ledger depends on it. No key is
  destroyed on erasure: the tombstone is linkable only by a holder of the never-disclosed tenant key and the erased
  business event id, and its sufficiency rests on the tombstone rule, which counsel reviews. Verifiers treat the
  digest as opaque, so the draw and the counting rules do not change; the vectors gain `unit_key_id` and three
  key vectors.
- **V16-32. A second implementation of the counting rules.** The vectors came from one counter, so a misreading in it
  would be fixed into them. `python/tests/independent_counter.py` was written from the spec text alone and must
  reproduce every vector; the seven-day stop is also derived by hand.

### Cloud KMS signers (spike, 2026-11-30)

- **V16-33. A cloud KMS Ed25519 key signs the v1.6 message as written.** AWS KMS (`ECC_NIST_EDWARDS25519`,
  `ED25519_SHA_512` with `MessageType RAW`) signs the fixed-size §3 message (73 bytes for tenant `acme-bank`) as
  pure Ed25519. The Rust CLI, the Python CLI and the npm package accept it. Five things are refused as
  `BadSignature`: a wrong tenant in the framing, the v1.5 context string, a flipped digest bit, and an
  `ED25519_PH_SHA_512` signature (prehash, `MessageType DIGEST`). The framing needs no change. The material is in
  `interop/kms-ed25519/`, and the key was scheduled for deletion after signing.
- **V16-34. GCP Cloud KMS signs the v1.6 message as written (2026-11-30).** A Cloud KMS key with algorithm
  `EC_SIGN_ED25519` (software protection) signs the same 73-byte §3 message as pure Ed25519 over the raw bytes. The
  Rust CLI, the Python CLI and the npm package accept it, and refuse a wrong tenant in the framing, the v1.5 context
  string and a flipped digest bit as `BadSignature`. Cloud KMS offers no Ed25519ph, so there is no prehash case for
  this provider. With V16-33, both providers sign v1.6 without a change to the framing. The material is in
  `interop/kms-ed25519/gcp/`. The key version was destroyed after signing (Cloud KMS holds it in
  `DESTROY_SCHEDULED` for the key's 30-day default, then erases the key material); a key ring cannot be deleted in
  Cloud KMS, so the empty ring and key remain, with no usable version.

### The format review before the freeze (2026-11-30)

- **V16-35. Out-of-range inputs are refused, not computed.** A fresh format review found four places where two careful
  implementations could disagree, or where the oracle itself had no verdict.
  - `alpha`, δ_c and `tail_level` now have a floor of 10⁻¹² (§2.7). The floor keeps every quantity of the recipe
    finite; no real attempt runs at a level that small.
  - A date sum past year 9999 is refused (§2.7). The crate panicked on one, before the signature check.
  - A `:60` second is refused in every v1.6 date (§2.7). The other choice was to give it an instant, and refusing
    leaves no convention to agree on.
  - The draw compares integer basis points (§1.7), because the product `exploration_rate` × 10000 exceeds *r* at 576
    of the 9999 rates.
  - Each rule has a negative fixture or a vector, the selection boundary and the unit digest among them.
- **Accepted as they stand.**
  - The salt-commitment prefix `"seam.gate.explore.v1"` stays; it is frozen because the decision service already
    computes it (U7), and it is now a fixed wire constant.
  - `realized_band` is not recomputed by a verifier: it is the interval the issuer states, and the counts it rests on
    are checked.
  - The second counter shares the recipe functions with the package; the recipe itself is cross-checked by the Rust
    crate on every fixture.

### After the freeze: the label rule at equal receipt times (2026-12-20)

- **V16-36. Two labels of one source event at the same second contest the unit.** §1.1 orders outcomes by receipt time
  in whole seconds and did not settle a tie within one source event; the reference counter let the input order decide.
  - Chosen: both labels stand, so the unit is contested (adjudicated, else `missing_as_error`). It does not depend on
    the order of the records, it is what §1.1 already does for two source events at the same second, and when nobody
    rules it counts an error, so it never helps a class pass.
  - Refused: a tie-break by label or digest. It is also independent of order, but it selects a truth for no reason
    found in the evidence.
  - Refused: finer receipt times. The format's timestamps are whole seconds, and equal times would still exist.
  - Reversible: it is an erratum with vectors, not a field. A certificate counted from outcomes without such a tie has
    the same counts under any choice.
