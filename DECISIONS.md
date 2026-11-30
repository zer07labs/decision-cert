# Decisions

Format decisions with their reasons. The frozen specs and [`spec/ERRATA.md`](spec/ERRATA.md) are normative; this file
records why a choice was made, so a later reader does not reopen it without the reason in hand.

## decision-certificate.v1.6 (proposed 2026-11-29; frozen on the owner's approval)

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
  pre-registered class count.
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
