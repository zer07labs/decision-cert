# Format choices in v1.6 and v1.7, and their reasons

This page says in short why the two sequential formats are the way they are, for a reader of the specs or the author
of another verifier or issuer. The specs ([v1.6](../../spec/decision-certificate.v1.6.md),
[v1.7](../../spec/decision-certificate.v1.7.md)) and their [errata](../../spec/ERRATA.md) are normative; where this
page differs from them, they are right. The ids (`V16-3`) are the ones that the specs, the changelog and the code
comments cite. The specs cite them in a file `DECISIONS.md`, which this page replaces.

## v1.6: a sequential measurement

### Shape and method

- **V16-1. v1.5 plus one block.** A consumer reads the v1.5 fields as before; everything sequential is in `sequential`.
  The fields that describe a calibration split take fixed values that the verifier checks.
- **V16-2. Its own risk name, `automated_error`.** `selective_error` means the error among all answered cases of a
  calibration split. v1.6's claim is about the automated region only.
- **V16-3. A grid mixture of Bernoulli likelihood ratios.** It is valid under the composite null, and it depends only
  on the number of units and errors, so a verifier recomputes it from the certificate. A beta mixture needs a special
  function; a predictable betting sequence depends on the order of the records, which a certificate does not carry.
  In simulation, 4 to 39 grid points were within noise of each other; 19 is frozen.
- **V16-4. A recipe in basic IEEE-754 arithmetic.** Logarithms round differently between maths libraries. With only
  +, −, × and ÷ in a fixed order, every implementation gets the same bits, and the verdict needs no tolerance.
- **V16-5. No upper bound per class.** It would be a signed number found by bisection, which no verifier could
  recompute exactly. Anyone can derive it from the counts, `alpha` and δ_c.
- **V16-6. Classes `none`, `option` and `segment`, listed one by one.** A class by true label is degenerate over the
  automated region. There is no implicit remainder: a case of an unlisted class is never automated.
- **V16-7. δ_c = `delta` ÷ K.** The certificate as a whole would hold at `delta` without the split. The split is what
  makes one class's statement hold at δ_c when it is read alone.

### What is counted

- **V16-8. Basis `exploration` or `ground_truth`.** The outcome of an option not taken is not observed. Counting only
  the records where the decider happened to agree with the model would select them.
- **V16-9. Labels are resolved at the horizon.** An early bad outcome cannot make a record count sooner than a record
  with no news. A `decider_choice` label refuses the attempt; it is never left out silently.
- **V16-10. `expires_at` runs from the outcome cutoff.** With v1's rule, a label horizon longer than the TTL would
  expire a certificate at issue.
- **V16-11. The flow and environment are signed, and `verify_sequential` is opt-in.** A certificate for a test
  environment must not pass for a live one. `verify_for_tenant` refuses v1.6, so a consumer that only upgrades the
  library cannot accept one without these checks.
- **V16-12. An attempt counts only its own records.** The attempts' deltas then add up by a union bound.
- **V16-17. The unit is tested, not the record.** Counting records would let a decider drop a forced option and retry
  until it is not selected.
- **V16-18. A unit that cannot be classed is an error in every class.** No other choice is certain not to favour a
  class.
- **V16-19. Fields for checking the counts.** The resolution window, eligibility, limits and reconciliation let each
  count be checked against a pre-registered rule. Eligibility rules are named; their parameters are in the
  configuration that the digest cites.
- **V16-20. Status counts use a unit's first record.** They stay stable however many retries follow.
- **V16-21. An outcome feed outage voids no-news.** A unit whose horizon the feed does not cover becomes
  `missing_as_error`.
- **V16-22. The counting rules are also data.** The vectors in `fixtures/v1.6-counting/` let any issuer check its
  counter against the same cases.
- **V16-32. Two counters.** `python/tests/independent_counter.py` was written from the spec text alone and must
  reproduce every vector, so a misreading in one counter is not fixed into them.

### Signature, references and the draw

- **V16-13. Pure Ed25519 over a fixed-size message.** A key service signs a message of limited size, and a certificate
  grows with its classes. The digest is inside the signed message, so no pre-hash mode is involved, and the context
  string keeps a signature of one version from verifying as another.
- **V16-14. Record references are typed.** `<source>:sha256:<hex>` does not tie the format to one service.
- **V16-15. The salt is revealed.** It is committed before the window and published in the certificate, so anyone can
  recompute every draw. An `exploration` certificate without it is refused.
- **V16-16. An existing bucket function for the draw.** The function was already in use for experiments; sharing it
  means one set of golden vectors checks both. The rate is a whole number of basis points.
- **V16-33 (keys). One unit key per tenant, named by its id.** A key per attempt could not match a unit across
  attempts, and a key per subject would put a key store on the decision path. No key is destroyed on erasure.
- **V16-33 and V16-34 (signers). Cloud key services sign the message as written.** AWS KMS and Google Cloud KMS were
  each checked with real signatures; see [`interop/kms-ed25519/`](../../interop/kms-ed25519/).

### After the statistics review (2026-11-30)

- **V16-23. The null is about an average.** "Every unit's error is at least alpha" is refuted by one easy unit, so
  rejecting it says little. The null is now the class's average conditional error over its tested units up to the stop.
  The estimate is of the attempt's own average, not of a population rate.
- **V16-24. Outcomes count by receipt time.** A back-dated outcome could otherwise choose a label. A unit whose outcome
  could be known before the attempt is an error, counted and limited.
- **V16-25. Unsealed and lost draws are errors.** Otherwise a unit could be removed after its draw was seen.
- **V16-26. One case, one unit.** The same case under a new id does not buy a new draw.
- **V16-27. One contract for labels.** Settled outcomes only, the latest per source event; a contested unit stays in
  the count and is adjudicated blind, else it is an error.
- **V16-28. The tail monitor refuses.** The counts stop at the first crossing, so later errors would not show. The
  tail's counts are in the certificate, and a holder can recompute the monitor.
- **V16-29. A budget for pauses, and a maximum window.** Pausing on bad early signals keeps the statement valid but
  changes what it is about.
- **V16-30. Re-scores are bound and sampled.** They are computed after the outcomes are known, so each one carries the
  sealed case digest and the pre-registered release digest.
- **V16-31. Erasure leaves a row without case data.** `data_hash` stays recomputable. A unit erased before it matured
  is an error.

### At and after the freeze

- **V16-35. Out-of-range inputs are refused, not computed.** The floor of 10⁻¹² on `alpha`, δ_c and `tail_level`, the
  refusal of dates past year 9999 and of a `:60` second, and the integer draw each close a place where two careful
  implementations could disagree. Two things stay as they are: the prefix `"seam.gate.explore.v1"` is a fixed wire
  constant, and `realized_band` is the issuer's statement, not recomputed by a verifier.
- **V16-36. Two labels of one source event in the same second contest the unit.** A tie-break by label or digest would
  pick a truth that the evidence does not show ([erratum of 2026-12-20](../../spec/ERRATA.md)).

## v1.7: challengers and the delta budget

- **V17-1. v1.6 plus `role`, `challenger` and `budget`.** The v1.6 checks apply unchanged, and v1.7 adds its own.
- **V17-2. Read apart from the v1.6 block.** A v1.6 certificate is read, and refused, exactly as before.
- **V17-3. Its own context string.** A v1.7 signature never verifies as v1.6, or the reverse.
- **V17-4. `verify_attempt` only.** A consumer that only upgrades the library cannot take a challenger's certificate
  for one in force.
- **V17-5. The champion is cited by id and by values.** The certificate alone can then be checked for every rule that
  does not need the champion's own certificate.
- **V17-6. A closed list of changes.** Promotion compares each one with the two certificates, so an unlisted change
  cannot ride along. An empty list is a renewal.
- **V17-7. A challenger has its own slice.** Outside it, decisions carry the champion's scores. A shadow score counts
  only when it was received before any outcome.
- **V17-8. The budget is in parts per million.** Integer sums are exact everywhere. That all attempts are in the
  account is the control plane's statement; no verifier can see it.
- **V17-9. A limit per attempt is policy, not format.** It can change without a new spec. The fixtures use 0.02.
- **V17-10. `verify_promotion` reads both certificates.** Every consumer gets the same answer for the swap.
- **V17-11. Whether the champion is in force is the caller's to know.** A verifier holds no state and calls no service.
- **V17-12. A superseded champion is not restored.** Its measurement no longer describes the decisions.
- **V17-13. One account per tenant, environment and domain, with a pinned window.** Without both, the statement across
  attempts would not follow from what the format fixes.
