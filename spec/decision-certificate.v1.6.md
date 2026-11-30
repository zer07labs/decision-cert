# Decision certificate, v1.6

Status: **frozen** (2026-11-30). The independent statistics review of the counting rules is folded into this text.
v1.6 is [`decision-certificate.v1.5`](decision-certificate.v1.5.md)
with one new measurement: a **sequential, anytime-valid** one. The error of the cases a model would automate is
measured unit by unit, over the records of a pre-registered attempt, by a confidence sequence per class. The
certificate cites the sealed pre-registration, the exploration draw's commitment and its reveal, and the record range
it was computed over (§1, §2). Corrections go in [`ERRATA.md`](ERRATA.md). The v1.5 spec text applies to a v1.6
certificate except where this document says otherwise. v1 to v1.5 certificates, fixtures and verdicts do not change.

**Versions.** Verifiers accept `decision-certificate.v1`, `v1.1`, `v1.2`, `v1.3`, `v1.4`, `v1.5` and `v1.6`, each
against its own schema. A v1.6 certificate has the v1.5 fields, some of them with fixed values (§2.1), and one more,
`sequential` (§2.2). `sequential` is required in a v1.6 certificate and is an unknown field in an earlier one. Its
`method` is always `confidence_sequence` and its `risk` always `automated_error`; a fixed-sample certificate (`ltt`,
`crc`) stays v1.5. No reference issuer writes v1.6 from records yet; the conformance fixtures are signed by the
reference signing code, and the counting vectors (§7) come from the reference counter.

**A v1.5 verifier given a v1.6 certificate** refuses it: its `spec` is not one it knows (decision-cert 0.9.x and
earlier say "spec is not decision-certificate.v1, …"). It never accepts one. A v1.6 verifier verifies a v1.6
certificate only when the consumer asks for it, with the flow and environment it expects (§4).

A decision certificate is a signed record of **a measured process**. A v1.6 certificate states what was measured, on
which records and how, under which pre-registration. It never guarantees an outcome: the statement (§1.4) holds only
under its assumption, is about the attempt's own records, and says nothing about any single decision or any future
record.

Machine-readable schema: [`decision-certificate.v1.6.schema.json`](decision-certificate.v1.6.schema.json).
Conformance fixtures: [`fixtures/v1.6/`](../fixtures/v1.6/). Counting vectors:
[`fixtures/v1.6-counting/`](../fixtures/v1.6-counting/).

## 1. What is measured

### 1.1 The setting

A tenant runs a decision in one flow and one environment. Before any outcome of the attempt is seen, the tenant seals a
**pre-registration** (the lifecycle's READY). It fixes the model release and its configuration (through a config
digest), the threshold `abstain_below`, the options that may be automated (`automate_options`), the eligibility
restrictions, `alpha`, the attempt's `delta`, the classes, the counting basis, the exploration draw's commitment, the
resolution window, the label horizon and adjudication period, the no-news rule and the options it may apply to, the
refusal limits, the pause budget, the minimum number of weekly cycles and the maximum window, the re-score fidelity
sample, the tail monitor's level and the TTL. None of these is chosen from the attempt's outcomes. Records are then decided under the pre-registration, each one
scored by the model, and each one's outcome is resolved at the label horizon.

The terms below are normative. The rules marked **(review)** were in the scope of the independent statistics review;
its findings are folded in.

- A **record** is one sealed decision in the attempt's flow and environment, with a typed record reference (§2.2), a
  decision time (`decided_at`, normalised as in v1 §1.1), the model's raw scores in its answer (or none), and a sealed
  **status**: one of the decision service's answer statuses `answered`, `score_unavailable`, `explore_skipped`,
  `cap_exhausted`, or one the sealing system writes, `gate_unavailable` (the decision service was not reached; the
  record carries no answer and states the fallback applied), `explore_refused` (the agent's committed action
  disagreed with an exploration answer and was refused; nothing was executed) or `explore_prepared` (an exploration
  answer given to a prepared decision; nothing was executed). A refusal that seals nothing (an answer whose act-by
  time passed, or an answer that was lost) is not a record: it neither tests nor resolves anything. No record exists
  while the domain is paused.
- A record's **confidence** and **top option** are as in v1 §1 and v1.3 §1.6, under the certificate's
  `calibration_map` and `rule`, from the scores in its answer. A record whose answer has no score (`score_unavailable`,
  or skipped before scoring), of a unit that would be tested (selected and eligible; under `ground_truth`, eligible),
  is **re-scored** for the issuer from the retained case under the pre-registered model
  release and map, when the release is declared `recompute` (re-running it gives the score it would have given). The
  re-score fixes its class and whether it is automated. A re-score is computed after outcomes are known, so it is
  **bound**: the decision service produces and signs it from the retained case whose digest equals the record's sealed
  case digest, under the pre-registered release digest, and the issuer never accepts a score without that binding. A
  `recompute` claim is checked: the issuer re-scores a pre-registered number (`fidelity_sample`) of scored records,
  drawn at random, and the attempt is refused on any bit difference from the sealed scores. A selected unit whose
  re-score puts it outside the automated region is untested by rule and is counted (`rescored_untested`, §2.6), since
  that is the one place a computation made after the outcomes removes a selected unit. Under a `receipt` release (a
  vendor model, a sampled backend) a re-score is not the score the model would have given, so such a record is
  **unclassifiable** (below). A record that must be re-scored and whose case was not retained cannot be classed, and
  leaving it out would select the records: the attempt is refused. **(review)**
- **Eligibility.** The pre-registration may restrict the population by rules that are pure functions of one case (for
  example `max_amount`: a case above the amount). `eligibility` names them; their parameters are in the
  configuration. A rule reads its field from the sealed case. An ineligible record is neither automated nor tested,
  and the statement covers eligible cases only. A case missing the field a rule reads (for `max_amount`, a case with no
  amount) is ineligible, for measurement and for automation alike. A restriction that depends on earlier traffic (a
  daily cap) is not an eligibility rule (§1.6).
- The **decided** records are the records of the units (below) whose first time was in `window` (§2.1), from
  `window.start` to `window.end` inclusive, with no gap other than paused time (§1.6). A unit's **first time** is its
  first record's `decided_at`, or, for a unit with no sealed record (an unsealed draw, below), the time its answer was
  given. `window.start` is not before the pre-registration was sealed
  (`sealed_at`), so no record is shared with an earlier attempt.
- A record is **automated** when the model answers it (confidence ≥ `abstain_below`, v1 §1), its top option is in
  `automate_options`, it is eligible and its class is listed (§1.5). This is the region that the lifecycle automates
  once the certificate is in force.
- The **counting basis** (`basis`) is pre-registered and decides what is tested:
  - `exploration`: the units of the exploration slice, drawn at random at the pre-registered `exploration_rate` by the
    decision service (§1.7). The tested item is the **unit**, not the record:
    - A unit is the **assignment unit** the draw is computed for. With `unit_source` `business_event_id`, it is the
      business event, identified by the record's **unit digest**, so the retries of one payment or dispute share one
      draw. The unit digest is the lowercase hex of HMAC-SHA-256(*K*, `"decision-cert.unit.v1"` ‖ `0x0A` ‖ `tenant` ‖
      `0x0A` ‖ *business event id*), where `tenant` is the tenant id in the form of the certificate's `tenant`
      field (the digest is computed at decision time, before any certificate exists) and the business event id is
      the record's business event id exactly as the tenant supplied it (non-empty, with no trimming or Unicode
      normalisation), both as UTF-8, and *K* is the tenant's **unit key**: 32 bytes, one per tenant, named
      by its key id (`exploration.unit_key_id`, §2.3). The decision service holds *K*; it is never disclosed, and,
      unlike the salt, never revealed, so the digest cannot be recomputed from a business event id without it. Every
      unit of an attempt, and every unit in the exclusion ledger the attempt is checked against, is keyed under the
      attempt's `unit_key_id`; a tenant's unit key is not rotated while an attempt or the ledger depends on it, and an
      issuer refuses an attempt whose ledger was keyed under another key id. A rotation (after a compromise, say)
      takes a new key id; the ledger must then be re-keyed under it from the business event ids still held before
      the next attempt is pre-registered, and a unit whose id is no longer held cannot be matched again. A verifier treats the digest as opaque. With `unit_source` `decision_id`, it is the decision id of the
      unit's first record; each later record of the unit carries that id as its unit reference. Every record of a unit
      shares the unit's draw. A unit's **first record** is its earliest decided record.
    - **One case, one unit.** Units are deduplicated by case: when two units of the attempt have the same case digest,
      the later one is a **duplicate** and collapses into the earliest, whose draw stands. A duplicate's records are
      records of the earliest unit from then on (so a duplicate that executed another action makes the earliest unit
      an error, and one that complied with an exploration answer within its `W` can resolve it); the unit is still
      classed from its own first answer, and the duplicate itself is reported, never tested. The rule applies under
      `ground_truth` too, and to unsealed draws (by their draw record's case digest).
      Duplicates are counted (§2.6), and the attempt is refused when they exceed the pre-registered limit.
      Resubmitting a case under a new decision id or business event id therefore cannot buy a fresh draw. The
      decision service's draw records carry each answer's case digest so this is checkable. **(review)**
    - A unit is in the slice when its draw selects it (§1.7). A unit's **scores** are those of its first answer (the
      earliest of its records whose answer carries scores; every answer of a unit is to the same case), or its
      re-score when none does. A slice unit that these scores and its first record's case put in the automated region
      is **tested**, once, with that class.
    - A tested unit is **executed** when a record of the unit sealed the model's own option (an `automate` of the top
      option, marked as exploration, status `answered`) within the pre-registered **resolution window** `W` after the
      unit's first record, with no earlier record of the unit having committed and executed another action, **and**
      an execution confirmation for that record arrived by its label horizon (and by the cutoff). The **executing
      record** is the first such record: an earlier compliant record that was never confirmed neither executes nor
      disqualifies the unit, and any earlier record that executed another action (including one of a duplicate that
      was not an exploration commit of the top option) does. The confirmation is a separate fact
      from the system that performs the action, authenticated by that system's enrolment with the sealing system and
      timed at its receipt there, never read from the seal. A confirmation the tenant withholds only adds errors. Otherwise the unit is an
      **error**, with resolution `not_executed`, whatever outcome arrived. So an `explore_refused` or
      `explore_prepared` record alone is never an error: an agent that complies under the same unit within `W` is not
      charged, and the compliant record carries the unit's outcome. A unit in which a record already executed another
      action (the interim rule, a fallback, the agent's own choice) is an error, and a later record cannot cure it. An
      agent that walks away, re-enters outside the unit or commits after `W` still produces an error, so abandoning a
      draw cannot improve the result. **(review)**
    - **No answer before a seal.** The sealing system releases an exploration answer to the caller only after the
      unit's `explore_prepared` record or the decision's record is sealed, so every revealed draw is sealed; the
      sealing system is tested against this rule. A selected, eligible draw that the decision service's draw records
      show was answered in the automated region, and that has no sealed record of its unit, is an **unsealed draw**:
      a tested unit, resolution `not_executed`, an error in its class (unclassifiable, so in every class, when its
      draw record carries no score). Each unreconciled **lost draw** (§1.6) is charged as an unclassifiable
      `not_executed` error in every class, counted from the first unit on. Letting an answer expire unsealed, or losing
      it, therefore never removes a unit.
    - On the unit's executing record the outcome of the model's option is observed, so an `action_conditional` label
      is a label of the model's answer. Units outside the slice are not tested, because the outcome of an option that
      was not taken is not observed.
  - `ground_truth`: every automated record is its own unit and is tested, each with a `ground_truth` label (or
    `no_news` / `missing_as_error` at the horizon). There is no draw, no resolution window and no `not_executed`.
- An **unclassifiable** unit is a selected (under `ground_truth`, a decided) eligible unit whose class cannot be fixed: its only
  records are `gate_unavailable` (the decision service never saw the case, so there is no score and no retained case),
  its release can no longer be run, it has no score under a `receipt` release, it is an unsealed draw with no score,
  or its case was erased before it could be re-scored (below). It is tested as an **error in every
  listed class**, so it can never help a class cross. The attempt is refused when unclassifiable units exceed the
  pre-registered limit. **(review)**
- A record's **class** is set by the pre-registered `classes.by` (§1.5).
- A tested unit's **label** is resolved at the label horizon, `decided_at` of its executing record (under
  `ground_truth`, of the record) + `label_horizon_days` days, by one **label-resolution contract**:
  - An outcome's time is its authenticated **receipt time** in the outcome store, never the reporter's event time, so a
    late, back-dated report cannot change a count. An outcome counts only when its receipt time is after the executing
    record's `decided_at` and at most the horizon. A **provisional** outcome (an early warning) never counts; only a
    **settled** one does.
  - A **logical label** is one source event (the reporter's id for the observation). A repeat with the same body is a
    no-op; a later settled outcome of the same source event replaces an earlier one (a correction). The unit's label
    is the latest settled label by receipt time when every source event's latest label agrees.
  - When the latest settled labels of different source events disagree, the unit is **contested** (an adjudicated
    label takes the attempt's basis: `action_conditional` under `exploration`, `ground_truth` under `ground_truth`). It goes to the
    pre-registered adjudication procedure, and resolves at the horizon + `adjudication_days` days: to the adjudicated
    label when the adjudication was received by then, else as `missing_as_error`. Contested units stay in the count,
    never excluded; they and the adjudicated ones are counted (§2.5). The adjudicator sees neither the model's answer
    nor the exploration mark; the procedure, named in the configuration, says so.
  - `observed`: a label was resolved as above. Its **basis** says how the label was obtained: `ground_truth`
    (the domain's declared ground truth, independent of the action taken), or `action_conditional` (an outcome that
    was observed because of the action taken, such as a chargeback after an approval). A label that is the decider's
    own choice (`decider_choice`) is never a label: an attempt with one among its tested units is refused, and the
    unit is never silently left out, because leaving it out would select the records.
  - `no_news`: no outcome was recorded by the horizon, and the pre-registration declares a **no-news rule**: such a
    unit takes the rule's label (for example, payments: no chargeback by the horizon counts as good). The rule applies
    only to a unit (under `exploration`, an executed unit) whose executed action is one of the rule's pre-registered
    `observable_options` (the options whose execution leaves the adverse outcome observable: no chargeback is news
    only after an approval; under `ground_truth`, the record's action, or its top option when it records none), and
    whose outcome feed's completeness watermark covers its horizon; a feed outage voids
    no-news for the units it spans, and they resolve `missing_as_error`.
  - `missing_as_error`: no outcome was recorded by the horizon, and no no-news rule applies. The unit counts as an
    **error**, whatever the model answered.
  - `not_executed`: under `exploration`, the unit was not executed (above). An **error**.

  An outcome received after the horizon is ignored, and an adjudication after the adjudication period, so a label
  never depends on when it was looked at or on when the issuer chose to issue. A `no_news`,
  `missing_as_error` or `not_executed` unit's basis is the counting basis's own kind: `ground_truth` under
  `ground_truth` (the declared no-news rule is then part of the domain's ground truth), `action_conditional` under
  `exploration` (no news is observed through the action taken).
- A tested unit is an **error** when its label is `missing_as_error` or `not_executed`, or its top option (from its
  scores) is not its label, or it is pre-known or erased (below).
- **Pre-known units.** A unit whose outcome could be known before the attempt is **pre-known**: its business event (or,
  under `decision_id` units and under `ground_truth`, its decision id) has a record or an outcome before `sealed_at`,
  or is in the exclusion ledger (the units used to fit the model or its calibration, to select a candidate or tune the
  threshold, and every earlier attempt's units). The ledger is keyed on the unit, never on decision ids alone, so a
  retry under a new decision id cannot evade it (a duplicate's unit counts for the unit it collapsed into). A record
  decided before `sealed_at` is not one of the attempt's records; it only marks its unit pre-known, and the unit's
  first time is its first record at or after `sealed_at`. An outcome of any of the unit's records received before
  `sealed_at` marks it the same way. A tested pre-known unit is an **error** in its class, never dropped;
  pre-known units are counted (§2.6) and the attempt is refused when they exceed the pre-registered limit. **(review)**
- **Erasure.** Erasure (a data subject's) never removes a unit from the count; it may itself depend on the outcome. A
  per-unit **tombstone** survives it: the unit, its draw, class, tested flag, resolution and error bit, and the
  record's `data_hash` row (§2.1), with no case bytes. The unit digest in it is keyed under the tenant's unit key
  (above), which is never disclosed, so once the business event id is erased everywhere the tombstone can be linked
  to the subject only by someone holding both that key and a surviving copy of the id. No key is destroyed on an
  erasure: the tombstone's unlinkability rests on this rule (no case bytes, a keyed digest), which is subject to
  counsel. A tested unit erased after it matured (§1.6) keeps its resolution. One erased before it matured is an **error**, resolved `missing_as_error`
  (its label is not relied on); one whose case was erased before it could be re-scored is **unclassifiable**, and
  charged the same way. Erased units charged so are counted (§2.6), and the attempt is refused
  when they exceed the pre-registered limit. **(review)**
- **Inputs that refuse the attempt.** Every record of a unit is of one case (the unit's first record's case digest);
  a sealed record of another case, a later record whose unit reference names no record supplied (a unit whose first
  record predates `sealed_at` is pre-known instead), a record with no unit
  digest under `business_event_id` units, a record that must be re-scored with no re-score supplied, a re-score not
  bound to the sealed case and release, a fidelity sample with a bit difference, a repeated record or other than the pre-registered size, an
  eligibility rule the issuer does not implement, an unknown status, a record or answered draw while the domain was
  paused, a draw record whose unit the draw does not select, and an outcome label that is not one of `options` each refuse the attempt rather
  than drop a record. **(review)**

### 1.2 The assumption

For each class, in **unit order** (by the unit's first time, then by the unit, bytewise), the tested units form a
sequence x₁, x₂, … with xᵢ = 1 for an error and 0 otherwise. Let pᵢ be the **conditional error probability** of the
class's i-th tested unit, P(xᵢ = 1 | 𝓕ᵢ), where 𝓕ᵢ is the **joint past**: everything determined before the unit's
first time — every earlier unit of every class, their records, whatever outcomes of them had arrived by then, and
whatever the operator knew — together with the eventual errors x₁, …, xᵢ₋₁ of the class's earlier tested units (they
are fixed by then even when not yet received, so the earlier factors of the product below are determined by 𝓕ᵢ). Pausing, resuming, abandoning, the cutoff and the stop may depend on that past, and on
nothing later. The **estimand** is the class's average conditional error probability up to the stop, p̄ₙ =
(1/n) Σᵢ≤ₙ pᵢ: an average over the attempt's own units, itself a random quantity, not a population rate.

The statement assumes the units are tested in unit order, as a complete prefix of the window, and that a unit's
inclusion does not depend on its own outcome: §1.1's horizon and resolution rules are what make that so, since every
selected unit is resolved at its horizon whether or not its outcome arrived early, and a non-executed, unsealed, lost,
contested, pre-known or erased unit is counted, not dropped. It assumes the draw was not known to anyone who chose
which cases to submit (§1.7), and that unit ids are assigned by a process that does not depend on the model's answer
(resubmitting a case is handled by §1.1's one-case rule, not by this assumption). It assumes nothing about the units
being exchangeable with any earlier data. It does not hold for cases unlike the attempt's (another time, population,
product or configuration), and it covers un-paused time only.

### 1.3 The confidence sequence (normative)

For a class with `n` tested units of which `e` are errors, and the class's level `δ_c` (§1.5), the **test
supermartingale** for the null hypothesis "the class's average conditional error probability p̄ₙ (§1.2) is at least
`alpha`" is the uniform mixture over the grid qⱼ = `alpha` · j / 20, j = 1, …, 19, of the likelihood ratios of Bernoulli(qⱼ)
against Bernoulli(`alpha`):

```
E_n = (1/19) · Σ_{j=1..19} (j/20)^e · ((1 − alpha·j/20) / (1 − alpha))^(n − e)
```

- **Why it is valid.** For each j, the one-step factor (qⱼ/`alpha`)^x · ((1 − qⱼ)/(1 − `alpha`))^(1−x) has
  conditional mean 1 + (p − `alpha`)·(qⱼ − `alpha`)/(`alpha`·(1 − `alpha`)) at a conditional error probability p,
  which is at most 1 whenever p ≥ `alpha`, because qⱼ < `alpha`. Each term, so the mixture, is a nonnegative
  supermartingale with initial value 1 when every pᵢ ≥ `alpha`. Equivalently, each term is the wealth of a fixed bet,
  Πᵢ (1 + λⱼ (xᵢ − `alpha`)) with λⱼ = (qⱼ − `alpha`)/(`alpha`(1 − `alpha`)) < 0. For the average null, each term
  factors as a nonnegative martingale, Πᵢ (1 + λⱼ (xᵢ − `alpha`)) / (1 + λⱼ (pᵢ − `alpha`)), times
  Πᵢ (1 + λⱼ (pᵢ − `alpha`)) ≤ exp(λⱼ Σᵢ (pᵢ − `alpha`)), which is at most 1 whenever p̄ₙ ≥ `alpha`. By Ville's
  inequality applied to the martingale, P(∃ n: E_n ≥ 1/δ_c and p̄ₙ ≥ `alpha`) ≤ δ_c, at any stopping time, however
  chosen, with pᵢ conditioned on the joint past (§1.2).
- **It depends only on (n, e)**, not on the order of the errors, so a verifier recomputes it from the counts in the
  certificate.
- **The class crosses** when E_n ≥ 1/δ_c, that is, when Σⱼ (j/20)^e · ((1 − alpha·j/20)/(1 − alpha))^(n − e) ≥
  19/δ_c, computed by the recipe below. The certificate states the counts at the **stop** (§1.6); every class is
  evaluated there.

**The recipe.** Every operation is an IEEE-754 binary64 operation, rounded to nearest, even on ties: +, −, ×, ÷ only,
no fused multiply–add, in exactly this order. Every implementation then computes the same bits. A **scaled value** is a
pair (m, k) standing for m · 2^k, with 1 ≤ m < 2^64 and k a multiple of 64; *normalise*(m, k) multiplies m by 2^−64 and
adds 64 to k while m ≥ 2^64, then multiplies m by 2^64 and subtracts 64 from k while m < 1. Both scalings are exact.

1. *pow*(b, x), for b > 0 and a whole x ≥ 0: r = (1, 0); s = *normalise*(b, 0); for each bit of x from the lowest: if
   the bit is 1, r = *normalise*(r.m × s.m, r.k + s.k); then, if a higher bit remains, s = *normalise*(s.m × s.m,
   s.k + s.k). The result is r.
2. For j = 1, …, 19 in order: rⱼ = j ÷ 20; aⱼ = (`alpha` × j) ÷ 20; bⱼ = (1 − aⱼ) ÷ (1 − `alpha`); termⱼ =
   *normalise*(P.m × Q.m, P.k + Q.k) with P = *pow*(rⱼ, e) and Q = *pow*(bⱼ, n − e).
3. K = the largest termⱼ.k. For j = 1, …, 19 in order, mⱼ' = termⱼ.m multiplied by 2^−64 (K − termⱼ.k)/64 times;
   S = ((m₁' + m₂') + m₃') + … + m₁₉'. The sum is *normalise*(S, K). (Since 1 ≤ m < 2^64, mⱼ' is exactly 0 after at
   most 18 multiplications and stays 0, so an implementation may stop multiplying once it is 0; the bits are the same.)
4. The target is *normalise*(19 ÷ δ_c, 0). The class crosses when the sum's k is greater than the target's k, or the
   two k are equal and the sum's m is at least the target's m.

The rounding in the recipe moves the computed E_n by a relative amount below 10⁻⁶ for every n ≤ 10⁹ (measured
against exact arithmetic: at most 2 · 10⁻⁷); it is immaterial to the statement, and the recipe's verdict is the
definition of crossing. The recipe assumes IEEE-754 default gradual underflow (no flush-to-zero).

The construction is the method of mixtures for a test supermartingale (Ville, 1939; Wald, 1945; Robbins, 1970, *Ann.
Math. Statist.* 41(5)), as a time-uniform confidence sequence (Howard, Ramdas, McAuliffe & Sekhon, 2021, *Ann. Statist.*
49(2)); a composite null by betting (Waudby-Smith & Ramdas, 2024, *J. R. Stat. Soc. B* 86(1); Ramdas, Grünwald, Vovk &
Shafer, 2023, *Statist. Sci.* 38(4)). The grid is a frozen part of the definition: twenty steps, nineteen points.

**The tail monitor (normative).** The same construction, mirrored, tests the opposite null, "the average conditional
error probability is at most `alpha`", over the tail's resolved units (§1.6): with n′ resolved units and e′ errors,

```
M = (1/19) · Σ_{j=1..19} (q′ⱼ/alpha)^e′ · ((1 − q′ⱼ)/(1 − alpha))^(n′ − e′),   q′ⱼ = alpha + (1 − alpha)·j/20
```

Here λ′ⱼ = (q′ⱼ − `alpha`)/(`alpha`(1 − `alpha`)) > 0, so each one-step factor has conditional mean at most 1 when
pᵢ ≤ `alpha`, and the average-null argument above applies with the inequality reversed. The monitor **trips** when M ≥
1/`tail_level`. It is computed by the recipe above with step 2 replaced by rⱼ = (`alpha` + ((1 − `alpha`) × j) ÷ 20)
÷ `alpha`, bⱼ = (20 − j) ÷ 20, termⱼ = *normalise*(P.m × Q.m, P.k + Q.k) with P = *pow*(rⱼ, e′) and Q = *pow*(bⱼ,
n′ − e′), and step 4's target *normalise*(19 ÷ `tail_level`, 0). The grid's nearest alternative is q′₁ = `alpha` +
(1 − `alpha`)/20, about twice `alpha` for small `alpha`, so the monitor is built to catch a tail well above `alpha`;
a tail error rate a little above `alpha` rarely trips it, and is the post-certification monitor's to catch (§4). The
rounding bound below is measured for n′ ≤ 10⁹; for a larger n′ the recipe still fixes the verdict bit for bit, but
its distance from exact arithmetic is not bounded.

### 1.4 The statement

With the classes, levels and assumption of §1.2 and §1.5: for each class, the probability that the class crossed
while its average conditional error probability over its tested units up to the stop (p̄ₙ, §1.2) was at least
`alpha` is at most `δ_c`; and the probability that the certificate was issued — every class crossed — while some
class's average was at least `alpha` is at most `delta` (a union bound over the classes). In plain words: for each listed
class, the test found the average error probability of the attempt's tested units in the eligible region the model
would automate to be below `alpha`, with a chance of at most `δ_c` that it says so when that average was `alpha` or
more, by a test that stays valid however long the attempt ran and whenever it stopped. The average is over the
attempt's own units, in un-paused time; it is not a rate for any later case.

The statement is about a **historical** quantity: the attempt's own units, decided in `window` under the
pre-registration. It is not a prediction for later cases; the post-certification monitor watches those.

| `method` | `risk` | Statement |
|---|---|---|
| `confidence_sequence` | `automated_error` | §1.4, per class, over the tested units of the automated region. |

`automated_error` is a new `risk`. It is not v1's `selective_error` (the error among the answered cases, over a
calibration split) and not v1.3's automated share, which v1.3 §1.6 says carries no bound.

**Trust.** Under `exploration`, the assignment is **reproducible**: committed before any outcome, recomputable by a
record holder after the reveal (§1.7), and reconciled at issuance against the decision service's draw records and the
sealing system's records (§1.6). The claim assumes a **trusted decision service** (it holds the exploration key and
computes the draw) and a **trusted sealing system** (it seals every record and enforces the draw). It does not resist
a malicious decision service, sealing system or operator; that would need independent entropy and witnessing.

### 1.5 Classes and the delta split

`classes.by` sets a record's class. One dimension only:

- `none`: one class, every record. `classes.values` is empty and the class's `value` is null.
- `option`: the record's top option. `classes.values` is `automate_options`, in its order: a class for every option
  that may be automated.
- `segment`: the string value of the declared segment field (`classes.field`), as v1 §1.3 reads a segment. `classes.
  values` lists the classes, sorted bytewise, distinct and non-empty. A record whose value is not listed has no class:
  it is not tested, and is never automated under the certificate (§4).

There is no implicit remainder class: a class is tested only when it is listed. `K` is the number of pre-registered
classes (1 for `none`), whether or not a class has tested units; a listed class with no tested units has E = 1
and never crosses, so it blocks the certificate. An unclassifiable unit (§1.1) is tested in every class, as an error.

**The delta split.** `δ_c` = `delta` ÷ `K`, one IEEE-754 division, the same for every class. A certificate exists only
when every class crossed (an intersection). For a fixed set of classes at or above `alpha`, the chance that a
certificate is issued anyway is at most the largest class level, so testing every class at `delta` would already bound
it by `delta`; the split does not buy the certificate-level statement. It is what keeps **one class's statement at
`δ_c` when it is read alone** (a per-class view, a later per-class hold), and it keeps the certificate-level bound at
`delta` when which classes are bad depends on the data (a union bound over the classes). It costs ln K in the evidence
each class needs.

`delta` is the attempt's share of the domain's budget, allocated by the control plane at READY; the budget across
attempts is the control plane's account, not a certificate field. The account is a union bound and is never refunded
(a refund would make the spend depend on outcomes): it is keyed by (tenant, environment, domain), and a renamed or
split domain inherits its spend; an attempt's `delta` is a maximum per READY, a challenger's READY spends too, and the
bound holds per rolling year, so the total grows with the years. An attempt's `delta` stays spent whether or not it is
issued.

### 1.6 Attempt close, the tail and reconciliation

**Four events close an attempt** (review):

1. **The stop (mature-prefix crossing).** The issuer evaluates the classes over the tested units in unit order, using
   only **mature** units: a unit is mature once its first time + `W` + the label horizon + the adjudication period has
   passed (under `ground_truth`, without `W`). The stop is the first mature tested unit at which every class has
   crossed, once the window spans `min_weekly_cycles` weeks and within `max_window_days`. It is a stopping time in unit order, so
   Ville's inequality holds. `window.end` is the stopping unit's first time, and `record_range.last` is its first
   record (for an unsealed stopping unit, the latest decided record by `decided_at`, then bytewise). A verifier checks that the counts stated cross; it cannot check that the stop was the first crossing, which
   rests on the issuer and the counting vectors (§2.7).
2. **Enrollment close.** The control plane publishes a decisions revision without the exploration block; the decision
   service draws no more.
3. **Issuance.** The certificate's counts end at the stop. The **tail** (the records, decided before enrollment
   close, of the units whose first time is after the stop) is reconciled and reported by count and status, never
   dropped selectively: it lies after a stop that earlier units fixed. Its errors do not change the counts, but they
   are acted on before the certificate takes force: at issuance the **tail monitor** (§1.3) runs over the tail's
   **resolved** units (the units the attempt would have tested — selected and in the automated region, every automated
   record under `ground_truth` — that are mature at the cutoff, resolved by §1.1's rules, each unclassifiable unit
   once), and **a tripped monitor refuses issuance**. The certificate states the tail's resolved units and errors, so a
   holder recomputes the monitor. `delta` is not reclaimed.
4. **Reveal.** The decision service reveals the exploration salt only after a close barrier: enrollment close is
   applied by every decision service replica of the attempt, no answer issued before the close can still be sealed,
   and the resolution window of every unit still unresolved at enrollment close has passed. A unit open across the stop
   or enrollment close keeps its draw until its window ends.

An attempt that does not cross within its pre-registered maximum window (`max_window_days`) closes unissued, as does
an abandoned one; either way its `delta` stays spent. Abandonment may depend on the joint past (§1.2) and on nothing
later.

**Reconciliation.** Before issuing, the issuer reconciles the complete attempt range (through enrollment close):

- **draws**: every selected draw the decision service answered in the attempt (its draw records, each with its unit,
  time, case digest and score), against the sealed records. `answered` = `sealed` + `unsealed`; an answered draw that
  was never sealed is reported by count, and, when its unit has no sealed record, it is an unsealed draw, tested as
  §1.1 says. A gap in a replica's draw-record batches means some draws may be unrecorded; the issuer reconciles the
  gap against the sealed records, each unreconciled **lost draw** is charged as §1.1 says, and the attempt is refused
  when they exceed the pre-registered limit. Since loss is charged, the limit only bounds the damage. **(review)**
- **units**: the authenticated record chain's boundaries and counts, including `explore_skipped`, `explore_refused` and
  `explore_prepared` records, so a record cannot be omitted without detection. `data_hash` hashes the supplied list
  only; omitted records are detectable against this independently established population, not by the hash.
- **attempt health**: the issuer writes an attempt-health artifact to the evidence pack (expected against observed
  allocation, a sample-ratio check over the slice; duplicate units; delivery losses; label coverage by arm, class and
  status), with pass and refuse thresholds pre-registered at READY. A failed check refuses the attempt. The
  certificate cites the artifact by digest.

**Pauses, outages and caps** (review):

- While a domain is **paused**, no draw is computed and no record enters the attempt: nothing is selected. A pause is
  an admission decision fixed before the records it affects exist, so it does not break validity (§1.2). It does
  select on time, and with it the estimand: an operator who pauses whenever early signals look bad measures the good
  hours. So the pre-registration fixes a **pause budget** (a number of pauses and their total duration, under an
  owner-set ceiling the control plane enforces), the attempt is refused when the pauses in its window exceed it (a
  pause counts when it overlaps the window, for the seconds inside it; paused time counts toward the window's span), the
  certificate states the paused count and seconds (§2.6), and the statement covers un-paused time only. Who may pause
  follows the lifecycle's capability matrix. The paused intervals themselves are in the evidence pack.
- A unit whose only records are `gate_unavailable` is unclassifiable (§1.1): its bucket is computable after the reveal,
  but it has no score.
- `daily_cap` exhaustion depends on the day's earlier traffic and arrival order, so it is not a pure function of the
  case and cannot be an eligibility rule. A selected unit whose first record is `cap_exhausted` (the interim answer
  executed) is a non-executed error. A history-dependent subset can have a much higher error than the measured
  population (v1.3 §1.6), so a consumer never applies such a cap to automation under a v1.6 certificate (§4).

### 1.7 The exploration draw, its commitment and its reveal

Under `exploration`, the decision service computes each unit's draw from a per-experiment **salt** it derives and never
stores. At READY it commits to the salt, and the commitment is sealed in the pre-registration; at attempt close, after
the barrier (§1.6), the salt is revealed and written into the certificate. With the salt, a record holder recomputes
every record's draw, as it recomputes `data_hash`.

- **Commitment**: `salt_commitment` = `sha256:` + hex SHA-256 of `"seam.gate.explore.v1"` ‖ `0x0A` ‖ *salt*, where
  *salt* is the 32 raw bytes whose lowercase hex is `salt`. A verifier checks it (§2.6).
- **The draw** (`bucket_version` `bp2`): *bucket* = the first eight bytes of HMAC-SHA-256(*salt*, `"bp2"` ‖ `0x0A` ‖
  `experiment_id` ‖ `0x0A` ‖ *unit*), read as an unsigned big-endian integer, modulo 10000, where *unit* is the UTF-8
  of the unit (§1.1: the lowercase hex unit digest, or the decision id). The unit is in the slice exactly when *bucket* <
  *r*, where *r* is the whole number of basis points, from 1 to 9999, with `exploration_rate` = *r* ÷ 10000 (§2.3).
  The comparison is between integers. It is never against a floating-point product such as `exploration_rate` × 10000,
  which exceeds *r* for some rates (*r* = 51, for one).
- `unit` is always `"decision"`: one business decision. The salt of a subject-keyed allocation is never revealed, so
  v1.6 does not certify one.
- Each attempt has a fresh `experiment_id`, so a fresh salt; an experiment id is never reopened or reused.

The salt is known to no tenant, agent or sealing system during the attempt, so no one choosing which cases to submit can
predict the draw (§1.2). Revealing it discloses the draw for the attempt's decision units; it does not make the evidence
anonymous, and the reveal and the joined evidence stay tenant- and auditor-scoped.

## 2. Fields

### 2.1 The v1.5 fields in a v1.6 certificate

Every v1.5 field is present. These have fixed values or a v1.6 meaning; a verifier checks each fixed value.

| Field | In v1.6 |
|---|---|
| `method` | `"confidence_sequence"`. |
| `risk` | `"automated_error"`. |
| `alpha` | The pre-registered `alpha`. |
| `delta` | The attempt's pre-registered `delta`, in (0, 1). Never null. |
| `abstain_below` | The pre-registered threshold, in [0, 1]. Not selected from the attempt's records. |
| `automate_options` | The pre-registered options that may be automated. |
| `calibration_map` | The map in force during the attempt, pre-registered through the config digest. A candidate map under evaluation is this map; it changes neither the basis nor the classes. |
| `n` | The decided records. |
| `n_cal` | Equal to `n`. |
| `n_temperature` | `0`: no record of the attempt fitted the map. |
| `split` | `{"method": "time", "seed": null}`: units are taken in unit order. |
| `coverage` | The share of the `n` decided records the model answers at `abstain_below` (descriptive). |
| `ucb` | `null`: the claim is per class (§1.4), in `sequential.results`. |
| `realized_band` | The two-sided Clopper–Pearson interval at `level` (v1 §1.2) of the error of all tested units together, from `sequential.record_range.tested` units with the errors of the classes summed and each unclassifiable unit and lost draw counted once. Descriptive only: a fixed-sample interval at a data-dependent stop is biased low and is **not valid as an interval after optional stopping**. |
| `automated` | `coverage`: the share of the `n` decided records that are automated (v1.3). `ucb` null, `realized_band` equal to the top-level `realized_band`, `loss_sum` and `realized_cost` null. |
| `confidence_histogram` | Over the `n` decided records, as v1.2 (or null, withheld). |
| `segments` | `[]`. Classes take the place of segments; a per-class threshold is not in v1.6. |
| `cost`, `pvalue`, `loss_sum`, `realized_cost` | `null`. |
| `window` | Not null: `start` is the earliest first time of the units in the window; `end` is the stopping unit's first time (§1.6). |
| `fitted_at` | When the certificate was computed; not before `record_range.cutoff`. |
| `expires_at` | `record_range.cutoff` + the pre-registered `ttl_days` days, exactly. (v1's rule from `window.end` would expire a certificate before it is issued, once the label horizon is longer than the TTL.) Expiry is an upper limit only: the certificate is in force only while the post-certification monitor has not tripped (§4). |
| `audit` | `n` is the tested units. Under `basis` `exploration`: `{"mode": "sample", "rate": exploration_rate, "propensity_logged": true}`. Under `ground_truth`: `{"mode": "full-label", "rate": 1, "propensity_logged": false}`. |
| `data_hash` | `sha256:` of the JCS bytes of a list with one entry per **decided** record, sorted bytewise by record reference: `[record, raw_scores \| null, decided_at, class \| null, tested, exploration, label_index \| null, basis \| null, resolution \| null, status, rescored, unit \| null, erased]`. `raw_scores` are the scores in the record's answer, or, on a unit's first record, its re-score when the unit was re-scored; `class` is the unit's class (null for `none`, and for an unclassifiable unit). `tested` is true on the record that carries its unit's test (the unit's first record) and `exploration` true on every record of a selected unit; both are booleans, as is `rescored`. `label_index`, `basis` and `resolution` are non-null exactly on records with `tested` true, except that `label_index` is null for `missing_as_error` and `not_executed`. `status` is the record's sealed status. `unit` is the unit (§1.1) under `exploration`, null under `ground_truth`. A thirteenth entry, `erased`, is true when the record was erased at or before `record_range.cutoff`. `rescored` is true only on the first record of a re-scored unit. Each row holds no case bytes and is the record's part of its tombstone (§1.1): after an erasure, the row survives and `data_hash` stays recomputable from the rows, but no longer from the raw record. Only a holder of the rows can recompute it. Unsealed and lost draws have no row. |
| `tenant`, `signer`, `signer_key_id`, `signature` | As v1.5, with the v1.6 signed message (§3). |

### 2.2 `sequential`

Every field is required; nullable ones are marked. A **reference string** is 1 to 128 characters of `A-Z a-z 0-9 . _
: -` (v1.5's `tenant` form). A **record reference** is `<source>:sha256:<64 lowercase hex>`, where `<source>` is 1 to
32 characters of `a-z 0-9 -` starting with a letter (for example the decision service's audit-line reference,
`decision-api:sha256:<hex>`). The content digest is the authority; where the record is stored is not part of it. A
**digest** is `sha256:<64 lowercase hex>`. A **count** is an integer from 0 to 2⁵³ − 1. A **status count** is an object
of seven counts, one per status of §1.1: `{answered, score_unavailable, explore_skipped, cap_exhausted,
gate_unavailable, explore_refused, explore_prepared}`.

| Field | Type | Meaning |
|---|---|---|
| `flow` | reference string | The flow the attempt ran in. |
| `env` | reference string | The environment the attempt ran in (for example sandbox or live). A certificate for one environment is not one for another. |
| `attempt` | reference string | The attempt id. Each attempt has its own pre-registration and its own records. |
| `preregistration` | object | §2.3. |
| `record_range` | object | §2.4. |
| `labels` | object | §2.5. |
| `reconciliation` | object | §2.6. |
| `results` | array | One entry per pre-registered class, in `classes.values`' order (one entry for `none`): `{value, n, errors, delta, status, unsealed, rescored}`. `value` is the class (null for `none`); `n` the tested units of the class, unclassifiable units included, 0 to 10⁹; `errors` its errors, at most `n`; `delta` its level `δ_c` (§1.5); `status` a status count of its tested units that have a sealed record, by their first record's status; `unsealed` its tested units with no sealed record (unsealed draws of the class, and every charged lost draw), so that `status` sums to `n` − `unsealed`; `rescored` the tested units whose class was fixed by a re-score, at most `n`. |

### 2.3 `sequential.preregistration`

The sealed pre-registration is the control plane's document; the certificate cites it. Only a holder of the sealed
document can check the values below against `digest`; a certificate verifier checks them against the rest of the
certificate (§2.7). The values the v1.5 fields already carry (`alpha`, `delta`, `abstain_below`, `automate_options`,
the map) are the pre-registered ones by §2.1 and are not repeated here.

| Field | Type | Meaning |
|---|---|---|
| `digest` | digest | Of the sealed pre-registration, exactly the bytes the control plane sealed. |
| `config_digest` | digest | Of the configuration it freezes (the domain files, rules, required fields, model release, calibration artifact, eligibility parameters, pool manifest, cost matrix, attempt-health thresholds), as the pre-registration states it. |
| `sealed_at` | timestamp | When the pre-registration was sealed. |
| `classes` | object | `{by, field, values}` (§1.5). `field` is the segment field for `segment`, else null. |
| `basis` | `"exploration"` \| `"ground_truth"` | §1.1. |
| `exploration_rate` | number | The share of units drawn into the exploration slice. Under `exploration`, a whole number of basis points: `exploration_rate` = *r* ÷ 10000 (one IEEE-754 division) for a whole *r* from 1 to 9999. Under `ground_truth`, in [0, 1). |
| `exploration` | object \| null | §1.7: `{experiment_id, bucket_version, unit, unit_source, unit_key_id, salt_commitment, salt}`. Not null exactly under `exploration`. `experiment_id` a reference string; `bucket_version` `"bp2"`; `unit` `"decision"`; `unit_source` `"decision_id"` \| `"business_event_id"`; `unit_key_id` the key id of the tenant's unit key the unit digests are keyed under (§1.1), a reference string under `business_event_id` and null under `decision_id`; `salt_commitment` a digest; `salt` the revealed salt, 64 lowercase hex, or null (a certificate verifier refuses a null salt: an exploration certificate always carries the reveal). |
| `resolution_window_hours` | integer \| null | `W` (§1.1), 1 to 87600 hours and at most the label horizon; not null exactly under `exploration`. |
| `model_verification` | `"recompute"` \| `"receipt"` | Whether the pre-registered model release reproduces its scores (§1.1, re-scoring). |
| `eligibility` | array | The names of the eligibility restrictions (§1.1), reference strings, distinct and sorted bytewise; empty when there is none. |
| `limits` | object | `{unclassifiable, lost_draws, duplicates, pre_known, erased}`, counts over the units up to the stop (lost draws: over the attempt): the most unclassifiable units, unreconciled lost draws, duplicate units, tested pre-known units and charged erased units the attempt may have (§1.1, §1.6). |
| `fidelity_sample` | count | The scored records the issuer re-scores to check a `recompute` release (§1.1): at least 1 under `recompute`, 0 under `receipt`. |
| `interim_rule` | `"own_rule"` \| `"follow_model"` \| `"escalate"` \| `"refuse"` | The rule the attempt's ordinary records were decided under. Its parameters are in the configuration. |
| `label_horizon_days` | integer | 1 to 3650. |
| `adjudication_days` | integer | 0 to 365: the adjudication period after the horizon for a contested unit (§1.1); maturity includes it (§1.6). |
| `no_news_rule` | `{label, observable_options}` \| null | `label` is one of `options`: a unit with no outcome by its horizon takes it, as §1.1 allows, when its executed action is one of `observable_options` (non-empty, distinct, each one of `options`, sorted bytewise). Null: such a unit counts as an error. |
| `min_weekly_cycles` | integer | 1 to 520: `window` spans at least this many weeks. |
| `max_window_days` | integer | 7 to 3650, at least 7 · `min_weekly_cycles`: the window spans at most this many days; an attempt that has not crossed by then closes unissued (§1.6). |
| `pause_budget` | `{count, seconds}` | Counts: the most pauses, and their most total seconds, inside the window (§1.6). |
| `tail_level` | number | In (0, 1): the tail monitor's level (§1.3, §1.6). |
| `ttl_days` | integer | 1 to 3650 (§2.1, `expires_at`). |
| `stopping_rule` | `"every_class_crosses"` | The attempt stops at the first mature unit at which every class has crossed, once `min_weekly_cycles` allows (§1.6). Ville's inequality holds at any stopping time, so the stop does not change the statement. |

### 2.4 `sequential.record_range`

| Field | Type | Meaning |
|---|---|---|
| `cutoff` | timestamp | Outcomes, adjudications and confirmations were read up to this time; a unit that is not mature at it is resolved from what was read by then, and only mature units are counted. Every tested unit's horizon has passed: `window.end` + `W` (0 under `ground_truth`) + `label_horizon_days` days ≤ `cutoff`. Always a time, never a store revision. |
| `revision_from`, `revision_to` | count | The decisions document revisions the decided records were decided under, first and last; `revision_from` ≤ `revision_to`. |
| `first`, `last` | record reference | The first decided record and the stopping unit's first record (§1.6). The post-certification monitor continues from the record after `last`. |
| `decided` | count | The decided records: equal to `n`. |
| `tested` | count | The tested units, each unclassifiable unit and each lost draw counted once. |
| `outcome_source` | object \| null | Where the outcomes were read, for a holder of the store: `{table, snapshot_id}`, `table` 1 to 256 characters of `A-Z a-z 0-9 . _ : / -`, `snapshot_id` an opaque string of 1 to 19 decimal digits, optionally preceded by `-`. It is compared as a string; it is never read as a number and need not fit a 64-bit integer. It locates; it is not authoritative (the record references and `data_hash` are), and the store may expire or erase what it located, so the evidence pack keeps the extract. Null when not given. |

### 2.5 `sequential.labels`

Counts over the **tested units**. `basis` and `resolution` each sum to `record_range.tested`.

| Field | Type | Meaning |
|---|---|---|
| `basis` | `{ground_truth, action_conditional, decider_choice}` | How each tested unit's label was obtained. `decider_choice` is always 0 (§1.1). Under `basis` `ground_truth`, `action_conditional` is 0. A `no_news`, `missing_as_error` or `not_executed` unit counts under the counting basis's own kind (§1.1). |
| `resolution` | `{observed, no_news, missing_as_error, not_executed}` | How each was resolved at its horizon. `no_news` is 0 when `no_news_rule` is null; `not_executed` is 0 under `ground_truth`. |
| `contested` | count | Tested units whose label was contested (§1.1). |
| `adjudicated` | count | Of those, the ones adjudicated within the adjudication period; at most `contested`. The others resolved `missing_as_error`, so `contested` − `adjudicated` ≤ `missing_as_error`. |

### 2.6 `sequential.reconciliation`

| Field | Type | Meaning |
|---|---|---|
| `health_digest` | digest | Of the attempt-health artifact in the evidence pack (§1.6). |
| `draws` | `{answered, sealed, unsealed, lost}` | Counts over the attempt range (§1.6): selected draws the decision service answered, those sealed, those never sealed (`answered` = `sealed` + `unsealed`), and unreconciled lost draws (at most `limits.lost_draws`). All 0 under `ground_truth`. |
| `unclassifiable` | count | Unclassifiable tested units (§1.1), lost draws not included, at most `limits.unclassifiable`. |
| `duplicates` | count | Duplicate units collapsed into an earlier unit of the same case (§1.1), at most `limits.duplicates`. |
| `pre_known` | count | Tested pre-known units (§1.1), at most `limits.pre_known`. |
| `erased` | count | Tested units charged for an erasure (§1.1), at most `limits.erased`. |
| `rescored_untested` | count | Selected units whose re-score put them outside the automated region (§1.1); 0 under `receipt`. |
| `fidelity_checked` | count | Distinct scored records re-scored for the fidelity check (§1.1), all bit-identical: exactly `fidelity_sample` (so 0 under `receipt`), and at most `n`. |
| `pauses` | `{count, seconds}` | Pauses inside the window and their total seconds (§1.6), within `pause_budget`. |
| `tail` | `{decided, selected, status, resolved, errors}` | The tail (§1.6): the records, decided before enrollment close, of the units whose first time is after the stop; the selected units whose first time is in the tail; a status count of those of them with a sealed record, by their first record's status, at most `selected`; the tail's resolved units and their errors (§1.6), on which the tail monitor did not trip. `selected` is 0 under `ground_truth`. |

### 2.7 Checks beyond the schema

As v1.5 (§2: tenant and signer, and every v1.4 check, with the automated block as in §2.1), plus:

- §2.1's fixed values: `method`, `risk`, `n_cal` = `n`, `n_temperature` = 0, `split`, `ucb` null, `segments` empty,
  `cost`, `pvalue`, `loss_sum`, `realized_cost` null, `automated.ucb` null, `automated.realized_band` =
  `realized_band`, `automated.loss_sum` and `automated.realized_cost` null, `window` not null, `abstain_below` ≤ 1.
- `classes`: for `none`, `field` null and `values` empty; for `option`, `field` null and `values` equal to
  `automate_options`; for `segment`, `field` non-empty and `values` non-empty, distinct, non-empty strings, sorted
  bytewise.
- The pre-registration's ranges (§2.3); `no_news_rule.label` is one of `options`, and its `observable_options`
  non-empty, distinct, each one of `options` and sorted bytewise; `eligibility` distinct and sorted bytewise;
  `max_window_days` ≥ 7 · `min_weekly_cycles`; `fidelity_sample` ≥ 1 under `recompute` and 0 under `receipt`;
  `tail_level` in [10⁻¹², 1).
- **Exploration.** Under `exploration`: `exploration` not null; `exploration_rate` a whole number of basis points
  (§2.3); `resolution_window_hours` not null and at most 24 · `label_horizon_days`; `unit_key_id` null under
  `decision_id` units and a reference string under `business_event_id` units (§1.1); `salt` not null; and
  `salt_commitment` = `sha256:` + hex SHA-256(`"seam.gate.explore.v1"` ‖ `0x0A` ‖ *salt*) (§1.7). Under
  `ground_truth`: `exploration` and `resolution_window_hours` null.
- **Levels.** `alpha`, δ_c = `delta` ÷ `K` and `tail_level` are each at least 10⁻¹² (compared as binary64). Below that,
  19 ÷ δ_c, 19 ÷ `tail_level` or the tail's rⱼ can leave binary64's finite range, and the recipe (§1.3) is undefined.
  The check runs before the recipe.
- `results`: one entry per class, in order, each `value` the class's (null for `none`); 0 ≤ `errors` ≤ `n` ≤ 10⁹;
  each `delta` equal to `delta` ÷ `K` (one IEEE-754 division); each `status` summing to `n` − `unsealed`; each
  `unsealed` at least `draws.lost`; each `rescored` at most `n`, and 0 when `model_verification` is `receipt`; and
  **every class crosses** (§1.3).
- `reconciliation`: `unclassifiable`, `duplicates`, `pre_known` and `erased` each at most its limit; `unclassifiable`
  + `draws.lost` at most every class's `errors`; `pre_known` and `erased` at most `tested`; `draws.answered` =
  `draws.sealed` + `draws.unsealed`; `draws.lost` ≤ `limits.lost_draws`; `rescored_untested` and `fidelity_checked` 0
  under `receipt`; `fidelity_checked` = `fidelity_sample` and ≤ `n`; `pauses.count` and `pauses.seconds` within
  `pause_budget`, and `pauses.seconds` at most the window's length; `tail.status` summing to at most
  `tail.selected`; `tail.errors` ≤ `tail.resolved`; and the **tail monitor does not trip** on (`tail.resolved`,
  `tail.errors`) at `tail_level` (§1.3).
- `record_range`: `decided` = `n`; `tested` = `audit.n`; Σ `results[].n` = `tested` + (`K` − 1) · (`unclassifiable` +
  `draws.lost`); `revision_from` ≤ `revision_to`; `window.end` + `W` + `label_horizon_days` days + `adjudication_days`
  days ≤ `cutoff` ≤ `fitted_at`; `sealed_at` ≤ `window.start`; 7 · `min_weekly_cycles` days ≤ `window.end` −
  `window.start` ≤ `max_window_days` days.
- `labels`: `basis` and `resolution` each sum to `tested`; `decider_choice` = 0; `action_conditional` = 0 under
  `ground_truth`; `no_news` = 0 when `no_news_rule` is null; `adjudicated` ≤ `contested` ≤ `tested`, and `contested`
  − `adjudicated` ≤ `missing_as_error`.
- Under `ground_truth`: every `explore_refused` and `explore_prepared` status count is 0; `not_executed` = 0; every
  `draws` count, every `unsealed` and `tail.selected` are 0.
- `audit` as §2.1 for the basis.
- `expires_at` = `cutoff` + `ttl_days` days, exactly.
- **Dates.** `sealed_at`, `window.start`, `window.end`, `cutoff`, `fitted_at` and `expires_at` carry no leap second.
  A seconds field of `60` is refused, because v1.6's date arithmetic has no convention for one. Every sum in these
  checks is exact arithmetic on instants. A sum later than `9999-12-31T23:59:59Z` is not a representable time: a
  certificate whose check needs one is refused (it can't satisfy the check).
- A v1.6 certificate without `sequential` is refused; a v1 to v1.5 certificate with it is refused as having an
  unknown field.

**What a verifier cannot check.** A verifier checks that the counts stated cross and that they are consistent with each
other. It cannot check that the stop was the **first** crossing, that the counts are the records' counts, or that no
record was left out: those rest on the issuer, the reconciliation (§1.6) and the counting vectors (§7), and a record
holder checks them by recomputing `data_hash` and the counts.

## 3. Canonical form and signature

v1.5 §3 applies, with the v1.6 signed message. A v1.6 signature is Ed25519, verified strictly as in v1.2 §3, over the
**fixed-size** message:

```
"decision-cert/certificate.v1.6" || 0x0A || tenant || 0x0A || SHA-256(JCS(certificate without signature))
```

where SHA-256(…) is the 32 raw digest bytes. The message is at most 192 bytes, whatever the certificate's size.

- It is signed by **pure** Ed25519 (RFC 8032 Ed25519, not Ed25519ph): the whole message is passed to the key. A
  key-management service's pre-hash mode is a different algorithm and is never used in its place.
- **The context string** separates the versions, as in v1.5: a v1.6 signature never verifies as a v1.5 one, or the
  reverse, even under one key, and never as any earlier version's.
- **The tenant** appears in the prefix and inside the digested JCS, as in v1.5. The verifier builds the prefix from the
  tenant **it expects**, never from the certificate.
- The digest is computed by the verifier from the certificate it was given, so the signature covers every field, as
  in v1.5.
- `certificate_id` is unchanged (ERRATA, 2026-11-15): over the whole signed certificate.

**Why a fixed-size message.** v1.5 signs the whole tenant-prefixed document. A v1.6 certificate is several kilobytes,
and the lifecycle signs it with the tenant's own key held in a key-management service, whose raw-message signing has a
size limit (AWS KMS `Sign` with `MessageType: RAW` takes at most 4,096 bytes). A digest keeps the message small for
every certificate, under pure Ed25519.

**Supported signers.** A key-management service can sign a v1.6 certificate when it offers pure Ed25519 over a raw
message. Examples are AWS KMS (`ED25519_SHA_512` with `MessageType: RAW`) and Google Cloud KMS (`EC_SIGN_ED25519`).
Ed25519ph is a different signature that no v1.6 verifier accepts; AWS KMS offers it as `ED25519_PH_SHA_512`. A
service that offers no pure Ed25519 cannot sign v1.6.

**The signer.** Both v1.5 signer modes remain. The lifecycle signs with the tenant's own key held by the control
plane's hosted signing service (per-tenant KMS): such a certificate is `signer.mode` `hosted`; `signer.host` is the
signing service's own key id; `signer_key_id` is the id of the tenant's Ed25519 public key, computed as in v1 §2 from
the public key the KMS key exposes. The KMS key's resource name, its version and its rotation belong in the tenant's key
set ([K1](../docs/design/k1-key-revocation-rotation.md)), never in the certificate.

## 4. How a consumer uses it

A consumer verifies a v1.6 certificate **for an expected tenant, flow and environment**: `verify_sequential` in the
crate and the Python package, `verifySequentialDocument` in the WebAssembly build. `verify_for_tenant` refuses a v1.6
certificate, so a consumer that only upgrades the library never accepts one by accident. The expected flow and
environment are each 1 to 128 characters of `A-Z a-z 0-9 . _ : -`, as the expected tenant is (v1.5 §4). A verifier
refuses any other expected value before it reads the certificate. The verifier runs the schema,
§2.7, v1.5's checks 1 to 4 (with the v1.6 signed message), and then refuses the certificate when:

5. **Flow.** `sequential.flow` differs, byte for byte, from the expected flow.
6. **Environment.** `sequential.env` differs from the expected environment.

v1.5 §4 applies after these (the domain, decision, options, map, threshold, `cannot_tell_above` and expiry). In
addition, a consumer that automates under a v1.6 certificate:

- automates a case only when the model answers it at `abstain_below`, its top option is in `automate_options`, it
  meets every `eligibility` restriction **and its class is listed** in `sequential.preregistration.classes` (for
  `segment`, the case's segment value is one of `values`). A case of an unlisted class or an ineligible case is never
  automated under the certificate.
- never limits automation under the certificate by a rule that depends on earlier traffic (a daily cap). A volume
  limit thins units by a hash of the unit, independent of the case and of earlier traffic, so the automated set stays a
  random subset of the measured region.
- holds the certificate's `attempt`, `preregistration.digest` and `record_range` with each decision it makes under
  it, so the decision can be traced to the measurement.
- treats the certificate as in force only while the post-certification monitor, continuing from the record after
  `record_range.last`, has not tripped; `expires_at` is an upper limit only.
- refuses a certificate whose `preregistration.digest` is not the digest of the pre-registration it sealed, when it
  holds that pre-registration (the control plane does).

A record holder recomputes a record's draw with `explore_bucket(salt, experiment_id, unit)` (crate and package) and
checks it against the record's `exploration` flag in the `data_hash` rows.

## 5. What a certificate does not claim

v1.5 §5 applies in full. In addition:

- **Cases unlike the attempt's.** The statement covers the attempt's tested units under §1.2's assumption, a
  historical quantity. Later cases are watched by the post-certification monitor, a separate test, not by this
  certificate.
- **Untested regions.** Nothing about cases the model does not automate, ineligible cases, cases of an unlisted class
  or, under `exploration`, any claim beyond what the random slice measured.
- **A population rate.** The statement is about the average conditional error probability of the attempt's own tested
  units (§1.2), in un-paused time, not about a rate in any population.
- **Label quality.** An `action_conditional` or `no_news` label is the outcome observed through the action taken.
  The certificate states how many labels of each kind were used; it says nothing about how well they reflect the
  truth.
- **Completeness beyond reconciliation.** `data_hash` covers the records supplied. Completeness rests on the
  reconciliation against the sealed record chain and the decision service's draw records (§1.6), under the trust of
  §1.4: not on the certificate alone.
- **Resistance to a malicious decision service, sealing system or operator** (§1.4).
- **The pre-registration's content.** A certificate verifier checks the cited values against the certificate, not
  against the sealed document; only its holder can.
- **Expiry** is a prompt to re-measure, not a statement that the measured error held until then.

## 6. Size, binning and privacy of the histogram

v1.5 §6, unchanged.

## 7. Counting vectors

[`fixtures/v1.6-counting/`](../fixtures/v1.6-counting/) holds vectors of the counting rules of §1.1 and §1.6: each one
an attempt's records (status, unit, scores, execution confirmation, outcome) and the expected per-unit resolution and
counts, or the expected refusal. They come from the reference counter (`decision_cert.issue.sequential`) and are never
hand-edited. A second implementation of the counting rules, written from this text alone (`python/tests/
independent_counter.py`), reproduces every vector's expectation, and the stop vectors' crossing points are also
derived by hand in the generator. Every vector's draw is computed with §1.7's formula from its revealed salt, and
`explore_bucket` is checked against the bucket golden vectors the draw shares with the sealing system's experiments.

## Changes from v1.5

- The method `confidence_sequence` and the risk `automated_error`: an anytime-valid test supermartingale per class,
  the grid mixture of §1.3, with a normative recipe in IEEE-754 basic arithmetic.
- Classes `none`, `option`, `segment`, pre-registered, with `δ_c` = `delta` ÷ `K` (§1.5).
- The counting rules: units, the resolution window, `not_executed`, re-scoring, unclassifiable units, eligibility
  (§1.1); attempt close, the tail and reconciliation (§1.6); the exploration draw's commitment and reveal (§1.7).
- The `sequential` block: `flow`, `env`, `attempt`, the pre-registration citation, the record range, the label
  counts, the reconciliation and the per-class results (§2.2 to §2.6).
- Fixed values and v1.6 meanings for the v1.5 fields, `expires_at` from the outcome cutoff, and `data_hash` rows over
  every decided record (§2.1).
- The fixed-size signed message under pure Ed25519 (§3); the per-tenant hosted key's place (§3).
- `verify_sequential` with checks 5 and 6; `verify_for_tenant` refuses v1.6 (§4); `explore_bucket` (§4).
- The statistics review (2026-11-30): the null and estimand restated as an average over the joint past (§1.2 to
  §1.4); the label-resolution contract with receipt time, settled labels and adjudication; observable options for
  no-news; pre-known units; the one-case rule; unsealed and lost draws charged; bound re-scores and the fidelity
  check; erasure tombstones; the tail monitor; the pause budget and maximum window (§1.1, §1.3, §1.6, §2).
- `spec` is `decision-certificate.v1.6`.
- Transparency-log inclusion (`decision-cert-inclusion.v1`) is unchanged: its leaves cover v1 to v1.5, and a v1.6
  certificate is not a leaf of that sidecar. Logging v1.6 certificates is a later sidecar version.

## Owner review

The owner accepted these choices on 2026-11-29; each has a recorded reason in [`DECISIONS.md`](../DECISIONS.md).

1. **Classes** are `none`, `option` (the model's top option) or `segment`, not the true label: over the automated
   region a label class is degenerate (with `automate_options` a subset, every automated record of the other label is
   an error). Label-conditional bounds would be a later `spec`.
2. **Counting basis**: `exploration` or `ground_truth`. Counting the `follow_model` region's records is not in v1.6:
   its caps and the agent's choices select the records. Daily caps count as non-executed draws (§1.6).
3. **Delta split**: `delta` ÷ `K`, kept on the statistics review (2026-11-30) so each class's statement holds at
   `δ_c` when read alone (§1.5).
4. **Expiry** from the outcome cutoff plus a pre-registered TTL.
5. **The signed message** is the fixed-size digest form of §3, under pure Ed25519.
6. On the statistics review (2026-11-30): a tripped tail monitor refuses issuance; a non-personal per-unit tombstone
   survives erasure (subject to counsel); duplicate cases collapse to the earliest unit, with a refusal limit; the
   pause budget is pre-registered per attempt under an owner-set ceiling.
7. The business-event unit digest is keyed under a per-tenant unit key named by `exploration.unit_key_id` (owner,
   2026-11-30), not under a per-subject key: no key is destroyed on erasure.

Before the freeze:

- the independent statistics review of the rules marked **(review)** in §1.1 and §1.6 — done, folded into this text
  (2026-11-30);
- the signing check of §3 with real AWS and Google Cloud KMS signatures through the three verifiers;
- the owner's approval of the format.
