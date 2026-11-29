# Decision certificate, v1.6

Status: **frozen on the owner's approval** of this format (proposed 2026-11-29; until then the text is under review and
nothing issues v1.6). v1.6 is [`decision-certificate.v1.5`](decision-certificate.v1.5.md) with one new measurement: a
**sequential, anytime-valid** one. The error of the cases a model would automate is measured record by record, over
the records of a pre-registered attempt, by a confidence sequence per class. The certificate cites the sealed
pre-registration and the record range it was computed over (§1, §2). Corrections go in [`ERRATA.md`](ERRATA.md). The
v1.5 spec text applies to a v1.6 certificate except where this document says otherwise. v1 to v1.5 certificates,
fixtures and verdicts do not change.

**Versions.** Verifiers accept `decision-certificate.v1`, `v1.1`, `v1.2`, `v1.3`, `v1.4`, `v1.5` and `v1.6`, each
against its own schema. A v1.6 certificate has the v1.5 fields, some of them with fixed values (§2.1), and one more,
`sequential` (§2.2). `sequential` is required in a v1.6 certificate and is an unknown field in an earlier one. Its
`method` is always `confidence_sequence` and its `risk` always `automated_error`; a fixed-sample certificate (`ltt`,
`crc`) stays v1.5. No reference issuer writes v1.6 from records yet; the conformance fixtures are signed by the
reference signing code.

**A v1.5 verifier given a v1.6 certificate** refuses it: its `spec` is not one it knows (decision-cert 0.9.x and
earlier say "spec is not decision-certificate.v1, …"). It never accepts one. A v1.6 verifier verifies a v1.6
certificate only when the consumer asks for it, with the flow and environment it expects (§4).

A decision certificate is a signed record of **a measured process**. A v1.6 certificate states what was measured, on
which records and how, under which pre-registration. It never guarantees an outcome: the statement (§1.4) holds only
under its assumption, and says nothing about any single decision or any future record.

Machine-readable schema: [`decision-certificate.v1.6.schema.json`](decision-certificate.v1.6.schema.json).
Conformance fixtures: [`fixtures/v1.6/`](../fixtures/v1.6/).

## 1. What is measured

### 1.1 The setting

A tenant runs a decision in one flow and one environment. Before any outcome of the attempt is seen, the tenant seals a
**pre-registration** (the lifecycle's READY). It fixes the model and its configuration (through a config digest), the
threshold `abstain_below`, the options that may be automated (`automate_options`), `alpha`, the attempt's `delta`, the
classes, the counting basis, the label horizon, the no-news rule, the minimum number of weekly cycles and the TTL.
None of these is chosen from the attempt's outcomes. Records are then decided under the pre-registration, each one
scored by the model, and each one's outcome is resolved at the label horizon.

The terms below are normative.

- A **record** is one decision in the attempt's flow and environment, with a typed record reference (§2.2), a
  decision time (`decided_at`, normalised as in v1 §1.1) and the model's raw scores. Its **confidence** and **top
  option** are as in v1 §1 and v1.3 §1.6, under the certificate's `calibration_map` and `rule`.
- The **decided** records are every record decided in `window` (§2.1), from `window.start` to `window.end`
  inclusive, with no gap. `window.start` is not before the pre-registration was sealed (`sealed_at`), so no record is
  shared with an earlier attempt.
- A record is **automated** when the model answers it (confidence ≥ `abstain_below`, v1 §1) and its top option is in
  `automate_options`. This is the region that the lifecycle automates once the certificate is in force.
- A record's **class** is set by the pre-registered `classes.by` (§1.5).
- A record's **label** is resolved at the label horizon, `decided_at` + `label_horizon_days` days:
  - `observed`: its outcome was recorded by the horizon. Its **basis** says how the label was obtained: `ground_truth`
    (the domain's declared ground truth, independent of the action taken), or `action_conditional` (an outcome that
    was observed because of the action taken, such as a chargeback after an approval). A label that is the decider's
    own choice (`decider_choice`) is never a label: an attempt with one among its tested records is refused, and the
    record is never silently left out, because leaving it out would select the records.
  - `no_news`: no outcome was recorded by the horizon, and the pre-registration declares a **no-news rule**: such a
    record takes the rule's label (for example, payments: no chargeback by the horizon counts as good).
  - `missing_as_error`: no outcome was recorded by the horizon, and no no-news rule is declared. The record counts as
    an **error**, whatever the model answered.

  An outcome recorded after the horizon is ignored, so a record's label never depends on when it was looked at. A
  `no_news` or `missing_as_error` record's basis is the counting basis's own kind (below): `ground_truth` under
  `ground_truth` (the declared no-news rule is then part of the domain's ground truth), `action_conditional` under
  `exploration` (no news is observed through the action taken).
- The **counting basis** (`basis`) is pre-registered and decides which automated records are tested:
  - `exploration`: the records of the exploration slice, drawn at random at the pre-registered `exploration_rate` by
    the decision service, on which the action sealed was the model's own option. On these records the outcome of the
    model's option is observed, so an `action_conditional` label is a label of the model's answer. Records outside
    the slice are not tested, because the outcome of an option that was not taken is not observed.
  - `ground_truth`: every automated record, each with a `ground_truth` label (or `no_news` / `missing_as_error` at
    the horizon).

  An automated record of a listed class that the basis selects is **tested**. Records the model does not automate,
  records outside the listed classes and, under `exploration`, records outside the slice are decided but not tested.
- A tested record is an **error** when its label is `missing_as_error`, or its top option is not its label.

### 1.2 The assumption

For each class, in decision-time order (by `decided_at`, then by record reference, bytewise), the tested records form a
sequence x₁, x₂, … with xᵢ = 1 for an error and 0 otherwise. The statement (§1.4) is about the **conditional error
probability** of each tested record given the records before it, P(xᵢ = 1 | x₁, …, xᵢ₋₁). It assumes the records are
tested in decision-time order, as a complete prefix of the window, and that a record's inclusion does not depend on its
own outcome: §1.1's horizon rule is what makes that so, since every decided record is resolved at its horizon whether
or not its outcome arrived early. It assumes nothing about the records being exchangeable with any earlier data. It
does not hold for records unlike the attempt's (another time, population, product or configuration).

### 1.3 The confidence sequence (normative)

For a class with `n` tested records of which `e` are errors, and the class's level `δ_c` (§1.5), the **test
supermartingale** for the null hypothesis "every tested record's conditional error probability is at least `alpha`"
is the uniform mixture over the grid qⱼ = `alpha` · j / 20, j = 1, …, 19, of the likelihood ratios of Bernoulli(qⱼ)
against Bernoulli(`alpha`):

```
E_n = (1/19) · Σ_{j=1..19} (j/20)^e · ((1 − alpha·j/20) / (1 − alpha))^(n − e)
```

- **Why it is valid.** For each j, the one-step factor (qⱼ/`alpha`)^x · ((1 − qⱼ)/(1 − `alpha`))^(1−x) has
  conditional mean 1 + (p − `alpha`)·(qⱼ − `alpha`)/(`alpha`·(1 − `alpha`)) at a conditional error probability p,
  which is at most 1 whenever p ≥ `alpha`, because qⱼ < `alpha`. Each term, so the mixture, is a nonnegative
  supermartingale with initial value 1 under the whole composite null. Equivalently, each term is the wealth of a
  fixed bet against the null, Πᵢ (1 + λⱼ (xᵢ − `alpha`)) with λⱼ = (qⱼ − `alpha`)/(`alpha`(1 − `alpha`)) < 0. By
  Ville's inequality, under the null P(∃ n: E_n ≥ 1/δ_c) ≤ δ_c, at any stopping time, however chosen.
- **It depends only on (n, e)**, not on the order of the errors, so a verifier recomputes it from the counts in the
  certificate.
- **The class crosses** when E_n ≥ 1/δ_c, that is, when Σⱼ (j/20)^e · ((1 − alpha·j/20)/(1 − alpha))^(n − e) ≥
  19/δ_c, computed by the recipe below. The certificate states the counts at the **stop**, the last tested record of
  the attempt (`record_range.last`); every class is evaluated there.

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

The rounding in the recipe moves the computed E_n by a relative amount far below 10⁻⁶ for every n ≤ 10⁹; it is
immaterial to the statement, and the recipe's verdict is the definition of crossing.

The construction is the method of mixtures for a test supermartingale (Ville, 1939; Wald, 1945; Robbins, 1970, *Ann.
Math. Statist.* 41(5)), as a time-uniform confidence sequence (Howard, Ramdas, McAuliffe & Sekhon, 2021, *Ann. Statist.*
49(2)); a composite null by betting (Waudby-Smith & Ramdas, 2024, *J. R. Stat. Soc. B* 86(1); Ramdas, Grünwald, Vovk &
Shafer, 2023, *Statist. Sci.* 38(4)). The grid is a frozen part of the definition: twenty steps, nineteen points.

### 1.4 The statement

With the classes, levels and assumption of §1.2 and §1.5: if, for some class, every tested record's conditional error
probability was at least `alpha`, the probability that this class crossed at the stop is at most `δ_c`; and the
probability that the certificate was issued — every class crossed — while any class's conditional error probability
was at least `alpha` throughout is at most `delta`. In plain words, for each listed class, the error of the records the
model would automate was measured as below `alpha`, at confidence `1 − δ_c`, by a test that stays valid however long
the attempt ran and whenever it stopped.

| `method` | `risk` | Statement |
|---|---|---|
| `confidence_sequence` | `automated_error` | §1.4, per class, over the tested records of the automated region. |

`automated_error` is a new `risk`. It is not v1's `selective_error` (the error among the answered cases, over a
calibration split) and not v1.3's automated share, which v1.3 §1.6 says carries no bound.

### 1.5 Classes and the delta split

`classes.by` sets a record's class. One dimension only:

- `none`: one class, every record. `classes.values` is empty and the class's `value` is null.
- `option`: the record's top option. `classes.values` is `automate_options`, in its order: a class for every option
  that may be automated.
- `segment`: the string value of the declared segment field (`classes.field`), as v1 §1.3 reads a segment. `classes.
  values` lists the classes, sorted bytewise, distinct and non-empty. A record whose value is not listed has no class:
  it is not tested, and is never automated under the certificate (§4).

There is no implicit remainder class: a class is tested only when it is listed. `K` is the number of pre-registered
classes (1 for `none`), whether or not a class has tested records; a listed class with no tested records has E = 1
and never crosses, so it blocks the certificate.

**The delta split.** `δ_c` = `delta` ÷ `K`, one IEEE-754 division, the same for every class. A certificate exists only
when every class crossed. Each class's own statement is valid at `delta`; the split buys the simultaneous statement
across classes, which keeps a class's bound valid when it is read alone (a per-class view, a later per-class hold). It
costs ln K in the evidence each class needs. `delta` is the attempt's share of the domain's budget, allocated by the
control plane at READY; the budget across attempts is the control plane's account, not a certificate field.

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
| `calibration_map` | The map in force during the attempt, pre-registered through the config digest. |
| `n` | The decided records. |
| `n_cal` | Equal to `n`. |
| `n_temperature` | `0`: no record of the attempt fitted the map. |
| `split` | `{"method": "time", "seed": null}`: records are taken in decision-time order. |
| `coverage` | The share of the `n` decided records the model answers at `abstain_below` (descriptive). |
| `ucb` | `null`: the claim is per class (§1.4), in `sequential.results`. |
| `realized_band` | The two-sided Clopper–Pearson interval at `level` (v1 §1.2) of the error of all tested records together, from `sequential.record_range.tested` records with the errors summed over the classes (descriptive). |
| `automated` | `coverage`: the share of the `n` decided records that are automated (v1.3). `ucb` null, `realized_band` equal to the top-level `realized_band`, `loss_sum` and `realized_cost` null. |
| `confidence_histogram` | Over the `n` decided records, as v1.2 (or null, withheld). |
| `segments` | `[]`. Classes take the place of segments; a per-class threshold is not in v1.6. |
| `cost`, `pvalue`, `loss_sum`, `realized_cost` | `null`. |
| `window` | Not null: `start` and `end` are the first and last `decided_at` of the decided records. |
| `fitted_at` | When the certificate was computed; not before `record_range.cutoff`. |
| `expires_at` | `record_range.cutoff` + the pre-registered `ttl_days` days, exactly. (v1's rule from `window.end` would expire a certificate before it is issued, once the label horizon is longer than the TTL.) |
| `audit` | `n` is the tested records. Under `basis` `exploration`: `{"mode": "sample", "rate": exploration_rate, "propensity_logged": true}`. Under `ground_truth`: `{"mode": "full-label", "rate": 1, "propensity_logged": false}`. |
| `data_hash` | `sha256:` of the JCS bytes of a list with one entry per **decided** record, sorted bytewise by record reference: `[record, raw_scores \| null, decided_at, class \| null, tested, exploration, label_index \| null, basis \| null, resolution \| null]`. `tested` and `exploration` are booleans. `label_index`, `basis` and `resolution` are non-null exactly for tested records, except that `label_index` is null for `missing_as_error`. Only a holder of the records can recompute it. |
| `tenant`, `signer`, `signer_key_id`, `signature` | As v1.5 (§3). |

### 2.2 `sequential`

Every field is required; nullable ones are marked. A **reference string** is 1 to 128 characters of `A-Z a-z 0-9 . _
: -` (v1.5's `tenant` form). A **record reference** is `<source>:sha256:<64 lowercase hex>`, where `<source>` is 1 to
32 characters of `a-z 0-9 -` starting with a letter (for example the decision service's audit-line reference,
`decision-api:sha256:<hex>`). A **digest** is `sha256:<64 lowercase hex>`.

| Field | Type | Meaning |
|---|---|---|
| `flow` | reference string | The flow the attempt ran in. |
| `env` | reference string | The environment the attempt ran in (for example sandbox or live). A certificate for one environment is not one for another. |
| `attempt` | reference string | The attempt id. Each attempt has its own pre-registration and its own records. |
| `preregistration` | object | §2.3. |
| `record_range` | object | §2.4. |
| `labels` | object | §2.5. |
| `results` | array | One entry per pre-registered class, in `classes.values`' order (one entry for `none`): `{value, n, errors, delta}`. `value` is the class (null for `none`); `n` the tested records of the class, 0 to 10⁹; `errors` its errors, at most `n`; `delta` its level `δ_c` (§1.5). |

### 2.3 `sequential.preregistration`

The sealed pre-registration is the control plane's document; the certificate cites it. Only a holder of the sealed
document can check the values below against `digest`; a certificate verifier checks them against the rest of the
certificate (§2.6). The values the v1.5 fields already carry (`alpha`, `delta`, `abstain_below`, `automate_options`,
the map) are the pre-registered ones by §2.1 and are not repeated here.

| Field | Type | Meaning |
|---|---|---|
| `digest` | digest | Of the sealed pre-registration, exactly the bytes the control plane sealed. |
| `config_digest` | digest | Of the configuration it freezes (the domain files, rules, required fields, model, pool manifest, cost matrix), as the pre-registration states it. |
| `sealed_at` | timestamp | When the pre-registration was sealed. |
| `classes` | object | `{by, field, values}` (§1.5). `field` is the segment field for `segment`, else null. |
| `basis` | `"exploration"` \| `"ground_truth"` | §1.1. |
| `exploration_rate` | number | The share of records drawn into the exploration slice, in (0, 1) under `exploration`, in [0, 1) under `ground_truth`. |
| `interim_rule` | `"own_rule"` \| `"follow_model"` \| `"escalate"` \| `"refuse"` | The rule the attempt's ordinary records were decided under. Its parameters are in the configuration. |
| `label_horizon_days` | integer | 1 to 3650. |
| `no_news_rule` | `{label}` \| null | `label` is one of `options`: a record with no outcome by its horizon takes it. Null: such a record counts as an error. |
| `min_weekly_cycles` | integer | 1 to 520: `window` spans at least this many weeks. |
| `ttl_days` | integer | 1 to 3650 (§2.1, `expires_at`). |
| `stopping_rule` | `"every_class_crosses"` | The attempt stops, and the certificate is issued, at the first record at which every class has crossed, once `min_weekly_cycles` and the label horizon allow. Ville's inequality holds at any stopping time, so the stop does not change the statement. |

### 2.4 `sequential.record_range`

| Field | Type | Meaning |
|---|---|---|
| `cutoff` | timestamp | Outcomes were read up to this time. Every decided record's horizon has passed: `window.end` + `label_horizon_days` days ≤ `cutoff`. |
| `revision_from`, `revision_to` | integer | The decisions document revisions the decided records were decided under, first and last; 0 ≤ `revision_from` ≤ `revision_to` < 2⁵³. |
| `first`, `last` | record reference | The first and last decided records. The post-certification monitor continues from the record after `last`. |
| `decided` | integer | The decided records: equal to `n`. |
| `tested` | integer | The tested records: the sum of `results[].n`. |

### 2.5 `sequential.labels`

Counts over the **tested** records. Each group sums to `record_range.tested`.

| Field | Type | Meaning |
|---|---|---|
| `basis` | `{ground_truth, action_conditional, decider_choice}` | How each tested record's label was obtained. `decider_choice` is always 0 (§1.1). Under `basis` `ground_truth`, `action_conditional` is 0. A `no_news` or `missing_as_error` record counts under the counting basis's own kind (§1.1). |
| `resolution` | `{observed, no_news, missing_as_error}` | How each was resolved at its horizon. `no_news` is 0 when `no_news_rule` is null; `missing_as_error` is 0 when it is not. |

### 2.6 Checks beyond the schema

As v1.5 (§2: tenant and signer, and every v1.4 check, with the automated block as in §2.1), plus:

- §2.1's fixed values: `method`, `risk`, `n_cal` = `n`, `n_temperature` = 0, `split`, `ucb` null, `segments` empty,
  `cost`, `pvalue`, `loss_sum`, `realized_cost` null, `automated.ucb` null, `automated.realized_band` =
  `realized_band`, `automated.loss_sum` and `automated.realized_cost` null, `window` not null, `abstain_below` ≤ 1.
- `classes`: for `none`, `field` null and `values` empty; for `option`, `field` null and `values` equal to
  `automate_options`; for `segment`, `field` non-empty and `values` non-empty, distinct, non-empty strings, sorted
  bytewise.
- `results`: one entry per class, in order, each `value` the class's (null for `none`); 0 ≤ `errors` ≤ `n` ≤ 10⁹;
  each `delta` equal to `delta` ÷ `K` (one IEEE-754 division); and **every class crosses** (§1.3).
- `record_range`: `decided` = `n`; `tested` = Σ `results[].n` = `audit.n`; `revision_from` ≤ `revision_to`;
  `window.end` + `label_horizon_days` days ≤ `cutoff` ≤ `fitted_at`; `sealed_at` ≤ `window.start`; `window.end` −
  `window.start` ≥ 7 · `min_weekly_cycles` days.
- `labels`: each group sums to `tested`; `decider_choice` = 0; `action_conditional` = 0 under `ground_truth`; the
  no-news and missing counts as §2.5.
- `no_news_rule.label` is one of `options`; `exploration_rate` as §2.3; `audit` as §2.1 for the basis.
- `expires_at` = `cutoff` + `ttl_days` days, exactly.
- A v1.6 certificate without `sequential` is refused; a v1 to v1.5 certificate with it is refused as having an
  unknown field.

## 3. Canonical form and signature

v1.5 §3 applies, with the v1.6 context string. A v1.6 signature is Ed25519, verified strictly as in v1.2 §3, over:

```
"decision-cert/certificate.v1.6" || 0x0A || tenant || 0x0A || JCS(certificate without signature)
```

built with the tenant the verifier expects. A v1.6 signature never verifies as a v1.5 one, or the reverse, even under
one key.

**Signing stays as in v1.5.** Both signer modes remain. The lifecycle signs with the tenant's own key held by the
control plane's hosted signing service (per-tenant KMS): such a certificate is `signer.mode` `hosted`; `signer.host`
is the signing service's own key id; `signer_key_id` is the id of the tenant's Ed25519 public key, computed as in
v1 §2 from the public key the KMS key exposes. The KMS key's resource name, its version and its rotation belong in
the tenant's key set ([K1](../docs/design/k1-key-revocation-rotation.md)), never in the certificate. The signed bytes
are passed to the key whole (pure Ed25519, no pre-hash); a signing service that cannot sign a message of this size
cannot sign v1.6.

## 4. How a consumer uses it

A consumer verifies a v1.6 certificate **for an expected tenant, flow and environment**: `verify_sequential` in the
crate and the Python package. `verify_for_tenant` refuses a v1.6 certificate, so a consumer that only upgrades the
library never accepts one by accident. The verifier runs the schema, §2.6, v1.5's checks 1 to 4 (with the v1.6 signed
bytes), and then refuses the certificate when:

5. **Flow.** `sequential.flow` differs, byte for byte, from the expected flow.
6. **Environment.** `sequential.env` differs from the expected environment.

v1.5 §4 applies after these (the domain, decision, options, map, threshold, `cannot_tell_above` and expiry). In
addition, a consumer that automates under a v1.6 certificate:

- automates a case only when the model answers it at `abstain_below`, its top option is in `automate_options` **and
  its class is listed** in `sequential.preregistration.classes` (for `segment`, the case's segment value is one of
  `values`). A case of an unlisted class is never automated under the certificate.
- holds the certificate's `attempt`, `preregistration.digest` and `record_range` with each decision it makes under
  it, so the decision can be traced to the measurement.
- refuses a certificate whose `preregistration.digest` is not the digest of the pre-registration it sealed, when it
  holds that pre-registration (the control plane does).

## 5. What a certificate does not claim

v1.5 §5 applies in full. In addition:

- **Records unlike the attempt's.** The statement covers the attempt's tested records under §1.2's assumption.
  Later records are watched by the post-certification monitor, a separate test, not by this certificate.
- **Untested regions.** Nothing about cases the model does not automate, cases of an unlisted class or, under
  `exploration`, any claim beyond what the random slice measured.
- **Label quality.** An `action_conditional` or `no_news` label is the outcome observed through the action taken.
  The certificate states how many labels of each kind were used; it says nothing about how well they reflect the
  truth.
- **The pre-registration's content.** A certificate verifier checks the cited values against the certificate, not
  against the sealed document; only its holder can.
- **Expiry** is a prompt to re-measure, not a statement that the measured error held until then.

## 6. Size, binning and privacy of the histogram

v1.5 §6, unchanged.

## Changes from v1.5

- The method `confidence_sequence` and the risk `automated_error`: an anytime-valid test supermartingale per class,
  the grid mixture of §1.3, with a normative recipe in IEEE-754 basic arithmetic.
- Classes `none`, `option`, `segment`, pre-registered, with `δ_c` = `delta` ÷ `K` (§1.5).
- The `sequential` block: `flow`, `env`, `attempt`, the pre-registration citation, the record range, the label
  counts and the per-class results (§2.2 to §2.5).
- Fixed values and v1.6 meanings for the v1.5 fields, `expires_at` from the outcome cutoff, and `data_hash` rows over
  every decided record (§2.1).
- The v1.6 signed bytes' context string (§3); the per-tenant hosted key's place (§3).
- `verify_sequential` with checks 5 and 6; `verify_for_tenant` refuses v1.6 (§4).
- `spec` is `decision-certificate.v1.6`.

## For the owner's review

These choices are the format's one-way doors; each has a recorded reason in [`DECISIONS.md`](../DECISIONS.md).

1. **Classes** are `none`, `option` (the model's top option) or `segment`, not the true label: over the automated
   region a label class is degenerate (with `automate_options` a subset, every automated record of the other label is
   an error). Label-conditional bounds would be a later `spec`.
2. **Counting basis**: `exploration` or `ground_truth`. Counting the `follow_model` region's records is not in v1.6:
   its caps select the records.
3. **Delta split**: `delta` ÷ `K`, as the design says; conservative by ln K for the conjunction.
4. **Expiry** from the outcome cutoff plus a pre-registered TTL.
5. **Pure Ed25519 over the whole message**: to confirm against the per-tenant KMS signer's message-size limit.
