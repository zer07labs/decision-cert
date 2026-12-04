# Decision certificate, v1.7

Status: **frozen** (2026-12-04). v1.7 is [`decision-certificate.v1.6`](decision-certificate.v1.6.md) with two
additions: the **attempt role**, which lets an attempt run as a **challenger** beside a certified champion and names
the champion and what it changes (§1.1 to §1.4), and the **delta budget**, the attempt's debit in the control plane's
account across attempts (§1.5). Corrections go in [`ERRATA.md`](ERRATA.md). The v1.6 spec text applies to a v1.7
certificate except where this document says otherwise. v1 to v1.6 certificates, fixtures, counting vectors and
verdicts do not change.

**Versions.** Verifiers accept `decision-certificate.v1` to `v1.7`, each against its own schema. A v1.7 certificate
has every v1.6 field with its v1.6 meaning, and three more in `sequential`: `role`, `challenger` and `budget` (§2).
They are required in a v1.7 certificate and are unknown fields in a v1.6 one. Every other v1.6 rule (the counting
rules, the confidence sequence and its recipe, the tail monitor, the reconciliation, the fixed values, the dates) is
unchanged.

**A v1.6 verifier given a v1.7 certificate** refuses it: its `spec` is not one it knows. It never accepts one. A v1.7
verifier verifies a v1.7 certificate only when the consumer asks for it, with the flow and environment it expects (§4):
`verify_sequential` keeps refusing every spec but v1.6, so a consumer that only upgrades the library never accepts a
v1.7 certificate by accident.

A decision certificate is a signed record of **a measured process**. A v1.7 certificate states what was measured, on
which records and how, under which pre-registration, beside which champion and against which budget.
It never guarantees an outcome. A challenger's certificate says nothing about the champion's records, and the champion's says
nothing about the challenger's.

Machine-readable schema: [`decision-certificate.v1.7.schema.json`](decision-certificate.v1.7.schema.json).
Conformance fixtures: [`fixtures/v1.7/`](../fixtures/v1.7/). Promotion vectors:
[`fixtures/v1.7-promotion/`](../fixtures/v1.7-promotion/).

## 1. What is measured

### 1.1 Roles

Every v1.7 attempt has a pre-registered **role**:

- `standalone`: no certified champion is in force beside the attempt. This is a domain's first certification, and a
  re-measure after its certificate expired, was held or lapsed. A standalone attempt is a v1.6 attempt: every v1.6 rule
  applies as written.
- `challenger`: the attempt runs **beside** a certified **champion**, the certificate in force for the same tenant,
  flow, environment and domain when the challenger was pre-registered. The champion keeps automating while the
  challenger is measured. A challenger is how a planned change (a model release, a calibration map, a threshold) is
  measured without revoking the champion's automation, and how a renewal re-measures the champion's own configuration
  before the champion expires.

A challenger is a full attempt. It has its own pre-registration sealed at its own READY, its own attempt id, its own
`delta` debited from the budget (§1.5), and, under `exploration`, its own experiment id, salt and commitment (v1.6
§1.7). Its certificate measures the challenger only.

The champion is named in the challenger's certificate (§2.3). The certificate it names is a v1.6 or v1.7 certificate;
a v1.7 champion may itself be a promoted challenger, so the champions of one domain form a chain, a **release train**.

The lifecycle runs at most one challenger per domain at a time. That is the control plane's rule, not a certificate
check; the budget (§1.5), not the one-at-a-time rule, is what bounds the chance of a false statement across attempts.

### 1.2 A challenger's records

**Under `exploration`.** The challenger has a slice of its own, drawn as v1.6 §1.7 says from its own salt and
experiment id, at its pre-registered `exploration_rate`. On a unit the challenger's draw selects:

- **Precedence.** No other split, standing holdout or volume thinning on the decision point applies to it, and the
  champion never automates it. Where the challenger automates it (its confidence is at least `abstain_below`, its top
  option is in `automate_options`, it is eligible and its class is listed), the challenger's top option binds, marked
  as exploration, exactly as the model's option binds in a v1.6 slice. Where the challenger does not automate it, the
  attempt's `interim_rule` decides it.
- Every v1.6 counting rule applies, with **the model** read as the challenger's release under the challenger's
  configuration: units, the one-case rule, testing, execution within `W`, `not_executed`, unsealed and lost draws,
  re-scoring, unclassifiable, pre-known and erased units, the label-resolution contract, attempt close and the tail. In
  particular a slice unit on which the champion's automation, the interim rule or any other action executed before a
  compliant record is an error (`not_executed`, v1.6 §1.1), so a serving mistake that let the champion act inside the
  slice is counted, never dropped.

The attempt's **records** are the records of the units the challenger's draw selects. Units outside the slice are the
champion's: they are decided under the champion's certificate and are not records of the challenger's attempt, so
`n`, `coverage`, the histogram, `data_hash` and the tail (v1.6 §2) cover the slice's records only, and the `exploration`
entry is true on every `data_hash` row. The slice's population is fixed by the draw, a function of the unit alone: the
issuer recomputes every unit's draw after the reveal and reconciles the slice against the authenticated record chain
and the decision service's draw records (v1.6 §1.6), so a slice record outside the draw records is still found.

Because the slice is drawn from the unit alone, independently of the case and of earlier traffic, the units the
champion decides stay a random subset of its measured region, and its post-certification monitor leaves the slice out.

**Under `ground_truth`** (a pure shadow). The challenger does not bind anything: the champion and the interim rule
decide every record, and the challenger scores each record in **shadow**. As v1.6 says, only a domain whose labels do not
depend on the action may count this way. The attempt's records are the decided records of the flow in the window, as in
v1.6, and each record's scores (in v1.6's rules, the scores in its answer) are its **shadow scores**:

- A shadow score is **bound**: the decision service produces and signs it from the case whose digest equals the
  record's sealed case digest, under the challenger's pre-registered release digest, as a v1.6 re-score is bound.
- A shadow score counts only when the decision service's signed shadow record was received **before any outcome of the
  record**. A record without a bound shadow score received in time is a record whose answer has no score: v1.6's
  re-scoring rule applies to it (`recompute`: re-scored, and the fidelity check covers the release; `receipt`:
  unclassifiable). A shadow score chosen after the outcome is known therefore never counts as one given before it.

`data_hash`'s `raw_scores` are then the shadow scores, or the re-score on a re-scored unit's first record (v1.6 §2.1).

### 1.3 The champion during the attempt

A challenger's counts do not depend on what the champion does outside the slice, or on whether it stays in force. If
the champion leaves force during the attempt (it expires, its monitor trips, its key is revoked, the domain is held or
paused), the control plane closes the challenger's enrollment (v1.6 §1.6, event 2); the units already drawn keep their
draws and are resolved and counted as v1.6 says, and the attempt stops, closes unissued or is abandoned by v1.6's rules.
Its certificate is still a statement about its own units, but it is not **promotable** (§4.2): it can take force only
by the lifecycle's ordinary publication of a certificate, never as a promotion.

A pause of the domain pauses the challenger's slice too: no draw is computed and no record enters either attempt while
the domain is paused (v1.6 §1.6). The challenger's pause budget counts those pauses.

### 1.4 Release trains and declared changes

A challenger's certificate names what it changes from its champion, `changes` (§2.3), from a closed list:

| Change | What differs from the champion |
|---|---|
| `abstain_below` | The threshold. |
| `alpha` | The level. A challenger may lower `alpha`, never raise it (§4.2). |
| `automate_options` | The options that may be automated. |
| `calibration_map` | The calibration map. |
| `classes` | The pre-registered classes (`preregistration.classes`). |
| `configuration` | Anything else the configuration digest freezes (rules, required fields, the pool manifest, the cost matrix, the attempt-health thresholds, eligibility parameters). |
| `eligibility` | The eligibility restrictions (`preregistration.eligibility`). |
| `model_release` | The model release (`model_id` or `manifest_hash`). |
| `rule` | The decision `rule`. |

An empty list is a **renewal**: the challenger pre-registers the champion's configuration again (the same
`config_digest`) and re-measures it on new units. A release train's model release is a challenger with
`model_release` in its list. A verifier checks `model_release` against the champion cited in the certificate. A
consumer holding the champion's certificate checks at promotion (§4.2) every change of the table but `configuration`
both ways, listed exactly when it differs, and `configuration` in the two cases the certificates show: a renewal keeps
the champion's `config_digest`, and a listed `configuration` changes it. A `config_digest` that differs while other
changes are listed but `configuration` is not cannot be told apart from those changes by the certificates; the control
plane checks the challenger's frozen configuration against its sealed pre-registration (§4.2).

A pre-registration's measurement parameters (`basis`, `exploration_rate`, `exploration`, `resolution_window_hours`,
`model_verification`, `limits`, `fidelity_sample`, `interim_rule`, `label_horizon_days`, `adjudication_days`,
`no_news_rule`, `min_weekly_cycles`, `max_window_days`, `pause_budget`, `tail_level`, `ttl_days` and `stopping_rule`)
are not changes: they say how this attempt is measured, each attempt states its own, and its certificate is read under
them.

The decision service keeps the champion's and the challenger's releases runnable side by side through the attempt, and
each release a pre-registration cites runnable until its certificate expires (v1.6 §1.1, re-scoring).

### 1.5 The delta budget

v1.6 §1.5 leaves the budget across attempts to the control plane. v1.7 states the attempt's place in it. The control
plane keeps one **account** per (tenant, environment, domain): a renamed or split domain inherits its spend. Every
READY, of either role, debits the attempt's `delta` from the account in the same change that seals its
pre-registration, and READY is refused when the debit would take the account over its total. A debit is never refunded:
an attempt that is abandoned, closes unissued, is aborted or is restarted keeps its debit, because its outcomes may
have been seen.

The account has **one window and one total**: `budget.window_days` and `budget.total_ppm` are the account's, and every
v1.7 attempt of the account states the same two values (promotion checks it between a challenger and a v1.7 champion,
§4.2). An attempt's **window** is the interval (`sealed_at` − `window_days` × 86400 seconds, `sealed_at`], in whole
seconds. `budget.spent_ppm` is the sum of the debits of the account's other READYs whose `sealed_at` is in the
attempt's window, a READY sealed in the same second included, and `budget.debit_ppm` is this attempt's debit. Amounts
are whole **parts per million** of probability, and the attempt's `delta` is `debit_ppm` ÷ 10⁶. A v1.6 attempt in the
account debits the least whole number of parts per million *d* such that *d* ÷ 10⁶ ≥ its `delta`, both binary64, so
the account never counts less than any attempt's `delta`. The pre-registration seals the four values, so the certificate states the account as it
stood when the attempt was pre-registered. A control plane may set a smaller largest debit per READY than the format
allows (for example 0.02, a fiftieth of an account of 0.1 per rolling year) and refuse a READY above it; that limit is
its policy, not a check of this spec. Every fixture of §7 seals `delta` = 0.02.

**The statement across attempts.** With v1.6 §1.4's statement for each attempt: if every READY of the account is
debited as above, then for any interval (*t* − `window_days` days, *t*], the debits of the attempts sealed in it sum to
at most `total_ppm` ÷ 10⁶. (The attempt sealed last in the interval has every other one in its window, so their debits
are in its `spent_ppm`, and its `spent_ppm` + `debit_ppm` ≤ `total_ppm`.) So the probability that any of those attempts was issued while some class's average
conditional error probability was at least its `alpha` is at most `total_ppm` ÷ 10⁶ (a union bound over the attempts).
This is what makes choosing among challengers, promoting only the ones that cross, and re-measuring after a failure safe
to do: each try is paid for. The bound rests on the control plane's account being complete. A verifier checks that the
stated debit fits the stated account (§2.5); it cannot check that the account omits no READY.

## 2. Fields

### 2.1 The v1.6 fields in a v1.7 certificate

Every v1.6 field is present, with its v1.6 meaning and checks (v1.6 §2), except:

| Field | In v1.7 |
|---|---|
| `spec` | `"decision-certificate.v1.7"`. |
| `delta` | The attempt's `delta`: exactly `budget.debit_ppm` ÷ 10⁶ (one IEEE-754 division). |
| `n`, `coverage`, `confidence_histogram`, `data_hash`, `sequential.reconciliation.tail` | For a challenger under `exploration`, over the slice's records only (§1.2). |
| `data_hash` | For a challenger under `ground_truth`, `raw_scores` are the shadow scores (§1.2). |
| `sequential.preregistration.interim_rule` | For a challenger under `exploration`, the rule that decides the slice's units the challenger does not automate (§1.2). |

### 2.2 `sequential.role`

`"standalone"` or `"challenger"` (§1.1).

### 2.3 `sequential.challenger`

Null exactly when `role` is `standalone`. For a challenger, an object; every field is required:

| Field | Type | Meaning |
|---|---|---|
| `champion` | object | The certificate in force beside the attempt when it was pre-registered, below. |
| `changes` | array | What the challenger changes (§1.4): distinct names from the table in §1.4, sorted bytewise; empty for a renewal. |

`champion` (every field required, values copied from the champion's certificate):

| Field | Type | Meaning |
|---|---|---|
| `certificate_id` | digest | The champion's certificate id (v1 §2, over the whole signed certificate). |
| `spec` | `"decision-certificate.v1.6"` \| `"decision-certificate.v1.7"` | The champion's `spec`. |
| `attempt` | reference string | The champion's `sequential.attempt`. |
| `preregistration_digest` | digest | The champion's `sequential.preregistration.digest`. |
| `experiment_id` | reference string \| null | The champion's `sequential.preregistration.exploration.experiment_id`; null when the champion counted under `ground_truth`. |
| `model_id` | string | The champion's `model_id`, in its form (`<backend>/<model>@<version>`). |
| `manifest_hash` | digest \| null | The champion's `manifest_hash`. |
| `expires_at` | timestamp | The champion's `expires_at`. |

The digest, reference string and timestamp forms are v1.6's (§2.2 there; timestamps carry no leap second).

### 2.4 `sequential.budget`

Every field is required; each is an integer.

| Field | Type | Meaning |
|---|---|---|
| `window_days` | 1 to 3650 | The account's rolling window, in days (§1.5), the same in every attempt of the account. The lifecycle's is 365. |
| `total_ppm` | 1 to 999999 | The account's total over any window, in parts per million, the same in every attempt of the account. |
| `spent_ppm` | 0 to 999999 | The debits of the account's other READYs in this attempt's window (§1.5). |
| `debit_ppm` | 1 to 999999 | This attempt's debit: `delta` = `debit_ppm` ÷ 10⁶. |

### 2.5 Checks beyond the schema

Every v1.6 check (v1.6 §2.7) applies to a v1.7 certificate, then these, in the order listed; the first that fails is
the reason given:

- `role` and `challenger` agree: `challenger` is null exactly when `role` is `standalone`.
- **Budget.** `delta` equals `debit_ppm` ÷ 10⁶, one IEEE-754 binary64 division compared as binary64; and
  `spent_ppm` + `debit_ppm` ≤ `total_ppm`, in integers.
- **Challenger**, when not null:
  - `changes` distinct, each a name of §1.4's table, sorted bytewise;
  - `champion.certificate_id` and `champion.preregistration_digest` are digests, `champion.attempt` a reference
    string, `champion.experiment_id` a reference string or null, `champion.spec`
    `decision-certificate.v1.6` or `decision-certificate.v1.7`, `champion.model_id` in v1's form,
    `champion.manifest_hash` a digest or null, `champion.expires_at` a v1.6 timestamp;
  - `sequential.preregistration.sealed_at` is before `champion.expires_at`: the champion was in force when the
    challenger was pre-registered;
  - `sequential.attempt` differs from `champion.attempt`, and `preregistration.digest` from
    `champion.preregistration_digest`;
  - under `exploration`, `exploration.experiment_id` differs from `champion.experiment_id` (a fresh experiment, v1.6
    §1.7);
  - `model_release` is in `changes` exactly when (`model_id`, `manifest_hash`) differs from (`champion.model_id`,
    `champion.manifest_hash`).
- A v1.7 certificate without `role`, `challenger` or `budget` in `sequential` is refused; a v1.6 certificate with any
  of them is refused as having an unknown field.

**What a verifier cannot check**, beyond v1.6 §2.7's list: that the champion cited is the certificate that was in force
(only the control plane knows its revisions), that the changes other than `model_release` are the true differences
(the champion's certificate does, at promotion, §4.2), and that the budget's account omits no READY (§1.5).

## 3. Canonical form and signature

v1.6 §3 applies, with the v1.7 context string. A v1.7 signature is pure Ed25519, verified strictly, over the
fixed-size message:

```
"decision-cert/certificate.v1.7" || 0x0A || tenant || 0x0A || SHA-256(JCS(certificate without signature))
```

The context string separates the versions: a v1.7 signature never verifies as a v1.6 one, or the reverse, even under
one key. The tenant in the prefix is the one the verifier expects. The supported signers and the signer modes are
v1.6's. `certificate_id` is unchanged: over the whole signed certificate.

## 4. How a consumer uses it

### 4.1 Verifying

A consumer verifies a v1.7 certificate **for an expected tenant, flow and environment**: `verify_attempt` in the crate
and the Python package, `verifyAttemptDocument` in the WebAssembly build. It runs the schema, §2.5 (with every v1.6
check), v1.5's checks 1 to 4 with the v1.7 signed message, and v1.6's checks 5 (flow) and 6 (environment), and refuses
any spec but v1.7. `verify`, `verify_for_tenant` and `verify_sequential` refuse a v1.7 certificate.

v1.6 §4 applies to a v1.7 certificate in force: a case is automated only in the eligible region of a listed class, no
cap that depends on earlier traffic limits automation, each decision holds the certificate's attempt, pre-registration
digest and record range, and the certificate is in force only while its post-certification monitor has not tripped.

`verify_attempt` accepting a challenger's certificate does not put it in force: read its `role`. The certificate states
its account's `window_days` and `total_ppm` but does not fix them, so a consumer compares them with its own account's
policy.

A standalone v1.7 certificate takes force as a v1.6 certificate does. A challenger's certificate takes force **only by
promotion** (§4.2), or, when its champion is no longer in force (§1.3), by the lifecycle's ordinary publication.

### 4.2 Promotion

**Promotion** replaces the champion with the challenger in one revision of the decisions document: the control plane's
`domain.promote_challenger`, which swaps the certificate the domain automates under from the champion's to the
challenger's, and keeps the domain Certified throughout. Before it, the consumer verifies the pair with
`verify_promotion` in the crate and the Python package (`verifyPromotionDocument` in the WebAssembly build), for the
expected tenant, flow and environment and the caller's `now`. It refuses the promotion unless:

1. the challenger verifies (§4.1) and its `role` is `challenger`;
2. the champion verifies, by `verify_sequential` when it is v1.6 and by `verify_attempt` when it is v1.7, for the same
   tenant, flow and environment;
3. the champion's certificate id is the challenger's `champion.certificate_id`, and every other `champion` field
   equals the champion certificate's own value (§2.3);
4. the two certificates have the same `domain`, `decision` and `options`;
5. the champion's `fitted_at` is not after the challenger's `sealed_at`: the challenger was pre-registered against an
   issued champion;
6. each change of §1.4's table except `configuration` is in `changes` exactly when the two certificates differ in it
   (`abstain_below` and `alpha` as binary64 numbers; `automate_options` as ordered lists; `calibration_map`, `rule`,
   `preregistration.classes` and `preregistration.eligibility` by their JCS bytes; `model_release` by `model_id` and
   `manifest_hash`); when `changes` is empty, the two `config_digest`s are equal; when `configuration` is in
   `changes`, they differ;
7. the challenger's `alpha` is not above the champion's: a promotion never loosens the level;
8. the budget agrees with the champion's READY (§1.5): when the champion is v1.7, the two certificates state the same
   `window_days` and `total_ppm`; and when the champion's `sealed_at` is in the challenger's window, the challenger's
   `spent_ppm` is at least the champion's debit (`debit_ppm` for v1.7, §1.5's conversion of `delta` for v1.6);
9. `now` is before the champion's `expires_at` and before the challenger's.

The checks run in this order, and the first that fails is the reason given.

A refused promotion is `NotPromotable`, with the reason, with one exception: a challenger that does not verify (check 1,
§4.1) is refused with its own error, exactly as `verify_attempt` gives it, so the challenger is always checked first. A
standalone attempt in check 1 is `NotPromotable`, and so is a champion that does not verify (check 2), whose reason
names the champion and carries its error. What `verify_promotion` cannot check stays the control plane's: that the champion is the
certificate in force in the revision the promotion replaces, that its monitor has not tripped, and that the swap is one
atomic change against that revision. The control plane also checks the challenger's frozen values against its sealed
pre-registration, as it does for any certificate it publishes.

### 4.3 In force, expiry and the monitor

- **The champion stops at promotion.** Once the promotion revision is published, the champion's certificate is no
  longer in force, whatever its `expires_at`. A superseded champion is never put back in force by a later revision;
  returning to its configuration takes a new attempt.
- **The challenger is in force from promotion** until its own `expires_at` (`record_range.cutoff` + `ttl_days`, v1.6
  §2.1), and only while its monitor has not tripped. An unpromoted challenger's certificate expires unused.
- **The promoted challenger's monitor** continues over the records the challenger decided: under `exploration`, its
  slice's units after `record_range.last`, then every record automated under it from the promotion revision; under
  `ground_truth`, every record automated under it from the promotion revision.
- Each decision holds the certificate it was made under. A decision made under the champion before the promotion
  revision stays the champion's.

## 5. What a certificate does not claim

v1.6 §5 applies in full. In addition:

- **Anything about the champion.** A challenger's certificate is about the challenger's own units. It does not say
  that the challenger's error is below the champion's, or compare the two: a challenger-against-champion report is a
  separate reading of both certificates and the evidence behind them.
- **That the cited champion was in force.** The certificate cites it; the control plane's revisions show it (§2.5).
- **A complete account.** The budget's statement across attempts rests on the control plane's account (§1.5).
  Promotion checks it against the one READY it holds, the champion's (§4.2 check 8), and no other.
- **The right account.** The certificate states the account's `window_days` and `total_ppm`; that they are the
  consumer's policy is the consumer's to check (§4.1).
- **That `config_digest` moved only with the declared changes**, or that the measurement parameters (§1.4) match the
  champion's. Each attempt is read under its own pre-registration.

## 6. Size, binning and privacy of the histogram

v1.5 §6, unchanged.

## 7. Vectors

- [`fixtures/v1.7/`](../fixtures/v1.7/): conformance fixtures, signed by the reference signing code, with a manifest
  (`FIXTURES.sha256`): standalone and challenger certificates under both bases, a renewal, and a negative fixture for
  each check of §2.5 and §3.
- [`fixtures/v1.7-promotion/`](../fixtures/v1.7-promotion/): promotion vectors, each a champion, a challenger, the
  expected tenant, flow and environment, `now`, and the expected verdict of §4.2, with a manifest (`PROMOTION.sha256`).
- The counting rules are v1.6's, so [`fixtures/v1.6-counting/`](../fixtures/v1.6-counting/) covers a challenger's
  counts: a champion action inside the slice is the vectors' interim action executed before a model-option record (an
  error), and a shadow score received after an outcome is a record with no score in its answer (§1.2).

## Changes from v1.6

- `sequential.role`: `standalone` or `challenger` (§1.1, §2.2).
- `sequential.challenger`: the champion cited, and the declared changes (§1.4, §2.3); the challenger's records under
  `exploration` (its slice only, with precedence) and under `ground_truth` (bound shadow scores received before any
  outcome) (§1.2); the champion leaving force (§1.3).
- `sequential.budget`: the attempt's debit in the account across attempts, `delta` = `debit_ppm` ÷ 10⁶, and the
  statement across attempts (§1.5, §2.4).
- `verify_attempt` and `verify_promotion`; promotion, expiry and the monitor of a promoted challenger (§4).
- `spec` is `decision-certificate.v1.7`; the signed message's context string is `decision-cert/certificate.v1.7` (§3).
- Transparency-log inclusion (`decision-cert-inclusion.v1`) is unchanged: a v1.7 certificate is not a leaf of that
  sidecar.

## Approval

v1.7 is a one-way door, frozen on 2026-12-04 under the owner's rule for this lifecycle wave (2026-12-04): CI green and
one independent format review, with its blocking findings fixed. Each choice has a recorded reason in
[`DECISIONS.md`](../DECISIONS.md) (V17-1 onwards).
