# Outcome-rule vectors

[`outcome_rule_vectors.json`](outcome_rule_vectors.json) states, as data, how several outcomes reported for one
decision become one selected label: the label-resolution contract of
[`decision-certificate.v1.6`](../../spec/decision-certificate.v1.6.md) §1.1. An issuer, a monitor or a learner that
selects a label can replay the file in its own language.

The rule, in short:

- Only a **settled** outcome counts, and only when received after the decision and at or before the horizon.
- A later settled outcome of the **same source event** replaces the earlier one. That is a correction, not a dispute.
- When the latest labels of **different source events** disagree, the decision is contested and needs an adjudication,
  also when both events come from one source.
- Two different settled labels of one source event received at the **same second** both stand, when nothing later
  replaces them: the decision is contested. No tie-break picks one
  ([`ERRATA`](../../spec/ERRATA.md), 2026-12-20).

## Format

The file has `format` (the version of this layout), `rule`, `options` (the labels used) and `vectors`. Timestamps are
UTC, to the second. Each vector has:

| Field | Meaning |
|---|---|
| `name`, `rule` | a unique name, and the clause it tests |
| `decided_at` | when the decision was made |
| `label_horizon_days` | the horizon is `decided_at` + this many days, inclusive |
| `adjudication_days` | an adjudication counts up to the horizon + this many days, inclusive |
| `read_at` | the time up to which outcomes were read; never use the wall clock |
| `outcomes` | the outcomes, in no meaningful order |
| `adjudication` | `{label, received_at}`, or null |
| `expect` | what the rule gives (below) |

Each outcome has `source_event_id` (the reporter's id for the observation), `source` (who reported it), `label`,
`settled` (false: provisional), `event_time` (when the reporter says it happened) and `received_at`. The rule does not
use `source` or `event_time`; they are there so that a resolver that does use them fails.

`expect` has:

| Field | Meaning |
|---|---|
| `resolution` | `observed`: a label was selected. `missing_as_error`: none was. `immature`: read too early to resolve, and the other three fields are absent |
| `label` | the selected label, or null |
| `contested` | the source events' latest labels disagree at the horizon |
| `adjudicated` | the label came from the adjudication |

`immature` is this file's word for a decision that is not mature (§1.6). A resolver with separate states for "before
the horizon" and "waiting for the adjudication" maps both to it.

The vectors have no no-news rule. Where an attempt declares one that applies, an uncontested `missing_as_error` becomes
`no_news`; a contested one never does. Label bases are not covered either: see
[`v1.6-counting/`](../v1.6-counting/).

## How to replay

1. Copy `outcome_rule_vectors.json` byte for byte, record the commit, and check its SHA-256 in your tests.
2. For each vector, resolve `outcomes` and `adjudication` as of `read_at` and compare with `expect`.
3. Repeat for every order of `outcomes` (at most four, so 24 orders). The result must be the same.
4. Run every vector. Do not skip one that fails: your resolver and the rule differ.

[`python/tests/test_outcome_rule.py`](../../python/tests/test_outcome_rule.py) does this for the two counters here, and
shows which vectors catch each known misreading. Three to check first:

| Misreading | Vectors that catch it |
|---|---|
| another body under the same source event id is a dispute | `correction`, `correction_twice`, `correction_listed_first`, `reordered_corrections_of_two_events` |
| labels are grouped by source, not by source event | `one_source_two_events_disagree`, `one_source_two_events_adjudicated` |
| the order read, or an order of the labels, breaks a tie within one source event | `one_event_same_second_two_labels`, `corrected_to_two_labels_in_one_second` |

## Not covered

The spec does not settle these, so no vector does. Do not read an answer into their absence.

- An earlier body repeated after a correction (A, then B, then A again, also when the second A arrives in the same second
  as B; or A and B in one second, then A again later): a no-op, or a new correction.
- Whether two sources may use the same source event id for different observations.
- More than one adjudication, or an adjudication received before the labels it would rule on last changed, when the
  source events still disagree.
- The state between the horizon and the end of the adjudication period when nothing is contested, or when the
  adjudication has already been received.

The file is written by [`python/tools/gen_outcome_rule_vectors.py`](../../python/tools/gen_outcome_rule_vectors.py),
where the expectations are written by hand from the spec. Never edit it directly.
