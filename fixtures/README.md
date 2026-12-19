# Conformance fixtures

Every verifier of decision certificates, in any language, must agree with the Rust crate (`rust/`)
on every file here: the v1 set at the top level, the v1.1 set in [`v1.1/`](v1.1/), the v1.2 set
in [`v1.2/`](v1.2/), the v1.3 set in [`v1.3/`](v1.3/), the v1.4 set in [`v1.4/`](v1.4/) and the v1.5 set in
[`v1.5/`](v1.5/). On each file
it must agree on the canonical bytes of the signed body (`body_jcs_b64`), the
certificate id, and the verdict (`valid`, and for an invalid certificate a substring of the error,
`error`). `mutations/schema_invalid.json` holds signed certificates the schema rejects; every one
must be rejected.

| Files | Produced by |
|---|---|
| `valid_*.json`, `invalid_missing_nullable_field.json`, `invalid_tampered.json`, `invalid_unknown_field.json`, `invalid_untrusted_key.json`, `mutations/` | [`python/tools/gen_positive_fixtures.py`](../python/tools/gen_positive_fixtures.py), signed by the reference issuer (`decision_cert.issue`); byte-identical to their first issue |
| `invalid_small_order_key.json`, `invalid_small_order_r.json`, `invalid_noncanonical_s.json`, `invalid_timestamp_offset.json`, `invalid_bool_as_number.json`, `invalid_float_as_integer.json` | [`python/tools/gen_negative_fixtures.py`](../python/tools/gen_negative_fixtures.py), with each verdict recorded by running the Rust crate |

Two of the strict-signature cases (`invalid_small_order_key`, `invalid_small_order_r`) pass plain
RFC 8032 verification, as OpenSSL does it; a verifier must also reject a small-order public key or
`R`, and a non-canonical `S`, as ed25519-dalek's `verify_strict` does.

Fixtures are never edited by hand. Keys and signatures here are public test material only.

**v1.6.** [`v1.6/`](v1.6/) is the set for the frozen
[`decision-certificate.v1.6`](../spec/decision-certificate.v1.6.md), written by
`gen_positive_fixtures.py` like v1.1 to v1.5, with its own `FIXTURES.sha256` and
`mutations/schema_invalid.json`. Each file also carries the expected `flow` and `env`; verify it with
`verify_sequential` (Python `verify_sequential`, npm `verifySequentialDocument`).

**v1.7.** [`v1.7/`](v1.7/) is the set for the frozen
[`decision-certificate.v1.7`](../spec/decision-certificate.v1.7.md), written by
`gen_positive_fixtures.py`, with its own `FIXTURES.sha256` and `mutations/schema_invalid.json` (edits of the role,
challenger and budget only; the v1.6 fields' mutations are v1.6's). Each file carries the expected `tenant`, `flow` and
`env`; verify it with `verify_attempt` (npm `verifyAttemptDocument`). Every certificate seals `delta` = 0.02.
[`v1.7-promotion/`](v1.7-promotion/) holds the promotion vectors of spec v1.7 §4.2: a challenger, its champion, the
expected tenant, flow and environment, `now` and the verdict of `verify_promotion` (npm `verifyPromotionDocument`),
with `PROMOTION.sha256`.

**v1.6 counting vectors.** [`v1.6-counting/`](v1.6-counting/) is not a certificate set. It
holds the counting rules of spec v1.6 §1.1, §1.6 and §1.7 as data, for an issuer elsewhere to
reproduce: `explore_draws.json` (salt commitments and bp2 buckets), `units/` (one attempt's records and
each unit's expected draw, test and resolution, or the refusal), `stop/` (an attempt counted to its
stop: the per-class counts, labels, reconciliation, tail, record range and `data_hash`, or the refusal),
and the hash list `COUNTING.sha256`.
[`python/tools/gen_counting_vectors.py`](../python/tools/gen_counting_vectors.py) writes it from the
reference counter, `decision_cert.issue.sequential`. Salts there are test values only.

**Outcome rule.** [`outcome-rule/`](outcome-rule/) holds the replay vectors of spec v1.6 §1.1's
label-resolution contract: several outcomes in, one selected label out. It is for any system that
selects a label, not only an issuer; its [`README.md`](outcome-rule/README.md) gives the format.
[`python/tools/gen_outcome_rule_vectors.py`](../python/tools/gen_outcome_rule_vectors.py) writes it.

**inclusion-v1.** [`inclusion-v1/`](inclusion-v1/) is the set for
[`decision-cert-inclusion.v1`](../spec/decision-cert-inclusion.v1.md): proof
bundles, consistency documents, log trust configurations and leaves over two synthetic logs, plus
`manifest.json`, which lists every case with what a verifier must say about it, and the hash list
`INCLUSION.sha256`. [`python/tools/gen_inclusion_fixtures.py`](../python/tools/gen_inclusion_fixtures.py)
writes the whole set from fixed seeds; each expectation comes from how the case was built, not from
running a verifier. The cases cover the RFC 9162 proof vectors, every error name of the spec's §14,
the spec's negatives and clarifications, `m` = 2 and 3 with `t_proven`, and the three policies.
The Rust test `rust/tests/inclusion_fixtures.rs` and the Python test `python/tests/test_inclusion.py`
each check every case against the manifest; the Python test also runs both CLIs on every bundle and
consistency document and compares their output lines. The set is frozen with the spec: later changes
add files and never change these. [`interop/c2sp/`](../interop/c2sp/) checks the checkpoints'
signatures with independent C2SP libraries (CI job `c2sp-interop`).

**v1.1.** [`v1.1/`](v1.1/) holds the reference issuer's set again with `spec`
`decision-certificate.v1.1` (and the issuer's current name), its own `mutations/`, and
`invalid_unknown_spec.json`: a signed certificate naming a spec no verifier knows. These are the
v1 certificates with `spec` and `issuer` changed, not new runs of the v1.1 procedure: verifiers
check fields and signatures, and the fields are the same. The whole set comes
from `gen_positive_fixtures.py`, which also writes `v1.1/FIXTURES.sha256`. The signature, timestamp
and number cases above do not depend on `spec`, so they are not repeated.

**v1.2.** [`v1.2/`](v1.2/) holds the set again with `spec` `decision-certificate.v1.2`, the v1.2
fields (`confidence_bins`, and `confidence_histogram` at the top level and per segment, one of them
withheld as null) and the issuer version 0.4.0, its own `mutations/`, and the v1.2 cases:

- `valid_histogram_withheld`: the top-level histogram is null;
- `invalid_missing_v1_2_field`, `invalid_segment_missing_histogram` and
  `invalid_v1_2_field_in_v1_1`: fields that belong to another spec;
- `invalid_histogram_sum`, `invalid_segment_histogram_sum`, `invalid_histogram_bins`,
  `invalid_bins_not_rising` and `invalid_bins_not_ending_at_1`: histograms the schema accepts and
  the checks of spec v1.2 §2 refuse;
- `valid_dr_map`: a `dr` calibration map; `valid_other_map_kind`: a kind v1.2 does not define,
  which verifies (a consumer that does not apply it refuses it);
- `invalid_dr_missing_param`, `invalid_dr_slope_not_positive`, `invalid_dr_label_budget_null`,
  `invalid_temperature_not_positive` and `invalid_temperature_extra_param`: map parameters the
  checks of spec v1.2 §2 refuse;
- `invalid_unknown_spec`: a certificate naming `decision-certificate.v1.3`.

The v1.2 set is frozen with the spec: later changes add files and never change these.

**v1.3.** [`v1.3/`](v1.3/) holds the v1.2 set again with `spec` `decision-certificate.v1.3` and
the v1.3 fields: `automate_options` naming every option, so each `automated` block repeats its
test's `coverage`, `ucb` and `realized_band`. Its own `mutations/`, and the v1.3 cases:

- `valid_automated_subset`: approvals automated only (`automate_options` `["yes"]`), at the top
  level, in a certified segment and in an inherited one;
- `invalid_automate_options_unknown`, `_order`, `_repeated` and `_empty`: lists the checks of spec
  v1.3 §2 refuse;
- `invalid_automated_coverage_above_test`, `invalid_automated_ucb_null`,
  `invalid_automated_ucb_under_crc`, `invalid_automated_band_null`, `invalid_segment_automated_band`,
  `invalid_segment_automated_ucb_null`, `invalid_segment_automated_coverage_above_test` and
  `invalid_segment_automated_ucb_inherited`: `automated` blocks that
  disagree with their test;
- `invalid_automated_differs_from_test` and `invalid_segment_automated_differs_from_test`: every
  option automated, but an `automated` block that is not its test's own numbers;
- `invalid_missing_v1_3_field`, `invalid_segment_missing_automated` and
  `invalid_v1_3_field_in_v1_2`: fields that belong to another spec;
- `invalid_unknown_spec`: a certificate naming `decision-certificate.v1.4`.

v1.3 is frozen (2026-11-12) and this set does not change; `v1.2/invalid_unknown_spec.json`
names v1.3 with v1.2's fields, and a v1.3 verifier refuses it with `spec is not` in its message.

**v1.4.** [`v1.4/`](v1.4/) holds the v1.3 set again with `spec` `decision-certificate.v1.4` and
the v1.4 fields for the error risks (`cost` and every `loss_sum` and `realized_cost` null, `pvalue`
`binomial`, or null under `crc`). Its `mutations/` start from `valid_cost_segments`, a `selective_cost`
certificate. The v1.4 cases:

- `valid_cost_basic`, `valid_cost_segments`, `valid_cost_three_options` and
  `valid_cost_automated_subset`: `selective_cost` over two options (a bad approval costs 5, a missed
  one 1), with a certified and an inherited segment, over three options (`unit` null), and with
  approvals automated only. Each `realized_cost` is exactly its `loss_sum` / (`c_max` · answered);
- `invalid_cost_diagonal_not_zero`, `_c_max_not_largest`, `_entry_above_c_max`, `_not_square`,
  `_row_short`, `_unit_empty` and `_c_max_above_limit`: matrices the checks of spec v1.4 §2 refuse;
  `invalid_cost_fractional_entry`: a cost that is not a whole number (a type error);
  `invalid_cost_equal_off_diagonal`: equal costs under a cost risk;
- `invalid_cost_pvalue_binomial`, `invalid_cost_risk_without_cost`,
  `invalid_cost_under_selective_error`, `invalid_hb_under_selective_error` and `invalid_crc_pvalue`:
  `cost` or `pvalue` that do not pair with `risk`;
- `invalid_realized_cost_under_selective_error`, `_null_under_cost`, `_above_one`,
  `_inherited_segment`, `invalid_segment_realized_cost_null`, `invalid_loss_sum_null_under_cost`,
  `_under_selective_error` and `invalid_segment_loss_sum_inherited`: `realized_cost` and `loss_sum`
  values null where they must not be, or the reverse;
- `invalid_realized_cost_one_ulp_off`, `invalid_segment_realized_cost_one_ulp_off`,
  `invalid_realized_cost_other_loss_sum` and `invalid_loss_sum_above_c_max_answered`: a
  `realized_cost` that is not exactly `loss_sum` / (`c_max` · answered), even by one unit in the last
  place, as a sum taken in another float order would give; `invalid_coverage_not_whole_answered`: a
  `coverage` that rounds to a whole number of answered cases but is not exactly `answered / n`;
- `invalid_automated_realized_cost_differs` and `invalid_automated_loss_sum_off_by_one`: every option
  automated, but an `automated` block (consistent in itself) whose `loss_sum` is not its test's;
- `invalid_selective_cost_in_v1_3`, `invalid_v1_4_field_in_v1_3`, `invalid_missing_v1_4_field`,
  `invalid_automated_missing_realized_cost`, `invalid_segment_missing_realized_cost`,
  `invalid_missing_loss_sum`, `invalid_automated_missing_loss_sum` and
  `invalid_segment_missing_loss_sum`: a risk or
  fields that belong to another spec;
- `invalid_unknown_spec`: a certificate naming `decision-certificate.v1.5`.

v1.4 is frozen (2026-11-12) and this set does not change; `v1.3/invalid_unknown_spec.json`
names v1.4 with v1.3's fields, and a v1.4 verifier refuses it with `spec is not` in its message.

**v1.5.** [`v1.5/`](v1.5/) holds the v1.4 set again with `spec` `decision-certificate.v1.5`, `tenant`
`acme-bank` and `signer` `{"mode": "operator"}`, each signed over the v1.5 bytes for its tenant
(spec v1.5 §3). Every file adds `tenant`, the expected tenant it is verified for, and its `keys` are
that tenant's moded keys (`{"key", "mode": "operator"}`, or `"hosted"` with its `host`); a verifier
runs it with `verify_for_tenant` (spec v1.5 §4). Its `mutations/` (`{tenant, keys, cases}`) start
from `valid_cost_segments` and from `valid_hosted`, whose signer they edit. The v1.5 cases:

- `valid_operator` and `valid_hosted`: one certificate in each signer mode; the hosted one names the
  hosting service's key id in `host`, and its key's entry is `hosted` with the same `host`;
  `valid_tenant_longest`: a 128-character tenant of every allowed character class;
- `valid_earlier_spec_under_operator_key`: a v1.4 certificate (its bare-JCS signature, a flat key
  map) under an expected tenant, accepted because its key is an operator key in the tenant's set;
  `invalid_earlier_spec_under_hosted_key`: the same under a hosted entry, refused;
- `invalid_wrong_tenant`: a certificate for `other-bank` checked for `acme-bank` (check 1);
  `invalid_key_not_in_tenant_set`: a signing key the tenant's set does not list (check 2);
- `invalid_operator_key_on_hosted_cert`, `invalid_hosted_key_on_operator_cert` and
  `invalid_host_mismatch`: a key entry whose mode, or hosted `host`, does not allow the signer (check 3);
- `invalid_v1_5_signature_over_bare_jcs`, `invalid_v1_4_signature_under_v1_5_framing` (a v1.4
  certificate's signature on the same body relabelled v1.5) and `invalid_prefix_for_another_tenant`
  (signed with another tenant in the prefix, the field still `acme-bank`): signatures over the wrong
  bytes (check 4);
- `invalid_missing_tenant` and `invalid_missing_signer`; `invalid_tenant_bad_charset`,
  `invalid_tenant_too_long` and `invalid_tenant_empty`; `invalid_host_not_key_id`,
  `invalid_operator_with_host`, `invalid_hosted_without_host`, `invalid_unknown_signer_mode` and
  `invalid_unknown_signer_field`: `tenant` and `signer` forms spec v1.5 §2 refuses;
- `invalid_v1_5_fields_in_v1_4`: `tenant` and `signer` in a v1.4 certificate;
- `invalid_unknown_spec`: a certificate naming `decision-certificate.v1.6`.

v1.5 is frozen (2026-11-17) and this set does not change; `v1.4/invalid_unknown_spec.json`
names v1.5 with v1.4's fields, and a v1.5 verifier refuses it with `spec is not` in its message.

The v1 and v1.1 sets do not change. `v1.1/invalid_unknown_spec.json` names v1.2 with v1.1's fields;
a v1.2 verifier still refuses it, because its fields are not v1.2's, and its message still contains
`spec is not`.

**Vendoring.** `FIXTURES.sha256` lists the SHA-256 of every v1 fixture file (`sha256sum -c` format);
`v1.1/FIXTURES.sha256` to `v1.5/FIXTURES.sha256` do the same for their sets.
Consumers vendor this directory and `FIXTURES.sha256` together, record the upstream commit, and
check their copy with `sha256sum -c FIXTURES.sha256`.
