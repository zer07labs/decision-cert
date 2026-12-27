# Changelog

All notable changes to this repository. The spec (`decision-certificate.v1`, `v1.1`, `v1.2`, `v1.3`, `v1.4`, `v1.5`, `v1.6` and `v1.7`, all
frozen) is versioned separately; this log covers the crate, the verifiers, the fixtures and the docs.

## Unreleased

- **Releases go to Cloudsmith** (`release.yml`): the crate, the Python package and the npm package are uploaded to
  zer07 Labs' own registry and no longer to crates.io, PyPI and npmjs.org. The versions there, up to 0.11.1, stay. The
  README says how to install a later version from this repository. A version the registry already has is refused, and
  each package can be published alone (`target`: `all`, `cargo`, `python` or `npm`). No code, spec or fixture change.

## 0.11.1 — unreleased (tag `v0.11.1` on the merge commit)

An issuer correction and replay vectors; no spec, schema, verifier, verdict or existing fixture change from 0.11.0.
Issuers that count same-second labels should move to 0.11.1, so their counts match spec v1.6 §1.1 as corrected.

- **Outcome-rule vectors** `fixtures/outcome-rule/outcome_rule_vectors.json`: language-neutral replay vectors of spec
  v1.6 §1.1's label-resolution contract (duplicates, reordering, provisional outcomes, corrections, disagreeing source
  events, adjudication, the horizon), for every system that selects a label to replay. The reference counter and the
  independent counter reproduce each one in every arrival order. No rule, verdict or existing fixture changes.
- **Same-second labels** (`spec/ERRATA.md`, 2026-12-20; [V16-36](docs/format-choices.md)): two different settled labels of one source
  event at its latest receipt second contest the unit. The reference counter let the last record read decide; it and the
  independent counter no longer depend on the order of the outcomes. Five vectors added. Every other count, and every
  verifier, is unchanged.
- **Dependencies**: `serde_json` 1.0.157 and `serde` 1.0.230 in the lockfiles (RUSTSEC-2026-0649 and 0650; the yanked
  `serde` 1.0.229 is gone).

## 0.11.0 — 2026-12-04 (tag `v0.11.0`)

`decision-certificate.v1.7` (**frozen** 2026-12-04): challenger attempts beside a certified champion, release trains,
and the delta budget across attempts. v1 to v1.6 are unchanged, and so are their fixtures, counting vectors and
verdicts.

- **Spec and schema** `spec/decision-certificate.v1.7.md` and `.schema.json`: a v1.6 certificate plus `sequential.role`
  (`standalone` or `challenger`), `sequential.challenger` (the champion cited by id, spec, attempt, pre-registration
  digest, experiment id, model release and expiry, and the declared `changes`) and `sequential.budget` (the account
  across attempts in parts per million, `delta` = `debit_ppm` ÷ 10⁶). Signed message: v1.6's with the context string
  `decision-cert/certificate.v1.7`. Reasons: [V17-1 to V17-13](docs/format-choices.md).
- **Verifiers** (Rust, Python, WebAssembly): `verify_attempt` (v1.7 only) and `verify_promotion` (the challenger, its
  champion, `now`; a refusal is `NotPromotable` with its reason, except the challenger's own failure, returned as
  `verify_attempt` gives it), and their document forms (`verifyAttemptDocument`,
  `verifyPromotionDocument`). `verify`, `verify_for_tenant` and `verify_sequential` refuse a v1.7 certificate. The
  command-line verifiers route a v1.7 certificate with `--flow` and `--env` to `verify_attempt`.
- **Fixtures** `fixtures/v1.7/` (57 certificates and 115 schema mutations, `FIXTURES.sha256`) and
  `fixtures/v1.7-promotion/` (28 promotion vectors, `PROMOTION.sha256`), from the reference signing code; every one
  seals `delta` = 0.02. The Python oracle test adds 600 random v1.7 edits, compared message for message.
- **Reference signing**: `certify.sign` signs v1.7, and `certify.champion_citation` copies a champion's citation from its
  signed certificate. Issuance of v1.7 from records is not part of this release.
- **Cloud KMS signers**: `interop/kms-ed25519/gcp/` adds v1.6 certificates signed by a GCP Cloud KMS
  `EC_SIGN_ED25519` key (pure Ed25519, plus three cases refused as `BadSignature`; Cloud KMS has no Ed25519ph),
  checked by `verify.sh` through the Rust, Python and WebAssembly verifiers ([V16-34](docs/format-choices.md)).

## 0.10.0 — 2026-11-30 (tag `v0.10.0`)

`decision-certificate.v1.6` (**frozen** 2026-11-30): a sequential, anytime-valid measurement per (tenant, flow,
environment), counted over the decisions of an attempt. v1 to v1.5 are unchanged, and so are their fixtures and
verdicts.

- **Format review before the freeze.** Each finding that could give two implementations different verdicts is now
  fixed in the spec, the schema and both verifiers, with a negative fixture:
  - `alpha`, δ_c and `tail_level` must be at least 10⁻¹². Below that, the recipe's 19 ÷ level leaves binary64's
    range, and the verifiers did not terminate.
  - A date sum past `9999-12-31T23:59:59Z` is refused. The crate panicked on it, and Python raised a non-verdict
    error.
  - v1.6 dates carry no leap second.
  - The draw compares integers, *bucket* < *r* basis points. It is never a floating-point product.
  - `explore_draws.json` gains a selection boundary at *r* = 51 and unit digest vectors. The Rust tests recompute
    both, the HMAC included.
  - The text now states the expected flow and environment form, says `snapshot_id` is opaque, and drops the
    supported-signer list as a freeze condition. AWS KMS pure Ed25519 was checked with real signatures (`interop/kms-ed25519/`, [V16-33](docs/format-choices.md)).
- `ed25519-dalek` 3 (from 2), which brings `curve25519-dalek` 5.1 and clears RUSTSEC-2026-0620 (the AVX-512
  backend; this crate never enabled it, but the advisory covers every 4.x). No API, fixture or verdict change;
  `cargo deny check` passes for the crate and the wasm build.

- **Spec** `spec/decision-certificate.v1.6.md` and its schema: units (a decision or a business event) and their
  resolution within a resolution window, seven sealed statuses with per-class status counts, re-scoring,
  eligibility, unclassifiable units charged to every class, the mature-prefix stop and the tail after it, the
  reconciliation of draws, the exploration draw (bp2) with its salt commitment and reveal, an optional outcome
  source, and a fixed-size signed message (`… tenant 0x0A SHA-256(JCS(body))`).
- **Verifiers**: `verify_sequential` and `verify_sequential_document` (Rust), `verify_sequential` (Python), and
  `verifySequentialDocument` (npm). Each checks the revealed salt against its commitment and every count
  against the pre-registration. `explore_bucket` and `salt_commitment` are exported from both packages. The npm
  package gains the error names `WrongFlow` and `WrongEnv`.
- **CLI**: `decision-cert verify … --tenant T --flow F --env E` (Rust and Python) verifies a v1.6 certificate.
- **Fixtures**: `fixtures/v1.6/`, and the counting vectors
  `fixtures/v1.6-counting/` from the reference counter `decision_cert.issue.sequential`
  (`tools/gen_counting_vectors.py`, checked in CI).
- **Cloud KMS signers**: `interop/kms-ed25519/` holds v1.6 certificates signed by an AWS KMS Ed25519 key (pure
  Ed25519, plus four cases refused as `BadSignature`, Ed25519ph among them), checked in CI through the Rust, Python
  and WebAssembly verifiers.
- **Statistics review (2026-11-30)** folded into the draft: the null restated as an average over the joint past;
  outcomes by receipt time and after the decision; pre-known units, duplicate cases, unsealed and lost draws and
  erasures charged as errors and limited; a label-resolution contract with adjudication; observable options for
  no-news; bound re-scores with a fidelity sample; the tail monitor (a tripped monitor refuses issuance); a pause
  budget and a maximum window. New fields: `preregistration.{fidelity_sample, adjudication_days, max_window_days,
  pause_budget, tail_level}`, `limits.{duplicates, pre_known, erased}`, `no_news_rule.observable_options`,
  `results[].unsealed`, `labels.{contested, adjudicated}`, `reconciliation.{duplicates, pre_known, erased,
  rescored_untested, fidelity_checked, pauses}`, `tail.{resolved, errors}`; a thirteenth `data_hash` row entry.
  `tail_trips` is exported from both packages. `fixtures/v1.6/` is now 146 documents; the counting
  vectors cover each new rule and its boundaries, and an independent second counter reproduces them.
- **Per-tenant unit key** (owner, 2026-11-30): the business-event unit digest is HMAC-SHA-256 under the tenant's
  unit key over `"decision-cert.unit.v1"` ‖ LF ‖ tenant ‖ LF ‖ business event id, named by the new
  `exploration.unit_key_id` (null under `decision_id` units), replacing the draft's per-subject key. An issuer refuses
  an attempt with no unit key id or with an exclusion ledger keyed under another key id.

## 0.9.1 — 2026-11-20 (tag `v0.9.1`)

Release pipeline only; no code, spec, fixture or verdict change from 0.9.0. The first npm release: 0.9.0's npm
job ran on a self-hosted runner, and npm refuses provenance from one (E422), so 0.9.0 is on crates.io and PyPI
only. The npm job now runs on a GitHub-hosted runner. crates.io and PyPI get 0.9.1 too, so the three stay aligned.

## 0.9.0 — 2026-11-19 (tag `v0.9.0`; crates.io and PyPI only)

A public WebAssembly verifier on npm, so a Node.js service and an auditor offline run the same check as
the Rust crate. Additive: no spec, fixture or verdict changes, and every existing function is unchanged.

- **`verify_document(v, tenant, keys, now)`** (Rust): exactly `verify_for_tenant`, plus the expiry at the
  caller's `now` (`Verified::is_expired`) and the certificate id recomputed from the document, returned
  as separate results in a `DocumentVerdict` (`certificate_id`, `verification`, `expiry`, with the new
  `Expiry { now, expires_at, expired }`), never one yes or no. The crate still reads no clock. A new
  conformance test holds it to the existing verdict on every fixture of v1 to v1.5, with expiry checked
  at each certificate's `fitted_at` and `expires_at`. The Python package is unchanged apart from its
  version: it already has `verify_for_tenant` and `Verified.is_expired`, and the verdicts it must agree
  on are unchanged.
- **The npm package `decision-cert`** (`wasm/`): a thin wasm-bindgen layer over the crate, a separate
  crate so the Rust package gains no dependency, built with wasm-pack `--target nodejs` (no wasm-opt).
  It exports `verifyDocument`, `certificateId`, `verifyBundle`, and the rest of the inclusion checks
  (`verifyConsistency`, `readTrust`, `checkTenants`, `applyPolicy`, `leafHash`, `hashLeafBytes`,
  `verifyInclusionPath`, `verifyConsistencyPath`), with TypeScript types. Documents are passed as JSON
  text and `now` as an RFC 3339 string. A refused certificate carries the `CertError` variant name and
  its message; relay the name (the `WrongTenant` message names the certificate's tenant). The inclusion
  checks return the CLI's verdict lines with the spec's error names.
- **CI job `wasm`**: builds the package with pinned tools (Rust 1.100.0, wasm-pack 0.15.1,
  wasm-bindgen 0.2.130, Node 22.23.4) and runs every fixture set (v1 to v1.5 with their mutations, and
  every inclusion-v1 case) through it in Node with `wasm/conformance.cjs`, comparing each verdict with
  the one the Rust tests expect and printing a count per set; it also checks the package's files
  (`npm pack --dry-run`), its LICENSE and version, and `cargo deny` for `wasm/`.
- **Release**: an `npm` job (environment `npm`) builds the same way, runs every fixture set, and runs
  `npm publish --access public --provenance`; the `target` input is now `all`, `crates-io`, `pypi` or
  `npm`. The `.wasm`'s SHA-256 is in the job summary and log, and the readback installs the tagged
  version fresh from npm, checks that its `.wasm` has the published digest, and verifies the v1.5
  fixtures with it.

## 0.8.0 — 2026-11-19 (tag `v0.8.0`)

- **`chrono` replaced by `time`** (#66; RUSTSEC-2026-0543, `chrono` unmaintained). The RUSTSEC-2026-0543 ignore is
  removed from `rust/deny.toml`. Timestamps accepted and refused, error messages and every verifier line are
  unchanged on every fixture set; no fixture changed. The Python verifier is unchanged.
- **Breaking for Rust callers** (ships in the next minor release): the time type is now `time::UtcDateTime`,
  re-exported as `decision_cert::UtcDateTime`.
  - `timestamp(&str)` returns `Result<UtcDateTime, CertError>` (was `Result<chrono::DateTime<chrono::Utc>, CertError>`).
  - `Verified::expires_at` is a `UtcDateTime` (was `chrono::DateTime<chrono::Utc>`).
  - `Verified::is_expired(now)` takes a `UtcDateTime` (was `chrono::DateTime<chrono::Utc>`); `UtcDateTime::now()`
    replaces `Utc::now()`.
  - A leap second (`HH:MM:60Z`, still accepted at the end of any minute) reads as the last nanosecond of second 59
    (`chrono` stored it as a second 59 with an extra second of nanoseconds). Ordering against every time of
    whole seconds, and so `is_expired` with a `--now` time, is unchanged; only a `now` of exactly
    `HH:MM:59.999999999` on that minute now counts as expired.
  - Migrating: a Rust caller that passes `chrono::Utc::now()` (or any `chrono` time) to `is_expired`, or reads
    `expires_at` as a `chrono` type, passes or reads a `decision_cert::UtcDateTime` instead, for example
    `v.is_expired(decision_cert::UtcDateTime::now())`, when it moves to the release with this change. JSON and CLI
    output are unchanged, so callers of the CLI or the Python package need no change.

## 0.7.0 — 2026-11-17 (tag `v0.7.0`)

Inclusion v1: frozen, verified, logged. A certificate can now carry proof that it sits in its tenant's transparency
log, checked by both verifiers; the certificate specs (v1 to v1.5), their fixtures and verdicts are unchanged, and
`verify(cert, keys)` keeps its meaning.

- **`decision-cert-inclusion.v1` frozen** (2026-11-17, owner approval, #65): leaves, C2SP checkpoints cosigned by
  the tenant's witnesses, inclusion bundles and consistency proofs, with `fixtures/inclusion-v1/`.
- **Both verifiers** check bundles and consistency proofs with the same error names (`verify-bundle`,
  `verify-consistency` in both CLIs), including the backfilled mark (#59, #61, #63).
- **The issuer's side** (`certify --leaf-out`, bundling) and **a reference log and witness** (`log`, `witness`)
  in the Python package (#62, #64). No new dependency in either package.
- **`c2sp-interop`**: an informational CI check of the inclusion fixtures against independent Go C2SP libraries
  (0 disagreements at the freeze).
- **`cargo deny`**: RUSTSEC-2026-0543 (`chrono` unmaintained; no known vulnerability) is ignored with a re-check
  date of 2027-02-28 (#67); replacing `chrono`, with RFC 3339 behaviour byte-identical across every fixture set,
  is tracked in #66.

The entries below, from 0.6.0 to this release, give the detail.

- **`decision-cert-inclusion.v1` frozen** (owner approval 2026-11-17):
  the text and its schema move from `spec/drafts/` to
  [`spec/decision-cert-inclusion.v1.md`](spec/decision-cert-inclusion.v1.md) and
  [`spec/decision-cert-inclusion.v1.schema.json`](spec/decision-cert-inclusion.v1.schema.json) (the schema's `$id`
  with them), with editorial changes only: no member, form, check or error name changes. Corrections from now on go
  in `spec/ERRATA.md`. The generator's `fixtures/inclusion-v1/manifest.json` names the frozen path in its `draft`
  member (so the manifest and `INCLUSION.sha256` change); every other fixture is byte-identical. Docs, the README, code comments and CLI help no longer call it a draft.
- **`interop/c2sp/` and the CI job `c2sp-interop`**: an independent check of `fixtures/inclusion-v1/` with the Go
  C2SP libraries (`golang.org/x/mod/sumdb/note` for signed notes and Ed25519 log signatures,
  `github.com/transparency-dev/formats` for `cosignature/v1` and checkpoint bodies), pinned in its own `go.mod` and
  `go.sum`. It verifies the log signature and witness cosignatures of every checkpoint the manifest accepts, and
  that the library refuses the signature cases the manifest refuses, with the same error name. Informational
  (`continue-on-error`); no change to the Rust or Python packages.
- **Inclusion v1 (draft), the Rust verifier**: a new
  module `decision_cert::inclusion`, additive, no new dependency, following the then unfrozen draft
  (now [`spec/decision-cert-inclusion.v1.md`](spec/decision-cert-inclusion.v1.md)). RFC 9162
  hashing and proofs (`hash_leaf_bytes`, `node_hash`, `root_hash`, `audit_path`, `consistency_path`,
  `verify_inclusion_path`, `verify_consistency_path`), leaf forms and the JCS leaf hash (`Leaf`,
  `leaf_hash`), C2SP checkpoints and `cosignature/v1` (`parse_checkpoint`, `c2sp_key_hash`,
  `cosignature_message`), the log trust configuration (`LogTrust::from_json`, `check_tenants`), the
  consumer's checks in §10's order with §14's error names (`verify_bundle`, `verify_consistency`,
  `ErrorName`, `InclusionError`), `t_proven` as the `m`-th earliest counted cosignature time, the policy
  (`apply_policy`), and an I-JSON reader that refuses repeated member names (`parse_ijson`). Tested on
  the RFC 6962 reference vectors and every index and size pair of trees of 1 to 9 leaves.
- The CLI gains `decision-cert verify-bundle <bundle> --trust <config>` and
  `decision-cert verify-consistency <doc> --trust <config>`: one JSON verdict line on stdout, exit 0
  accepted, 1 refused (with the error name), 2 unreadable or a malformed configuration. The existing API,
  `verify`, and every fixture are unchanged.
- **Inclusion v1 (draft), the Python verifier** (Phase 3): `decision_cert` gains the same checks with
  the same names (`parse_ijson`, `Leaf`, `leaf_hash`, `parse_checkpoint`, `LogTrust`, `check_tenants`,
  `verify_bundle`, `verify_consistency`, `InclusionVerdict`, `ConsistencyVerdict`, `ErrorName`,
  `InclusionError`, `Policy`, `apply_policy`, `PolicyOutcome`), reusing its JCS, Ed25519, base64 and key
  ID code, with no new dependency. `python -m decision_cert verify-bundle` and `verify-consistency`
  print the same line with the same exit codes as the Rust CLI.
- **`fixtures/inclusion-v1/`**, written from fixed seeds by `python/tools/gen_inclusion_fixtures.py`
  (`--check` in CI): 231 files and 301 manifest cases, with expectations from the cases' construction.
  CI checks both verifiers against every case, and both CLIs against each other on every document and on
  random trees.
- **Inclusion v1 (draft), the issuer's side** (Phase 4): the reference issuer's `certify --leaf-out`
  writes each certificate's leaf record (`{"certificate_id", "leaf", "leaf_hash"}`, JSON Lines) for the
  tenant's log to append; `python -m decision_cert bundle --certificate --leaf-index --proof --checkpoint
  --trust --out` builds the leaf from the certificate, checks the bundle as `verify-bundle` does, and
  writes it as its JCS bytes (exit 3 while no cosigned checkpoint includes the leaf yet); and
  `python -m decision_cert log backfill --tenant --leaf-out` writes the leaf records of older
  certificates (v1 to v1.5) in §12's order, refusing another tenant's v1.5 certificate. Backfilled
  leaves carry no mark and get no early time evidence. Python API: `certificate_leaf`, `leaf_record`,
  `leaf_records_text`, `backfill_order`, `backfill_records`, `bundle_certificate`, `bundle_bytes`,
  `NotYetInCheckpoint`. No new dependency; the inclusion generator builds its certificate leaves with
  `certificate_leaf`, and every fixture is byte-identical. Documented in `docs/certificates.md`.
- **Inclusion v1 (draft): backfilled certificates are marked** (owner, 2026-11-17), with every leaf and
  leaf hash unchanged. `log backfill`'s leaf records carry `"backfilled": true` (`leaf_record(...,
  backfilled=True)`; issued records have no such member). The bundle gains an OPTIONAL `backfilled`
  (`true` only, beside a certificate leaf; anything else is `bundle_form`), written by `bundle
  --backfilled` or `--leaf-record` (`bundle_certificate(..., backfilled=True)`). The log trust
  configuration's log entries gain an OPTIONAL `started_at` (a time; otherwise `trust_form`). For a
  certificate leaf the verdict, in both verifiers, gains `backfilled` and `backfilled_by` (`bundle`,
  `started_at`, in that order): a mark, never a refusal. Rust: `TrustedLog::started_at`,
  `InclusionVerdict::backfilled_by` and `backfilled()`. `fixtures/inclusion-v1/`: 253 files and 323
  cases (22 new); the existing documents are byte-identical, and the expected verdicts of certificate
  leaves gain `"backfilled": false, "backfilled_by": []`.

- **Inclusion v1 (draft): the reference log and witness** (Phase 5): file-based, one tenant per log,
  in the C2SP `tlog-tiles` layout. `python -m decision_cert log init`, `info`, `append`, `checkpoint`,
  `prove` and `consistency` (beside `log backfill`), and `witness init` and `cosign`. `log append` keeps
  each record's `backfilled` mark in the log's own records and refuses another tenant's leaves; the
  first append sets the log's `started_at`, which `log info` prints in a ready trust entry; `log
  checkpoint` signs on the cadence (hourly by default); `log prove` exits 3 until a checkpoint includes
  the leaf; `witness cosign` refuses `size_regression`, `split_view` and a larger tree without a
  consistency path. Python API: `FileLog`, `FileWitness`, `LogError`, `NotIncludedYet`,
  `log_signature_line`, `cosignature_line`, `trust_config`. No new dependency. The inclusion generator
  builds acme-bank's log through `FileLog`; every fixture is byte-identical. CI runs the end-to-end test
  (init to verify in both CLIs, consistency, a forked log refused) as its own step in the `python` job.

## 0.6.0 — 2026-11-17 (tag `v0.6.0`)

Spec v1.5: frozen, verified, issued. Verifiers accept v1 to v1.5; v1 to v1.4 certificates, fixtures and
verdicts are byte-identical, `verify(cert, keys)` keeps its meaning for them, and the issuer's default stays v1.2.

- **Spec v1.5 frozen** (2026-11-17, owner go, #55): the `tenant` and `signer` fields, the tenant-bound
  signature, `verify_for_tenant` with moded trusted keys in both verifiers, the issuer's `--tenant` and
  signer mode, and `fixtures/v1.5/`.
- **Evidence packs** and **`verify-pack`**, with the procedure re-run (`decision_cert.issue.recompute`).
  A pack carries no expected tenant, so `verify-pack` refuses v1.5 certificates for now.
- **Design records** (docs only): the owner's answers for the transparency log (#28) and the auditor
  attestation (#29) (#54). Nothing in them is built.
- The README, CLAUDE.md, roadmap and docs reference the frozen v1.5 spec and 0.6.0.

The entries below, from 0.5.0 to this release, give the detail.

- **Spec v1.5 frozen: tenant binding and a hosted signer** (2026-11-17, owner go,
  [`spec/decision-certificate.v1.5.md`](spec/decision-certificate.v1.5.md)). v1.4 plus `tenant` and
  `signer` (`{"mode": "operator"}` or `{"mode": "hosted", "host": <key id>}`). A v1.5 signature is over
  `"decision-cert/certificate.v1.5" 0x0A tenant 0x0A JCS(body)`, built with the tenant the verifier
  expects. `certificate_id` is unchanged.
  - Both verifiers: `verify_for_tenant(cert, tenant, keys)` with moded trusted keys
    (`tenant_keys_from_json`: a bare public key is an operator key, or `{"key", "mode", "host"}`),
    checks 1 to 4 (tenant, key in the tenant's set, key mode and host, signature), the errors
    `WrongTenant` and `KeyMode`, and `Verified::tenant` / `signer`. A v1 to v1.4 certificate under an
    expected tenant is accepted under an operator key only. `verify(cert, keys)` keeps its meaning for
    v1 to v1.4 and refuses a v1.5 certificate. Both CLIs take `--tenant`.
  - The issuer: `--spec decision-certificate.v1.5 --tenant <id> [--signer-mode hosted --host <key id>]`;
    the default stays v1.2.
  - `decision-certificate.v1.5.schema.json`, and `fixtures/v1.5/` (108 files and its mutations), with the
    tenant, key-mode and framing negatives. v1 to v1.4 fixtures and the v1 manifest are byte-identical.
- **Evidence packs** (`decision-evidence-pack.v1`, [`docs/evidence-pack.md`](docs/evidence-pack.md)): one
  tenant's certificates, the trusted keys, where the measured cases live (and optionally the cases, the
  members of `data_hash`), and a manifest with every file's sha256, as a directory or a tar. Versioned
  additively. `python -m decision_cert verify-pack` (and `decision_cert.verify_pack`) checks the layout,
  the manifest, the hashes, each certificate against the caller's or the pack's keys, the cases against
  `data_hash`, and, with the `issue` extra, re-runs the procedure on the cases and compares every
  measured figure (`decision_cert.issue.recompute`). Synthetic fixture packs in `python/tests/packs/`
  from `tools/gen_pack_fixtures.py` (`--check` in CI). The verifier bounds what it reads (1 GiB in all,
  256 MiB a member, 10,000 entries by default; `--max-total-bytes`, `--max-member-bytes`,
  `--max-members`), checked while reading; a pack over a limit, or truncated, corrupt or unreadable, is
  exit 2 with a message. A manifest that repeats a key is rejected. Without `--keys` the trusted-keys
  check reports `warn` and the verdict says the pack is consistent with its own keys only.
- **The method write-up is published** (#26, owner go 2026-11-16): `docs/drafts/method.md` moves to
  `docs/method.md`, without its DRAFT banner, and is brought up to date with the frozen v1.1 to v1.4
  specs: the per-test start, the refusal floor, segments and the mix, `cannot_tell`, the v1.3
  automated options, the v1.4 cost risk, expiry, the histogram's withholding rule, the frozen
  `certificate_id`, and the limits.

## 0.5.0 — 2026-11-12 (tag `v0.5.0`)

Specs v1.3 and v1.4: frozen, verified, issued. Verifiers accept v1 to v1.4; v1 to v1.2 certificates,
fixtures and verdicts are byte-identical, and the issuer's default stays v1.2.

- **Specs v1.3 and v1.4 frozen** (2026-11-12, founder go). Their status lines, the fixture notes and
  the docs no longer say "not frozen"; corrections now go in `spec/ERRATA.md`.
- **v1.4, the cost risk `selective_cost`** (#44): Hoeffding-Bentkus Learn-then-Test on the mean
  normalised cost of the answered cases; equal costs are byte-identical to the error test.
- **Whole-number costs and `loss_sum`** (#45, #46): exact integer checks replace float comparisons.
- **The exact coverage check** (#46): every v1.4 test's `coverage` must equal `answered / n` exactly,
  with `answered` recovered as the nearest whole number (n at most 2⁵³), so `realized_cost` is
  checked against `loss_sum` with no tolerance.
- **The HB statistics** (`stats.py`: `cost_start`, `cost_ltt`, the Hoeffding-Bentkus p-value) and the
  **cost study** (`spec/drafts/cost-study.md`, 648 cells, valid everywhere).
- The README, CLAUDE.md, roadmap and docs reference the frozen v1.3 and v1.4 specs and 0.5.0.
- **Release readback** (`release.yml`, job `readback`): after both publishes, a fresh install from PyPI
  and a fresh build from crates.io each check all 84 `fixtures/v1.4/` files against their verdicts.

The entries below, from 0.4.0 to this release, give the detail.

- **Spec v1.4 (not frozen): whole-number costs and `loss_sum`** (#45). Cost matrix entries and
  `c_max` are integers (`unit` names the scale; `c_max` at most 10⁶), and each test, segment and
  `automated` block states `loss_sum`, the exact sum of its answered cases' costs. `realized_cost` must
  be exactly `loss_sum / (c_max · answered)`, and with every option automated the `automated` sums
  must equal their test's as integers. Before, those equalities compared float sums whose last bit
  depended on summation order, so a correct issuer summing differently from ours would have written
  certificates every verifier refused (found when #44's first CI run caught our own issuer doing it).
  The statistics are unchanged. The v1.4 fixtures are regenerated with 14 new cases (84 files); v1
  to v1.3 are byte-identical.

- **Spec v1.4: the cost risk `selective_cost`, implemented, not frozen**
  (`spec/decision-certificate.v1.4.md`). Both verifiers accept `decision-certificate.v1.4`, and the
  issuer writes it with `--spec decision-certificate.v1.4`; the default stays v1.2.
  - `--cost DECISION=COSTS.json` certifies the mean normalised cost of the answered cases with
    Hoeffding-Bentkus Learn-then-Test. Equal off-diagonal costs give `selective_error`, byte-identical
    to the certificate issued without a cost (a required test).
  - New fields `cost`, `pvalue` and `realized_cost` (per test and per `automated` block), with
    their checks in both verifiers. Reader: `cost()`.
  - A new fixture set, `fixtures/v1.4/` (70 files and its mutations); v1 to v1.3 certificates,
    fixtures and verdicts are byte-identical. `joint_cost` and a betting p-value stay draft.
  - `spec/drafts/cost-study.md`: the label study (648 cells, valid everywhere), and
    `docs/certificates.md` guidance on when a cost matrix pays and on small-`n_cal` certificates.

- `python/tools/study_start.py` and `spec/drafts/s1-start-study.md`: where the `ltt` fixed sequence
  starts, on small tests (n 250–1,000, alpha = delta = 0.1). Four start rules across four synthetic
  worlds; all are valid, and the reference issuer's argmin-p start is the most powerful. It suggests
  keeping the start and adding `n_cal` guidance; nothing is decided and no spec or issuer changes.

- **Spec v1.3 (not frozen), follow-up.** §1.6 says outright that `automated.ucb` is not a bound and
  can exceed `alpha`. Both verifiers now refuse a certificate whose `automate_options` names every
  option but whose `automated` blocks differ from their tests' numbers (two new fixtures in
  `fixtures/v1.3/`). The issuer refuses a `cannot_tell` value that is not a number or null, under
  every spec; such input had no defined meaning before.

- **Spec v1.3: C1 and P1, implemented, not frozen** (`spec/decision-certificate.v1.3.md`). Both
  verifiers accept `decision-certificate.v1.3`, and the issuer writes it with `--spec
  decision-certificate.v1.3`; the default stays v1.2.
  - **C1:** `data_hash` also binds each case's `cannot_tell` value.
  - **P1:** `automate_options` (`--automate-options DECISION=OPTION[,OPTION]`, default every option) and, for each test,
    `automated`: the answered share and the error among the cases whose top option is automated.
    These numbers are descriptive; the bound at `alpha` still covers every answered case.
  - Readers: `automate_options()` and `automated_for(segment)`. A new fixture set,
    `fixtures/v1.3/` (41 files and its mutations).
  - v1, v1.1 and v1.2 certificates, fixtures and verdicts are byte-identical. F1, R1, K1, U1, S1
    and M1 stay draft.

- **Issuer: unlabelled rows under `--audit sample`** (#37). **Behaviour change:** a row scored for
  the decision that logs a propensity above 0 (the audit selected it) but has no label is refused,
  with the count, so inputs that log the rate on every row of the window, selected or not, now
  refuse: log it only on selected rows. Other scored rows without a label are skipped as before, now
  counted in the diagnostics (`n_skipped_unlabelled`) and reported on stderr. Certificates and
  fixtures are unchanged.

- **Docs: how many labelled cases** (`docs/certificates.md`): the arithmetic floor of an `ltt` and
  a `crc` test at `alpha` 0.05, 0.10 and 0.20 (`delta` 0.10), in labelled rows by coverage, with the
  issuer's half split counted.
- **Issuer: a label-budget warning.** `certify` warns when an `ltt` test has fewer threshold-split
  cases than the fewest that can pass with no errors (`budget_notes`). It never changes the method.
- **Docs: model validation** (`docs/model-risk.md`, new): certificate fields mapped to the headings
  of a model validation, and what a certificate does not give.
- **Docs: selective labels** (`docs/credit-approval.md`): an audit sample for credit, with the
  label source, how the sample is drawn, its size, and v1.2's uniform-propensity limit.

## 0.4.0 — 2026-11-09 (tag `v0.4.0`)

Spec v1.2: frozen, verified, issued. Verifiers accept v1, v1.1 and v1.2; v1 and v1.1 certificates
and fixtures are unchanged.

- **Spec v1.2 frozen** (2026-11-08) with its two items, the histogram (#25) and the `dr` map (#24).
- **Spec v1.2, the confidence histogram** (#25):
  `spec/decision-certificate.v1.2.md` and its schema. New fields `confidence_bins` and
  `confidence_histogram` (top level and per segment, nullable when withheld): each test's
  threshold-split cases per confidence bin, on bins chosen without the threshold split. The
  procedure is v1.1's. §4 defines a label-free shift score (Pearson's chi-square test of
  homogeneity against the stored histogram), §5 what it does not show, §6 its size, binning and
  privacy limits. Evidence: `spec/drafts/h1-histogram-study.md` (`python/tools/study_histogram.py`).
- **Verifiers accept v1, v1.1 and v1.2.** New constant `SPEC_V1_2`; `SPECS` has three entries. A
  v1.2 certificate must carry the v1.2 fields and a v1 or v1.1 one must not; v1.2 histograms must
  match the bins and sum to their test's `n`. The unknown-spec message now names all three specs, and
  a certificate whose fields belong to another spec is refused as "spec is not consistent with the
  fields", so `fixtures/v1.1/invalid_unknown_spec.json` keeps its verdict and message.
- **Monitoring functions** in both verifiers, kept in lockstep by the differential test:
  `Histogram::of` / `Histogram.of`, `bin_of`, `shift_score`, `chi2_sf`, and
  `Verified::confidence_bins` and `histogram_for`.
- **The issuer writes v1.2** with 20 quantile bins from the temperature split, and withholds the
  histogram of a test with fewer than `certificate.histogram_min_n` cases (default 30), and the
  remainder's when subtracting the published inherited segments' would reveal fewer cases than that.
  `--spec decision-certificate.v1.1` writes the same test without it. The package carries the v1.2
  schema.
- **`fixtures/v1.2/`**: the v1.2 conformance set and its manifest, from `gen_positive_fixtures.py`.
  The v1 and v1.1 sets are byte-unchanged.
- `docs/certificates.md`, `docs/conformance.md` and `docs/drafts/method.md`: monitoring with the
  histogram, its limits, and the v1.2 fixtures.
- **Spec v1.2, the `dr` calibration map** (#24): `kind: "dr"`, softmax(a · scores + b), with params
  `a` (> 0) and `b0` to `b<k−1>`, and a required `label_budget`: the cases the map was fitted on, from a
  recalibration set disjoint from both splits, which `data_hash` also covers. No new field. v1.2
  verifiers check the params of both kinds v1.2 defines, and leave other kinds to consumers.
- **Applying a map** in both verifiers, kept in lockstep by the differential test:
  `probabilities` and `confidence` (free functions over a `calibration_map`), `MAP_KINDS`, and
  `Verified::probabilities` / `Verified::confidence`. New Rust example `probabilities`.
- **The issuer fits `dr` maps**: `--map dr --recal-data … --prior …` (v1.2 only; the recalibration
  set must not share a case with the calibration cases).
- `docs/credit-approval.md`: a profile for automating part of a credit-approval decision. It is the
  v1.2 spec applied as is: the error target is chosen and the coverage measured, with the shift score
  as a drift alarm.
- **`fixtures/v1.2/`** gains seven map fixtures (`valid_dr_map`, `valid_other_map_kind`,
  `invalid_dr_*`, `invalid_temperature_*`); its earlier files are byte-unchanged.

## 0.3.0 — 2026-11-08 (tag `v0.3.0`)

Spec v1.1: frozen, verified, issued. Verifiers accept v1 and v1.1; v1 certificates and fixtures are
unchanged.

- **Spec v1.1 frozen** (2026-11-08): `spec/decision-certificate.v1.1.md` and its schema. The fields
  are v1's. One procedure change: each test starts the threshold grid at the best cut on its own
  temperature-split cases. Clarifications: the refusal floor, mix dependence, the label budget,
  monitoring without labels and its limits, and the v1 errata folded in. A `dr` map kind is left for
  v1.2.
- **Verifiers accept both specs.** The Rust crate and the Python verifier accept
  `decision-certificate.v1` and `decision-certificate.v1.1`; new constants `SPEC_V1_1` and `SPECS`
  (`SPEC` is still v1's id). The "not a valid" error now reads "certificate is not a valid decision
  certificate: …".
- **The issuer writes v1.1** with the per-test start; `spec="decision-certificate.v1"` (CLI
  `--spec`) issues by the v1 procedure. `stats.grid` is now `cuts_of` and `start`, and `grid` keeps
  its v1 meaning. The package carries both schemas.
- **`fixtures/v1.1/`**: the v1.1 conformance set and its own manifest, from
  `gen_positive_fixtures.py`. The v1 fixtures and `fixtures/FIXTURES.sha256` are byte-unchanged.
- `docs/certificates.md`: how many labelled cases (guidance table), segments and a changing mix,
  and monitoring without labels.

- `python/tools/study_shift.py` and `spec/drafts/o2-shift-study.md`: which shifts a label-free score
  can see; recommendation for O2 (no shift-score field; monitor the answered share against
  `coverage`; state what label-free monitoring cannot see). Not decided.
- `python/tools/study_mix.py` and `spec/drafts/o3-mix-study.md`: thresholds under a shift in the
  segment mix; recommendation for O3 (no new mechanism; v1 segments are conditional tests; state
  the remainder's mix dependence). Not decided.
- `python/tools/study_budget.py` and `spec/drafts/o4-budget-study.md`: how many labelled cases an
  `ltt` certificate needs, by model quality and alpha. Recommendations for O4 (no new field,
  guidance only) and O5 (defer to v1.2) in the v1.1 draft; not decided.
- v1.1 draft: O1 decided (per-test grid start, v1's cuts), with a decision log. v1.1 stays
  unfrozen until O2–O5 are settled or deferred to v1.2.
- `python/tools/study_grid.py` and `spec/drafts/o1-grid-study.md`: a deterministic simulation
  study of the threshold grid on small tests (v1.1 draft O1), reporting validity (violation rate,
  90th and 95th percentile error) alongside power. It suggests a per-test start and no coarse grid;
  nothing is decided.
- `spec/drafts/decision-certificate.v1.1.md`: a draft of v1.1 with every item open (threshold grid
  for small tests, shift score, segment-conditional thresholds, label budget, a `dr` map kind).
  Nothing is frozen; verifiers and the issuer are unchanged.
- Issuer regression tests pinning v1's grid behaviour: a set with no passing cut abstains on
  everything, and a failing start cut stops the sequence.
- `docs/drafts/method.md`: when nothing passes, abstaining is the result.

- `demo/bank-marketing/` and `demo/bank-marketing-crc/`: the first demo certificates on a public
  dataset (UCI Bank Marketing, CC BY 4.0), issued with the released 0.2.0 issuer and the demo key,
  each with the model's manifest; `python/tools/demo_bank_marketing.py` rebuilds the inputs. CI
  verifies every demo with `--now` inside its validity window and checks `manifest_hash` against
  `model.json`.

## 0.2.0 — 2026-11-07 (tag `v0.2.0`)

The reference issuer moves here. The verifiers, the spec and the fixtures are unchanged; the Rust
crate is republished at the same version for lockstep.

- **The reference issuer**, `decision_cert.issue`, as the optional extra `decision-cert[issue]`
  (numpy, scipy, jsonschema, PyYAML): `python -m decision_cert.issue keygen | certify | verify`, the
  Learn-then-Test and conformal-risk-control statistics, and the few-label `dr` recalibration
  functions (not part of spec v1). Certificates it issues name `{"tool": "decision-cert"}`.
- `python/tools/gen_positive_fixtures.py`: the reference fixtures, regenerated byte-identical; CI
  checks them.
- `demo/`: the demo signing key's public half, and `demo/example/`, the quickstart certificate (the
  conformance fixture `valid_basic`, split into certificate and keys).
- README: a one-line verify quickstart, run in CI.
- `docs/drafts/method.md`: a draft write-up of the method.

## 0.1.0 — 2026-11-07 (tag `v0.1.0`)

First release: the crate on crates.io and the Python verifier on PyPI, both as `decision-cert`.


- `decision-certificate.v1` spec and JSON Schema (frozen 2026-10-25).
- `decision-cert` Rust crate: `verify` (schema, trusted key, strict Ed25519 signature), `canonical`
  (RFC 8785), `certificate_id`, `key_id`, `Verified::threshold_for`, `Verified::is_expired`,
  `Verified::temperature`.
- Conformance fixtures: valid and invalid signed certificates with their canonical bytes, ids and
  verdicts, and a set of schema-invalid mutations every verifier must reject.
- Python verifier (`python/`, module `decision_cert`): a port of the crate's `verify`,
  `threshold_for`, `is_expired`, `canonical`, `certificate_id` and `key_id`, depending only on
  `rfc8785` and `cryptography`. Passes the same fixtures, and agrees with the crate on a few hundred
  edited, re-signed certificates in CI.
- Six negative fixtures (small-order key, small-order `R`, non-canonical `S`, timestamp with an
  offset, boolean as number, float as integer), their generator, and `fixtures/FIXTURES.sha256`.
- `decision-cert verify <cert.json> --keys <keys.json> [--now <ts>]`: a command-line verifier in
  Rust (feature `cli`) and Python (`python -m decision_cert verify`), same exit codes and output;
  `timestamp` is now public in the crate.
- `docs/conformance.md` (how another verifier proves agreement) and `spec/ERRATA.md` (dated
  clarifications; the frozen text is never edited).
- crates.io readiness: package metadata and a `cargo publish --dry-run` check in CI (not published).
- Repository docs: README for outside readers, `CONTRIBUTING.md`, `SECURITY.md`, this changelog, and
  a dated implementations note under the frozen spec.
