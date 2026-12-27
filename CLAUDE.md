# decision-cert

The open `decision-certificate.v1`, `v1.1`, `v1.2`, `v1.3`, `v1.4`, `v1.5`, `v1.6` and `v1.7` specs (frozen), the transparency-log
sidecar spec `decision-cert-inclusion.v1`, the Rust verifier crate (`rust/`), the Python verifier
(`python/`), and the conformance fixtures. See [`README.md`](README.md).

decision-cert depends on nothing else of ours. Consumers pin a released version (up to 0.11.1 on
crates.io, PyPI and npm, later ones on Cloudsmith only, all `decision-cert`) or a git revision. It holds no data and never calls a network service.

## Repo rules

- **Certificates describe a measured process, never guarantee an outcome.** No names, docs or
  messages that promise an outcome; the CI `wording` job enforces this on the public docs.
- **`spec/decision-certificate.v1.md` to `v1.7.md` are frozen**, with their fixture sets (v1.6 also with `fixtures/v1.6-counting/`, v1.7 with `fixtures/v1.7-promotion/`).
  A frozen spec's fields and their meaning never change; additions go in a new `spec` value.
  Corrections and clarifications go in `spec/ERRATA.md` as dated entries, never edits of the
  frozen text. `spec/decision-cert-inclusion.v1.md`, its schema and `fixtures/inclusion-v1/` are
  frozen the same way on owner approval (2026-11-17).
- **Fixtures are never hand-edited.** The positive fixtures and `mutations/` come from the
  reference issuer via `python/tools/gen_positive_fixtures.py` (byte-identical, `--check` in CI); the negatives come from
  `python/tools/gen_negative_fixtures.py`. Any change updates `fixtures/FIXTURES.sha256` and every
  vendored copy in the same change. `fixtures/v1.1/` to `fixtures/v1.7/` and `fixtures/v1.7-promotion/` have their own manifests, written by the positive
  generator.
- **The Rust crate is the oracle.** Never argue a verdict; run the crate. The Python verifier must
  agree with it on every fixture and in the differential test.
- **No data here.** No customer data, no model outputs beyond test material, no private keys.
  Fixtures carry public keys and deterministic test signatures only.
- **Public-facing.** Every file, commit message and PR is public; no internal project names.
- **Merge commits, never squash.** Releases: the owner pushes tag `vX.Y.Z` on `main`;
  `.github/workflows/release.yml` publishes to Cloudsmith, never to a public registry (`scripts/test_release.py`). Never tag or publish from a session unasked.

## Commands

| | |
|---|---|
| `cd rust && cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-features` | what CI runs |
| `cd rust && cargo run --features cli -- verify <cert> --keys <keys>` | the command-line verifier (`python -m decision_cert verify` is the same) |
| `cd rust && cargo deny check` | licence/advisory/source policy (`rust/deny.toml`) |
| `cd python && uv run ruff check && uv run mypy && uv run pytest` | the Python verifier (its oracle test needs cargo) |
| `cd python && uv run python tools/gen_positive_fixtures.py` | regenerate the reference issuer's fixtures (then the negatives, for the manifest) |
| `cd python && uv run python tools/gen_negative_fixtures.py` | regenerate the negative fixtures and `fixtures/FIXTURES.sha256` |
| `cd python && uv run python tools/gen_inclusion_fixtures.py` | regenerate `fixtures/inclusion-v1/` (trees, bundles, consistency documents, trust configurations, `manifest.json`, `INCLUSION.sha256`) from fixed seeds |
| `cd python && uv run python -m decision_cert log init\|append\|checkpoint\|prove\|consistency\|info` / `witness init\|cosign` | the reference log and witness (inclusion v1, file-based, one tenant per log); see `docs/certificates.md` |
| `wasm/build.sh` | build the npm package `decision-cert` (the crate as WebAssembly, wasm-pack `--target nodejs`) into `wasm/dist/`; prints the `.wasm` SHA-256 |
| `node wasm/conformance.cjs wasm/dist fixtures [set ...]` | every fixture set through the WebAssembly build against the Rust tests' verdicts (CI job `wasm`) |
| `cd interop/c2sp && go run . ../../fixtures/inclusion-v1` | the independent check of the inclusion checkpoints with the Go C2SP libraries (CI job `c2sp-interop`, informational) |
| `cd python && uv run python tools/gen_outcome_rule_vectors.py` | regenerate `fixtures/outcome-rule/` (expectations written by hand in the tool, from spec v1.6 §1.1) |
| `cd python && uv run python tools/gen_demos.py` | rewrite `demo/example/` and `demo/DEMOS.sha256` |
| `cd python && uv run python -m decision_cert verify-pack <pack> [--keys <keys>]` | verify an evidence pack ([`docs/evidence-pack.md`](docs/evidence-pack.md)) |
| `cd python && uv run python tools/gen_pack_fixtures.py` | regenerate the evidence-pack fixtures in `python/tests/packs/` from the committed `issued/` certificates (`--issue` re-issues them; never hand-edit) |
