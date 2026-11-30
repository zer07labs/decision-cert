# Cloud KMS Ed25519 signatures over the v1.6 message

This directory holds test material that shows a cloud KMS Ed25519 key can produce a `decision-certificate.v1.6`
signature. The signature is pure Ed25519 over the fixed-size message of spec v1.6 §3:

```
"decision-cert/certificate.v1.6" 0x0A tenant 0x0A SHA-256(JCS(certificate without signature))
```

Rust, Python and the WebAssembly build all accept the result through their usual entry points. The material is one
synthetic certificate, the v1.6 positive fixture `valid_hosted` as it stood when the provider signed, with each
KMS key as its `hosted` signer. The fixture may be regenerated later (the band in `aws/` predates its outward
rounding); the signed bodies here stay as they were signed. Each provider directory contains:

| File | What it is |
|---|---|
| `keys.json` | the KMS public key as a tenant key entry (`mode: hosted`) |
| `<case>.cert.json` | the certificate signed for one case |
| `cases.json` | the provider, key spec and algorithm, the expected tenant, flow, env and check time, and each case's message length and expected verdict |

## The cases

| Case | What was signed | Expected |
|---|---|---|
| `valid` | the §3 message, pure Ed25519 | verifies |
| `wrong_tenant` | the message framed with another tenant | `BadSignature` |
| `wrong_version` | the message framed with `decision-cert/certificate.v1.5` | `BadSignature` |
| `flipped_digest` | the message with one bit of the digest flipped | `BadSignature` |
| `prehash` | the right message, signed Ed25519ph (AWS only: `ED25519_PH_SHA_512`, `MessageType DIGEST`) | `BadSignature` |

## Providers

| | Key spec | Signing algorithm |
|---|---|---|
| `aws/` | `ECC_NIST_EDWARDS25519` | `ED25519_SHA_512`, `MessageType RAW` |
| `gcp/` | `EC_SIGN_ED25519` | pure Ed25519 over the raw message |

The keys that signed this material were scheduled for deletion or destroyed once the cases were written. The
signatures can't be regenerated. Ed25519 signatures are deterministic, but the private keys are gone.

## Commands

```
interop/kms-ed25519/verify.sh [wasm/dist]               # every case through the Rust CLI, the Python CLI and the npm package
cd python && uv run python tools/kms_spike.py --check   # one body per provider, its key id, each message length and expectation
cd python && uv run python tools/kms_spike.py sign aws|gcp   # re-sign with a new key (KMS_SPIKE_AWS_KEY / KMS_SPIKE_GCP_KEY)
```

The KMS key is named only in the environment of the `sign` run. No key name, account or project is written here.
