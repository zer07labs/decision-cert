"""Sign the v1.6 message for one synthetic certificate with a cloud KMS Ed25519 key, and write the
public key, the signed certificates and their expected verdicts to `interop/kms-ed25519/<provider>/`.

The certificate is the v1.6 positive fixture `valid_hosted` (synthetic, made by the reference issuer)
with the KMS key as its hosted signer. Five cases are signed per provider:

  valid            the spec v1.6 §3 message, pure Ed25519                       -> verifies
  wrong_tenant     the same, framed with another tenant                         -> BadSignature
  wrong_version    the same, framed with "decision-cert/certificate.v1.5"       -> BadSignature
  flipped_digest   the same, with one bit of the digest flipped                 -> BadSignature
  prehash          the right message, signed Ed25519ph (AWS ED25519_PH_SHA_512) -> BadSignature

The KMS key is named by an environment variable, never written anywhere: KMS_SPIKE_AWS_KEY (a key id
or ARN; credentials and region from the usual AWS environment) or KMS_SPIKE_GCP_KEY (the full
`projects/.../cryptoKeyVersions/N` name; credentials from gcloud). Only public keys, signatures and the
synthetic certificate are written.

  uv run python tools/kms_spike.py sign aws|gcp     calls the KMS and writes the case files
  uv run python tools/kms_spike.py --check          checks each provider's written files against one
                                                    another: one body for every case, the key id from
                                                    the public key, each message length and expectation
                                                    rebuilt from that body (no network; the signatures
                                                    are checked by the verifiers, interop/kms-ed25519/
                                                    verify.sh). The body is the fixture as it stood when
                                                    the provider signed; the fixture may have been
                                                    regenerated since, and the keys are gone.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from decision_cert.issue.certify import CONTEXTS, SPEC_V1_6, b64url, canonical, key_id

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "fixtures" / "v1.6" / "valid_hosted.json"
OUT = ROOT / "interop" / "kms-ed25519"
OTHER_TENANT = "other-bank"
OTHER_CONTEXT = "decision-cert/certificate.v1.5"
PROVIDERS = {
    "aws": {"key_spec": "ECC_NIST_EDWARDS25519", "algorithm": "ED25519_SHA_512 (MessageType RAW)"},
    "gcp": {"key_spec": "EC_SIGN_ED25519", "algorithm": "EC_SIGN_ED25519 (pure Ed25519)"},
}
CASES = ["valid", "wrong_tenant", "wrong_version", "flipped_digest", "prehash"]


def template() -> dict[str, Any]:
    t: dict[str, Any] = json.loads(TEMPLATE.read_text())
    return t


def body_for(pub_raw: bytes) -> dict[str, Any]:
    """The synthetic certificate without its signature, signed by the KMS key as its hosted signer."""
    cert = {k: v for k, v in template()["certificate"].items() if k != "signature"}
    cert["signer_key_id"] = key_id(Ed25519PublicKey.from_public_bytes(pub_raw))
    return cert


def message(body: dict[str, Any], case: str) -> bytes:
    """The bytes signed for `case`: the spec v1.6 §3 message, or one framed or digested wrongly."""
    assert body["spec"] == SPEC_V1_6
    context = OTHER_CONTEXT if case == "wrong_version" else CONTEXTS[SPEC_V1_6]
    tenant = OTHER_TENANT if case == "wrong_tenant" else body["tenant"]
    digest = bytearray(hashlib.sha256(canonical(body)).digest())
    if case == "flipped_digest":
        digest[0] ^= 0x01
    return f"{context}\n{tenant}\n".encode() + bytes(digest)


def run(cmd: list[str]) -> bytes:
    p = subprocess.run(cmd, capture_output=True, check=False)
    if p.returncode != 0:
        # The command line names the key (from the environment), so only the tool and the error are shown.
        sys.exit(f"{cmd[0]} {cmd[1]} {cmd[2]} failed: {p.stderr.decode(errors='replace').strip()[-400:]}")
    return p.stdout


def raw_from_spki(der_or_pem: bytes) -> bytes:
    load = serialization.load_pem_public_key if der_or_pem.startswith(b"-----") else serialization.load_der_public_key
    pub = load(der_or_pem)
    assert isinstance(pub, Ed25519PublicKey), "the KMS key is not Ed25519"
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Aws:
    def __init__(self) -> None:
        self.key = os.environ["KMS_SPIKE_AWS_KEY"]

    def public_key(self) -> bytes:
        out = run(["aws", "kms", "get-public-key", "--key-id", self.key, "--output", "json"])
        meta = json.loads(out)
        assert meta["KeySpec"] == "ECC_NIST_EDWARDS25519", meta["KeySpec"]
        return raw_from_spki(base64.b64decode(meta["PublicKey"]))

    def sign(self, msg: bytes, prehash: bool, tmp: Path) -> bytes:
        # Ed25519ph takes MessageType DIGEST, the message's SHA-512 (KMS refuses RAW with it).
        f = tmp / "msg"
        f.write_bytes(hashlib.sha512(msg).digest() if prehash else msg)
        alg, kind = ("ED25519_PH_SHA_512", "DIGEST") if prehash else ("ED25519_SHA_512", "RAW")
        out = run([
            "aws", "kms", "sign", "--key-id", self.key, "--message", f"fileb://{f}",
            "--message-type", kind, "--signing-algorithm", alg, "--output", "json",
        ])  # fmt: skip
        return base64.b64decode(json.loads(out)["Signature"])


class Gcp:
    def __init__(self) -> None:
        self.version = os.environ["KMS_SPIKE_GCP_KEY"]

    def public_key(self, tmp: Path) -> bytes:
        f = tmp / "pub.pem"
        run(["gcloud", "kms", "keys", "versions", "get-public-key", self.version, "--output-file", str(f)])
        return raw_from_spki(f.read_bytes())

    def sign(self, msg: bytes, tmp: Path) -> bytes:
        m, s = tmp / "msg", tmp / "sig"
        m.write_bytes(msg)
        run([
            "gcloud", "kms", "asymmetric-sign", "--version", self.version,
            "--input-file", str(m), "--signature-file", str(s),
        ])  # fmt: skip
        return s.read_bytes()


def expected(case: str) -> dict[str, Any]:
    return {"valid": True, "error": None} if case == "valid" else {"valid": False, "error": "BadSignature"}


def sign(provider: str) -> None:
    out = OUT / provider
    out.mkdir(parents=True, exist_ok=True)
    t = template()
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        if provider == "aws":
            aws = Aws()
            pub = aws.public_key()
        else:
            gcp = Gcp()
            pub = gcp.public_key(tmp)
        body = body_for(pub)
        kid = body["signer_key_id"]
        keys = {kid: {"key": b64url(pub), "mode": "hosted", "host": body["signer"]["host"]}}
        (out / "keys.json").write_text(json.dumps(keys, indent=2) + "\n")
        cases = []
        for case in CASES:
            if case == "prehash" and provider != "aws":
                continue  # Cloud KMS offers no Ed25519ph; the prehash negative is AWS's
            msg = message(body, "valid" if case == "prehash" else case)
            sig = aws.sign(msg, case == "prehash", tmp) if provider == "aws" else gcp.sign(msg, tmp)
            assert len(sig) == 64, len(sig)
            (out / f"{case}.cert.json").write_text(json.dumps({**body, "signature": b64url(sig)}, indent=2) + "\n")
            cases.append({"case": case, "message_bytes": len(msg), **expected(case)})
    manifest = {
        "provider": provider,
        **PROVIDERS[provider],
        "signer_key_id": kid,
        "tenant": t["tenant"],
        "flow": t["flow"],
        "env": t["env"],
        "now": "2026-12-01T00:00:00Z",
        "cases": cases,
    }
    (out / "cases.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{provider}: {kid}, {len(cases)} cases written to {out.relative_to(ROOT)}")


def check() -> int:
    bad: list[str] = []
    for cases_file in sorted(OUT.glob("*/cases.json")):
        d = cases_file.parent
        m = json.loads(cases_file.read_text())
        keys = json.loads((d / "keys.json").read_text())
        ((kid, entry),) = keys.items()
        raw = base64.urlsafe_b64decode(entry["key"] + "=" * (-len(entry["key"]) % 4))
        pub = Ed25519PublicKey.from_public_bytes(raw)
        body = {k: v for k, v in json.loads((d / "valid.cert.json").read_text()).items() if k != "signature"}
        if not (kid == key_id(pub) == body["signer_key_id"] == m["signer_key_id"]):
            bad.append(f"{d.name}: key id does not match the public key")
        if body["spec"] != SPEC_V1_6 or body["tenant"] != template()["certificate"]["tenant"]:
            bad.append(f"{d.name}: not a v1.6 certificate for the fixture's tenant")
        for c in m["cases"]:
            cert = json.loads((d / f"{c['case']}.cert.json").read_text())
            if {k: v for k, v in cert.items() if k != "signature"} != body:
                bad.append(f"{d.name}/{c['case']}: body differs from the valid case's")
            msg = message(body, "valid" if c["case"] == "prehash" else c["case"])
            if c != {"case": c["case"], "message_bytes": len(msg), **expected(c["case"])}:
                bad.append(f"{d.name}/{c['case']}: expectation differs")
    print("\n".join([*bad, f"checked {len(list(OUT.glob('*/cases.json')))} providers ({len(bad)} differ)"]))
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        sys.exit(check())
    if len(sys.argv) == 3 and sys.argv[1] == "sign" and sys.argv[2] in PROVIDERS:
        sign(sys.argv[2])
    else:
        sys.exit(__doc__)
