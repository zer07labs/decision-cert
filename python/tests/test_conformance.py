"""The same fixture loop as rust/tests/conformance.rs: agree with the Rust crate on the canonical
bytes, the certificate id and the verdict of every fixture (v1 to v1.7), and reject every schema mutation. A
v1.5 file carries the expected `tenant` and moded `keys`, and is verified with `verify_for_tenant`; a v1.6 file
also carries the expected `flow` and `env`, and is verified with `verify_sequential` (`verify_attempt` when the
certificate names v1.7). The promotion vectors of v1.7-promotion get their verdicts from `verify_promotion`."""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

import pytest

import decision_cert as dc

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SETS = {
    "": 14,
    "v1.1": 9,
    "v1.2": 25,
    "v1.3": 43,
    "v1.4": 70,
    "v1.5": 100,
    "v1.6": 115,
    "v1.7": 57,
}  # each fixture set, and how many fixtures it has at least


def verdict(f: Any, cert: Any) -> dc.Verified:
    """A fixture's verdict: for its expected tenant, flow and environment when it has them (v1.6), for its expected
    tenant when it has one (v1.5), else with `verify`; v1.7 by `verify_attempt`."""
    if "flow" in f:
        keys = dc.tenant_keys_from_json(f["keys"])
        attempt = isinstance(cert, dict) and cert.get("spec") == dc.SPEC_V1_7
        check = dc.verify_attempt if attempt else dc.verify_sequential
        return check(cert, f["tenant"], keys, f["flow"], f["env"])
    if "tenant" in f:
        return dc.verify_for_tenant(cert, f["tenant"], dc.tenant_keys_from_json(f["keys"]))
    return dc.verify(cert, f["keys"])


def fixtures() -> list[tuple[str, Any]]:
    out = []
    for name, least in SETS.items():
        found = sorted(
            (f"{name}/{p.stem}".lstrip("/"), dc.loads(p.read_text(encoding="utf-8")))
            for p in (FIXTURES / name).glob("*.json")
        )
        assert len(found) >= least, f"expected the conformance fixtures in {name or '.'}, found {len(found)}"
        out += found
    return out


@pytest.mark.parametrize(("name", "f"), fixtures(), ids=lambda x: x if isinstance(x, str) else "")
def test_python_agrees_with_rust_on_every_fixture(name: str, f: Any) -> None:
    cert = f["certificate"]
    body = {k: v for k, v in cert.items() if k != "signature"}
    jcs = dc.canonical(body)
    assert base64.b64encode(jcs).decode() == f["body_jcs_b64"], f"{name}: JCS bytes differ:\n{jcs!r}"
    assert dc.certificate_id(cert) == f["certificate_id"], name
    if f["valid"]:
        v = verdict(f, cert)
        assert v.id == f["certificate_id"], name
    else:
        with pytest.raises(dc.CertError) as e:
            verdict(f, cert)
        assert f["error"] in str(e.value), f"{name}: error {e.value!s} does not mention {f['error']!r}"


@pytest.mark.parametrize("name", list(SETS))
def test_every_schema_invalid_mutation_is_rejected(name: str) -> None:
    f = dc.loads((FIXTURES / name / "mutations" / "schema_invalid.json").read_text(encoding="utf-8"))
    accepted = []
    for c in f["cases"]:
        try:
            verdict(f, c["certificate"])
            accepted.append(f"{c['path']} {c['edit']}")
        except dc.CertError:
            pass
    assert not accepted, f"accepted: {accepted}"
    assert len(f["cases"]) > (100 if name == "v1.7" else 200)


def promotions() -> list[tuple[str, Any]]:
    found = sorted(
        (p.stem, dc.loads(p.read_text(encoding="utf-8"))) for p in (FIXTURES / "v1.7-promotion").glob("*.json")
    )
    assert len(found) >= 28
    return found


@pytest.mark.parametrize(("name", "f"), promotions(), ids=lambda x: x if isinstance(x, str) else "")
def test_every_v1_7_promotion_vector_gets_its_verdict(name: str, f: Any) -> None:
    keys = dc.tenant_keys_from_json(f["keys"])
    now = dc.timestamp(f["now"])
    args = (f["challenger"], f["champion"], f["tenant"], keys, f["flow"], f["env"], now)
    if f["valid"]:
        v = dc.verify_promotion(*args)
        assert v.id == dc.certificate_id(f["challenger"]), name
        role = v.attempt_role()
        assert role is not None and role["challenger"] is not None, name
    else:
        with pytest.raises(dc.CertError) as e:
            dc.verify_promotion(*args)
        assert f["error"] in str(e.value), f"{name}: error {e.value!s} does not mention {f['error']!r}"


def test_only_verify_attempt_reads_a_v1_7_certificate() -> None:
    want = "a v1.7 certificate is verified with its expected tenant, flow and environment (verify_attempt)"
    f = dc.loads((FIXTURES / "v1.7" / "valid_challenger_model_release.json").read_text(encoding="utf-8"))
    keys = dc.tenant_keys_from_json(f["keys"])
    with pytest.raises(dc.Invalid, match=re.escape(want)):
        dc.verify_for_tenant(f["certificate"], f["tenant"], keys)
    with pytest.raises(dc.Invalid, match=r"verify_sequential verifies a decision-certificate\.v1\.6"):
        dc.verify_sequential(f["certificate"], f["tenant"], keys, f["flow"], f["env"])
    role = dc.verify_attempt(f["certificate"], f["tenant"], keys, f["flow"], f["env"]).attempt_role()
    assert role is not None and role["role"] == "challenger" and role["budget"]["debit_ppm"] == 20000
    v16 = dc.loads((FIXTURES / "v1.6" / "valid_basic.json").read_text(encoding="utf-8"))
    with pytest.raises(dc.Invalid, match=r"verify_attempt verifies a decision-certificate\.v1\.7"):
        dc.verify_attempt(
            v16["certificate"], v16["tenant"], dc.tenant_keys_from_json(v16["keys"]), "loan-intake", "live"
        )


def test_costs_are_read_from_v1_4_cost_certificates_only() -> None:
    def read(name: str) -> Any:
        f = dc.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        return dc.verify(f["certificate"], f["keys"])

    for name in ("v1.3/valid_basic", "v1.4/valid_basic", "v1.4/valid_crc_abstain_all"):
        assert read(name).cost() is None, name
    assert read("v1.4/valid_cost_three_options").cost() == {
        "matrix": [[0, 2, 1], [16, 0, 4], [6, 3, 0]],
        "c_max": 16,
        "unit": None,
    }
    assert read("v1.4/valid_cost_basic").cost()["unit"] == "usd"


def test_every_v1_5_fixture_names_its_tenant() -> None:
    files = sorted((FIXTURES / "v1.5").glob("*.json"))
    assert files and all("tenant" in dc.loads(p.read_text(encoding="utf-8")) for p in files)


@pytest.mark.parametrize("name", ["valid_operator", "valid_hosted"])
def test_verify_refuses_a_v1_5_certificate_and_verify_for_tenant_reads_it(name: str) -> None:
    """`verify` keeps its meaning for v1 to v1.4 and refuses a v1.5 certificate, which binds a tenant."""
    f = dc.loads((FIXTURES / "v1.5" / f"{name}.json").read_text(encoding="utf-8"))
    flat = {k: e["key"] for k, e in f["keys"].items()}
    with pytest.raises(
        dc.Invalid, match=r"a v1\.5 certificate is verified with its expected tenant \(verify_for_tenant\)"
    ):
        dc.verify(f["certificate"], flat)
    v = verdict(f, f["certificate"])
    assert v.tenant() == f["tenant"] and v.signer() == f["certificate"]["signer"]
    keys = dc.tenant_keys_from_json(f["keys"])
    with pytest.raises(dc.WrongTenant):
        dc.verify_for_tenant(f["certificate"], "another-tenant", keys)
    with pytest.raises(dc.Invalid, match="expected tenant must be"):
        dc.verify_for_tenant(f["certificate"], "a b", keys)
    v14 = dc.loads((FIXTURES / "v1.4" / "valid_basic.json").read_text(encoding="utf-8"))
    assert dc.verify(v14["certificate"], v14["keys"]).tenant() is None


def test_tenant_keys_are_read_strictly() -> None:
    host = "ed25519:0123456789abcdef"
    ok = dc.tenant_keys_from_json(
        {
            "ed25519:aaaaaaaaaaaaaaaa": "AAAA",
            "ed25519:bbbbbbbbbbbbbbbb": {"key": "BBBB", "mode": "operator"},
            "ed25519:cccccccccccccccc": {"key": "CCCC", "mode": "hosted", "host": host},
        }
    )
    assert ok["ed25519:aaaaaaaaaaaaaaaa"] == dc.TrustedKey("AAAA")
    assert ok["ed25519:bbbbbbbbbbbbbbbb"] == dc.TrustedKey("BBBB", "operator")
    assert ok["ed25519:cccccccccccccccc"] == dc.TrustedKey("CCCC", "hosted", host)
    for bad in [
        {"key": "K", "mode": "operator", "host": host},
        {"key": "K", "mode": "hosted"},
        {"key": "K", "mode": "hosted", "host": "hosting.example"},
        {"key": "K", "mode": "hosted", "host": "ed25519:0123456789ABCDEF"},
        {"key": "K", "mode": "delegated"},
        {"key": "K", "mode": "operator", "extra": 1},
        {"mode": "operator"},
        7,
    ]:
        with pytest.raises(dc.BadKey):
            dc.tenant_keys_from_json({"ed25519:aaaaaaaaaaaaaaaa": bad})
    with pytest.raises(dc.CertError):
        dc.tenant_keys_from_json(["k"])


def test_verify_for_tenant_refuses_a_v1_6_certificate() -> None:
    """A consumer that only upgrades the package cannot accept a v1.6 certificate without the flow and environment
    checks; `verify_sequential` reads it, and refuses another flow or environment."""
    f = dc.loads((FIXTURES / "v1.6" / "valid_basic.json").read_text(encoding="utf-8"))
    keys = dc.tenant_keys_from_json(f["keys"])
    with pytest.raises(dc.Invalid, match="verify_sequential"):
        dc.verify_for_tenant(f["certificate"], f["tenant"], keys)
    v = dc.verify_sequential(f["certificate"], f["tenant"], keys, f["flow"], f["env"])
    assert v.id == f["certificate_id"]
    with pytest.raises(dc.WrongFlow):
        dc.verify_sequential(f["certificate"], f["tenant"], keys, "other-flow", f["env"])
    with pytest.raises(dc.WrongEnv):
        dc.verify_sequential(f["certificate"], f["tenant"], keys, f["flow"], "sandbox")


def test_a_v1_6_debit_is_the_least_whole_ppm_at_or_above_delta() -> None:
    from decision_cert._challenger import debit_ppm

    assert debit_ppm(0.02) == 20_000 and debit_ppm(0.05) == 50_000 and debit_ppm(1e-12) == 1
    assert debit_ppm(0.0200000001) == 20_001 and debit_ppm(0.999999) == 999_999 and debit_ppm(0.9999995) == 1_000_000
    assert all(debit_ppm(d / 1e6) == d for d in (1, 7, 19_999, 20_000, 333_333, 999_999))
