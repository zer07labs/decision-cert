"""Generate the reference issuer's conformance fixtures: the positive (and first negative) fixtures
and `mutations/schema_invalid.json`, signed with the reference issuer's `sign`, for v1 (`fixtures/`)
for v1.1 (`fixtures/v1.1/`), for v1.2 (`fixtures/v1.2/`), for v1.3 (`fixtures/v1.3/`), for v1.4
(`fixtures/v1.4/`) and for v1.5 (`fixtures/v1.5/`), each later set with its own `FIXTURES.sha256`.

    cd python && uv run python tools/gen_positive_fixtures.py          # write
    cd python && uv run python tools/gen_positive_fixtures.py --check  # fail if any byte would change

The keys are public and deterministic (seeds 0..31 and 32..63). The v1 files predate this script and
must stay byte-identical: a change to any of them is a change to the conformance suite, and every
vendored copy must follow. After writing, run `tools/gen_negative_fixtures.py` to refresh
`fixtures/FIXTURES.sha256`. The v1.1 set is the same certificates with `spec`
`decision-certificate.v1.1`, plus a certificate naming a spec no verifier knows; its manifest is
written here. The v1.2 set is the same again with `spec` `decision-certificate.v1.2` and the v1.2
fields (the confidence histograms), plus the v1.2 cases: a withheld histogram, fields that belong to
another spec, histograms the schema accepts but a verifier must refuse, a `dr` calibration map, a
map kind v1.2 does not define, and map parameters a v1.2 verifier must refuse. The v1.3 set is the
v1.2 set with `spec` `decision-certificate.v1.3` and the v1.3 fields (every option automated, so each
`automated` block repeats its test's numbers), plus the v1.3 cases: a subset of options automated,
`automate_options` a verifier must refuse, `automated` blocks that disagree with their test, and
fields that belong to another spec. The v1.4 set is the v1.3 set with `spec` `decision-certificate.v1.4`
and the v1.4 fields (the error risks: `cost` and every `loss_sum` and `realized_cost` null, `pvalue`
`binomial`, or null under `crc`), plus the v1.4 cases: `selective_cost` certificates over two and three
options (whole-number costs, each `realized_cost` exactly its `loss_sum` / (c_max · answered)), cost
matrices and pairings a verifier must refuse, `loss_sum` and `realized_cost` values a verifier must refuse,
and fields that belong to another spec. Its schema mutations start from a `selective_cost` certificate.
The v1.5 set is the v1.4 set with `spec` `decision-certificate.v1.5`, the tenant `acme-bank` and an
operator signer, signed over the tenant-bound bytes; each file also carries the expected `tenant` and
`keys` as a tenant's moded keys (spec v1.5 §4). Plus the v1.5 cases: a hosted signer, an earlier
certificate under an operator key, and the tenant, key-mode, framing and field cases a verifier must
refuse. Its schema mutations also edit a hosted certificate's `signer`.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import math
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import jsonschema
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import decision_cert as dc
from decision_cert._sequential import crossed
from decision_cert.issue import certify as ct

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
V11 = FIXTURES / "v1.1"
V12 = FIXTURES / "v1.2"
V13 = FIXTURES / "v1.3"
V14 = FIXTURES / "v1.4"
V15 = FIXTURES / "v1.5"
V16 = FIXTURES / "v1.6"
V17 = FIXTURES / "v1.7"
V17_PROMOTION = FIXTURES / "v1.7-promotion"
FROM_V1_4 = (ct.SPEC_V1_4, ct.SPEC_V1_5)  # the specs with the v1.4 fields
FROM_V1_3 = (ct.SPEC_V1_3, *FROM_V1_4)  # the specs with the v1.3 fields
FROM_V1_2 = (ct.SPEC_V1_2, *FROM_V1_3)  # the specs with the v1.2 fields
COST = {"matrix": [[0, 1], [5, 0]], "c_max": 5, "unit": "usd"}  # a missed approval 1, a bad approval 5
BINS = [0, 0.5, 0.6, 0.7, 0.8, 0.85, 0.9, 0.95, 0.99, 1]
HISTOGRAM = {"counts": [0, 310, 320, 330, 280, 300, 340, 420, 150], "unscored": 50}  # n 2500
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
OTHER = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
# v1.5: a hosting service's own key (named in `signer.host`, never signing certificates here), and the key it
# holds for the tenant and signs that tenant's certificates with
HOST = Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))
HOSTED = Ed25519PrivateKey.from_private_bytes(bytes(range(96, 128)))
TENANT = "acme-bank"  # the tenant every v1.5 fixture is issued for and verified with, unless it says otherwise


def keys(*ks: Ed25519PrivateKey) -> dict[str, str]:
    return {ct.key_id(k.public_key()): ct.b64url(ct.raw_public(k.public_key())) for k in ks}


def sign_bare(cert: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    """`cert` signed over the bare JCS bytes of its body, as v1 to v1.4 sign, whatever its `spec` says."""
    body = {k: v for k, v in cert.items() if k != "signature"}
    body["signer_key_id"] = ct.key_id(key.public_key())
    return {**body, "signature": ct.b64url(key.sign(ct.canonical(body)))}


def moded(trusted: dict[str, str], host: Ed25519PrivateKey | None = None) -> dict[str, Any]:
    """`trusted` as a tenant's moded keys (spec v1.5 §4): operator entries, or hosted ones naming `host`."""
    if host is None:
        return {k: {"key": v, "mode": "operator"} for k, v in trusted.items()}
    return {k: {"key": v, "mode": "hosted", "host": ct.key_id(host.public_key())} for k, v in trusted.items()}


def make_base(spec: str = ct.SPEC_V1) -> dict[str, Any]:
    out = _base_v1()
    if spec != ct.SPEC_V1:
        out["spec"] = spec
        out["issuer"] = {"tool": "decision-cert", "version": "0.3.0"}
    if spec in FROM_V1_2:
        out["issuer"] = {"tool": "decision-cert", "version": "0.4.0"}
        out["confidence_bins"] = list(BINS)
        out["confidence_histogram"] = copy.deepcopy(HISTOGRAM)
    if spec in FROM_V1_3:
        out["automate_options"] = list(out["options"])
    if spec in FROM_V1_4:
        out.update(cost=None, pvalue="binomial", loss_sum=None, realized_cost=None)
    if spec == ct.SPEC_V1_5:
        out.update(tenant=TENANT, signer={"mode": "operator"})
    sync(out)
    return out


def _same_as(test: dict[str, Any]) -> dict[str, Any]:
    out = {"coverage": test["coverage"], "ucb": test["ucb"], "realized_band": copy.deepcopy(test["realized_band"])}
    for k in ("loss_sum", "realized_cost"):
        if k in test:
            out[k] = test[k]
    return out


def auto_block(
    spec: str, coverage: float, ucb: float | None, band: Any, cost: tuple[int, float] | None = None
) -> dict[str, Any]:
    """An `automated` block; v1.4 adds its loss_sum and realized_cost (`cost`, or both null)."""
    out = {"coverage": coverage, "ucb": ucb, "realized_band": band}
    if spec not in FROM_V1_4:
        return out
    return {**out, "loss_sum": cost[0] if cost else None, "realized_cost": cost[1] if cost else None}


def realized_of(loss_sum: int, c_max: int, coverage: float, n: int) -> tuple[int, float]:
    """(loss_sum, realized_cost) for a test of `n` cases answering a `coverage` share: realized_cost is
    loss_sum / (c_max · answered), one exact division (spec v1.4 §2)."""
    return loss_sum, loss_sum / (c_max * math.floor(coverage * n + 0.5))


def sync(cert: dict[str, Any]) -> dict[str, Any]:
    """v1.3 on, every option automated: each test's `automated` block is the test's own numbers. v1.4: each
    segment has its realized_cost (null unless set)."""
    if cert["spec"] in FROM_V1_4:
        for s in cert["segments"]:
            s.setdefault("loss_sum", None)
            s.setdefault("realized_cost", None)
    if cert["spec"] in FROM_V1_3:
        cert["automated"] = _same_as(cert)
        for s in cert["segments"]:
            s["automated"] = _same_as(s)
    return cert


def _base_v1() -> dict[str, Any]:
    band = {"level": 0.95, "low": 0.0011834410146505043, "high": 0.04314473389094683}
    return {
        "spec": "decision-certificate.v1",
        "domain": "hmda-approval",
        "decision": "approved",
        "options": ["yes", "no"],
        "model_id": "b1/lightgbm@lgbm-4.7.0-seed7",
        "manifest_hash": "sha256:" + "ab" * 32,
        "data_hash": "sha256:" + "0f" * 32,
        "n_cal": 2500,
        "n_temperature": 2500,
        "split": {"method": "seeded", "seed": 7},
        "calibration_map": {"kind": "temperature", "params": {"temperature": 1.3173913043478262}, "label_budget": None},
        "rule": {"cannot_tell_above": None, "unscored": "abstain"},
        "alpha": 0.05,
        "delta": 0.1,
        "method": "ltt",
        "risk": "selective_error",
        "n": 2500,
        "abstain_below": 0.8829170572757721,
        "coverage": 0.4116,
        "ucb": 0.032977066870911,
        "realized_band": band,
        "segments": [],
        "window": None,
        "fitted_at": "2026-10-25T12:00:00Z",
        "expires_at": "2027-01-23T12:00:00Z",
        "audit": {"mode": "full-label", "rate": 1, "n": 5000, "propensity_logged": False},
        "issuer": {"tool": "decisionkit-calib", "version": "0.1.0"},  # as first issued; kept for byte identity
    }


def fixtures(spec: str = ct.SPEC_V1) -> dict[str, dict[str, Any]]:
    def base() -> dict[str, Any]:
        return make_base(spec)

    out: Out = {}
    out["valid_basic"] = (ct.sign(base(), KEY), keys(KEY), True, None)

    tricky = base()
    tricky["calibration_map"] = {
        "kind": "temperature",
        "params": {"temperature": 0.30000000000000004},
        "label_budget": 200,
    }
    tricky.update(abstain_below=1e-7, coverage=0.1234567890123456789, ucb=5e-324, n_cal=9007199254740991)
    tricky["split"] = {"method": "seeded", "seed": -3}
    tricky["realized_band"] = {"level": 0.95, "low": 0.0, "high": 1.0}
    if spec in FROM_V1_2:
        tricky["confidence_bins"] = [0, 1e-7, 0.30000000000000004, 0.5, 0.9999999999999999, 1.0]
        tricky["confidence_histogram"] = {"counts": [0, 0, 1250, 1249, 1], "unscored": 0}
    out["valid_tricky_numbers"] = (ct.sign(sync(tricky), KEY), keys(KEY), True, None)

    crc = base()
    crc.update(method="crc", risk="joint_error", delta=None, ucb=None, abstain_below=1.01, coverage=0.0)
    if spec in FROM_V1_4:
        crc["pvalue"] = None  # crc has no p-value
    out["valid_crc_abstain_all"] = (ct.sign(sync(crc), KEY), keys(KEY), True, None)

    seg = base()
    seg["split"] = {"method": "time", "seed": None}
    seg["window"] = {"start": "2023-01-02T00:00:00Z", "end": "2023-12-29T23:59:59Z"}
    seg["rule"] = {"cannot_tell_above": 0.5, "unscored": "abstain"}
    seg["audit"] = {"mode": "sample", "rate": 0.05, "n": 5000, "propensity_logged": True}
    s = {
        "field": "region",
        "n": 600,
        "abstain_below": 0.9,
        "coverage": 0.25,
        "ucb": 0.04,
        "realized_band": seg["realized_band"],
    }
    seg["segments"] = [
        {**s, "value": "east", "inherited": False},
        {
            **s,
            "value": "zürich ☃",
            "inherited": True,
            "ucb": None,
            "realized_band": None,
            "abstain_below": 0.8829170572757721,
        },
    ]
    if spec in FROM_V1_2:
        seg["segments"][0]["confidence_histogram"] = {"counts": [0, 60, 70, 80, 70, 80, 90, 100, 40], "unscored": 10}
        seg["segments"][1]["confidence_histogram"] = None  # withheld
    out["valid_segments_unicode"] = (ct.sign(sync(seg), KEY), keys(KEY, OTHER), True, None)

    tampered = copy.deepcopy(out["valid_basic"][0])
    tampered["abstain_below"] = 0.5
    out["invalid_tampered"] = (tampered, keys(KEY), False, "signature")

    unknown = base()
    unknown["extra_claim"] = True  # signed, but v1 verifiers reject unknown fields
    out["invalid_unknown_field"] = (ct.sign(unknown, KEY), keys(KEY), False, "unknown field")
    out["invalid_untrusted_key"] = (ct.sign(base(), OTHER), keys(KEY), False, "not a trusted key")

    missing = ct.sign(base(), KEY)
    del missing["window"]
    out["invalid_missing_nullable_field"] = (missing, keys(KEY), False, "window")

    if spec != ct.SPEC_V1:
        later = base()
        # signed, but no verifier knows this spec (v1.2 was unknown when the v1.1 set was made, v1.3 when
        # the v1.2 set was; a later verifier refuses those files because their fields are not that
        # spec's, with the same message)
        later["spec"] = {
            ct.SPEC_V1_1: "decision-certificate.v1.2",
            ct.SPEC_V1_2: "decision-certificate.v1.3",
            ct.SPEC_V1_3: "decision-certificate.v1.4",
            ct.SPEC_V1_4: "decision-certificate.v1.5",
        }.get(spec, "decision-certificate.v1.6")
        out["invalid_unknown_spec"] = (sign_bare(later, KEY), keys(KEY), False, "spec is not")

    if spec in FROM_V1_2:
        withheld = base()
        withheld["confidence_histogram"] = None
        out["valid_histogram_withheld"] = (ct.sign(withheld, KEY), keys(KEY), True, None)

        no_bins = base()
        del no_bins["confidence_bins"]  # a v1.2 certificate without a v1.2 field
        out["invalid_missing_v1_2_field"] = (ct.sign(no_bins, KEY), keys(KEY), False, "spec is not consistent")

        in_v11 = make_base(ct.SPEC_V1_1)
        in_v11["confidence_bins"] = list(BINS)  # a v1.1 certificate with a v1.2 field
        in_v11["confidence_histogram"] = copy.deepcopy(HISTOGRAM)
        out["invalid_v1_2_field_in_v1_1"] = (ct.sign(in_v11, KEY), keys(KEY), False, "unknown field")

        off = base()
        off["confidence_histogram"] = {"counts": [0, 310, 320, 330, 280, 300, 340, 420, 151], "unscored": 50}
        out["invalid_histogram_sum"] = (ct.sign(off, KEY), keys(KEY), False, "confidence_histogram needs")

        short = base()
        short["confidence_histogram"] = {"counts": [310, 320, 330, 280, 300, 340, 420, 150], "unscored": 50}
        out["invalid_histogram_bins"] = (ct.sign(short, KEY), keys(KEY), False, "confidence_histogram needs")

        flat = base()
        flat["confidence_bins"] = [0, 0.5, 0.6, 0.7, 0.8, 0.85, 0.9, 0.9, 0.99, 1]
        out["invalid_bins_not_rising"] = (ct.sign(flat, KEY), keys(KEY), False, "confidence_bins must rise")

        open_end = base()
        open_end["confidence_bins"] = [0, 0.5, 0.6, 0.7, 0.8, 0.85, 0.9, 0.95, 0.99, 0.999]
        out["invalid_bins_not_ending_at_1"] = (ct.sign(open_end, KEY), keys(KEY), False, "confidence_bins must rise")

        def segmented() -> dict[str, Any]:
            cert = copy.deepcopy(out["valid_segments_unicode"][0])
            del cert["signature"]
            return cert

        seg_off = segmented()
        seg_off["segments"][0]["confidence_histogram"]["unscored"] = 9  # sums to 599, the segment's n is 600
        out["invalid_segment_histogram_sum"] = (
            ct.sign(seg_off, KEY),
            keys(KEY, OTHER),
            False,
            "confidence_histogram needs",
        )

        seg_none = segmented()
        del seg_none["segments"][1]["confidence_histogram"]  # a v1.2 segment without its v1.2 field
        out["invalid_segment_missing_histogram"] = (
            ct.sign(seg_none, KEY),
            keys(KEY, OTHER),
            False,
            "spec is not consistent",
        )

        def mapped(m: dict[str, Any]) -> dict[str, Any]:
            cert = base()
            cert["calibration_map"] = m
            return cert

        dr: dict[str, Any] = {"kind": "dr", "params": {"a": 0.8125, "b0": 0.375, "b1": -0.375}, "label_budget": 200}
        out["valid_dr_map"] = (ct.sign(mapped(dr), KEY), keys(KEY), True, None)
        bad_maps: dict[str, dict[str, Any]] = {
            "invalid_dr_missing_param": {**dr, "params": {"a": 0.8125, "b0": 0.375}},  # no b1 for option 2
            "invalid_dr_slope_not_positive": {**dr, "params": {**dr["params"], "a": 0}},
            "invalid_dr_label_budget_null": {**dr, "label_budget": None},
            "invalid_temperature_not_positive": {
                "kind": "temperature",
                "params": {"temperature": 0},
                "label_budget": None,
            },
            "invalid_temperature_extra_param": {
                "kind": "temperature",
                "params": {"temperature": 1.3173913043478262, "shift": 0.5},
                "label_budget": None,
            },
        }
        for name, m in bad_maps.items():
            out[name] = (ct.sign(mapped(m), KEY), keys(KEY), False, "calibration_map needs")
        # a kind v1.2 does not define still verifies; a consumer that does not apply it refuses it
        other = {"kind": "platt", "params": {"slope": 1.5, "intercept": -0.25}, "label_budget": None}
        out["valid_other_map_kind"] = (ct.sign(mapped(other), KEY), keys(KEY), True, None)

    if spec in FROM_V1_3:
        band = {"level": 0.95, "low": 0.0019, "high": 0.0571}
        sub = segmented()
        sub["automate_options"] = ["yes"]  # approvals automated; a "no" answer goes to a person
        sub["automated"] = auto_block(spec, 0.3, 0.0447, band)
        sub["segments"][0]["automated"] = auto_block(spec, 0.2, 0.0513, band)
        sub["segments"][1]["automated"] = auto_block(spec, 0.15, None, None)  # inherited
        out["valid_automated_subset"] = (ct.sign(sub, KEY), keys(KEY, OTHER), True, None)

        for name, auto in [
            ("invalid_automate_options_unknown", ["yes", "maybe"]),
            ("invalid_automate_options_order", ["no", "yes"]),
            ("invalid_automate_options_repeated", ["yes", "yes"]),
            ("invalid_automate_options_empty", []),
        ]:
            cert = base()
            cert["automate_options"] = auto
            out[name] = (ct.sign(cert, KEY), keys(KEY), False, "automate_options must name")

        above = base()
        above["automated"]["coverage"] = 0.5  # the test answers 0.4116 of its cases
        out["invalid_automated_coverage_above_test"] = (ct.sign(above, KEY), keys(KEY), False, "automated must agree")
        no_ucb = base()
        no_ucb["automated"]["ucb"] = None  # the test has a ucb
        out["invalid_automated_ucb_null"] = (ct.sign(no_ucb, KEY), keys(KEY), False, "automated must agree")
        crc_ucb = copy.deepcopy(out["valid_crc_abstain_all"][0])
        del crc_ucb["signature"]
        crc_ucb["automated"]["ucb"] = 0.01  # crc has no ucb
        out["invalid_automated_ucb_under_crc"] = (ct.sign(crc_ucb, KEY), keys(KEY), False, "automated must agree")
        inherited = segmented()
        inherited["segments"][1]["automated"]["realized_band"] = band  # an inherited segment has no test
        out["invalid_segment_automated_band"] = (
            ct.sign(inherited, KEY),
            keys(KEY, OTHER),
            False,
            "automated must agree",
        )
        differs = base()
        differs["automated"]["coverage"] = 0.4  # at most the test's 0.4116, but every option is automated
        out["invalid_automated_differs_from_test"] = (
            ct.sign(differs, KEY),
            keys(KEY),
            False,
            "automated must equal its test",
        )
        seg_differs = segmented()
        seg_differs["segments"][0]["automated"]["ucb"] = 0.05  # the segment's test has 0.04
        out["invalid_segment_automated_differs_from_test"] = (
            ct.sign(seg_differs, KEY),
            keys(KEY, OTHER),
            False,
            "automated must equal its test",
        )
        no_band = base()
        no_band["automated"]["realized_band"] = None  # the schema allows null; the top-level test has a band
        out["invalid_automated_band_null"] = (ct.sign(no_band, KEY), keys(KEY), False, "automated must agree")
        segment_edits: dict[str, tuple[int, str, Any]] = {
            "invalid_segment_automated_ucb_null": (0, "ucb", None),  # a certified segment has a ucb
            "invalid_segment_automated_coverage_above_test": (0, "coverage", 0.26),  # its test answers 0.25
            "invalid_segment_automated_ucb_inherited": (1, "ucb", 0.04),  # an inherited segment has none
        }
        for name, (i, field, value) in segment_edits.items():
            cert = segmented()
            cert["segments"][i]["automated"][field] = value
            out[name] = (ct.sign(cert, KEY), keys(KEY, OTHER), False, "automated must agree")

        no_auto = base()
        del no_auto["automated"]  # a v1.3 certificate without a v1.3 field
        out["invalid_missing_v1_3_field"] = (ct.sign(no_auto, KEY), keys(KEY), False, "spec is not consistent")
        seg_no_auto = segmented()
        del seg_no_auto["segments"][0]["automated"]
        out["invalid_segment_missing_automated"] = (
            ct.sign(seg_no_auto, KEY),
            keys(KEY, OTHER),
            False,
            "spec is not consistent",
        )
        in_v12 = make_base(ct.SPEC_V1_2)
        in_v12["automate_options"] = ["yes", "no"]  # a v1.2 certificate with a v1.3 field
        out["invalid_v1_3_field_in_v1_2"] = (ct.sign(in_v12, KEY), keys(KEY), False, "unknown field")

    if spec in FROM_V1_4:
        _cost_cases(out, base, segmented, spec)

    tenants: dict[str, str] = {}  # v1.5: a case's expected tenant, when it is not TENANT
    if spec == ct.SPEC_V1_5:
        tenants = _tenant_cases(out, base)

    result = {}
    for name, (cert, trusted, valid, error) in out.items():
        body = {k: v for k, v in cert.items() if k != "signature"}
        f: dict[str, Any] = {"name": name, "certificate": cert}
        if spec == ct.SPEC_V1_5:
            # the expected tenant, and the keys as that tenant's moded keys (a bare string is an operator key)
            f["tenant"] = tenants.get(name, TENANT)
            f["keys"] = {
                k: v if isinstance(v, dict) or name in BARE_KEYS else {"key": v, "mode": "operator"}
                for k, v in trusted.items()
            }
        else:
            f["keys"] = trusted
        result[name] = {
            **f,
            "body_jcs_b64": base64.b64encode(ct.canonical(body)).decode(),
            "certificate_id": ct.certificate_id(cert),
            "valid": valid,
            "error": error,
        }
    return result


BARE_KEYS = {"valid_earlier_spec_under_operator_key"}  # v1.5 cases whose keys stay a flat map of bare strings


def _tenant_cases(out: Out, base: Any) -> dict[str, str]:
    """v1.5's cases: who signed, the tenant, the key modes and the signed bytes (spec v1.5 §3, §4), and the
    v1.5 fields a verifier must refuse. Returns the expected tenant of each case whose tenant is not
    TENANT."""
    host_id = ct.key_id(HOST.public_key())
    hosted_keys = moded(keys(HOSTED), HOST)
    tenants: dict[str, str] = {}
    sig_msg, mode_msg, field_msg = "signature", "may not sign in this mode", "spec is not consistent"
    tenant_msg, signer_msg = "tenant must be", "signer must be"

    def hosted(host: str = host_id) -> dict[str, Any]:
        cert: dict[str, Any] = base()
        cert["signer"] = {"mode": "hosted", "host": host}
        return cert

    out["valid_operator"] = (ct.sign(base(), KEY), keys(KEY), True, None)
    # the tenant's set holds its own operator key and the hosting service's key for it
    out["valid_hosted"] = (ct.sign(hosted(), HOSTED), {**moded(keys(KEY)), **hosted_keys}, True, None)
    # a v1.4 certificate binds no tenant: under an expected tenant it verifies under an operator key only
    out["valid_earlier_spec_under_operator_key"] = (ct.sign(make_base(ct.SPEC_V1_4), KEY), keys(KEY), True, None)
    longest = base()
    longest["tenant"] = ("Az09._:-" * 16)[:128]  # every character the set allows, at the longest
    out["valid_tenant_longest"] = (ct.sign(longest, KEY), keys(KEY), True, None)
    tenants["valid_tenant_longest"] = longest["tenant"]

    other = base()
    other["tenant"] = "other-bank"  # signed for other-bank, checked by a consumer that expects acme-bank
    out["invalid_wrong_tenant"] = (ct.sign(other, KEY), keys(KEY), False, "is for tenant other-bank")
    out["invalid_key_not_in_tenant_set"] = (ct.sign(base(), OTHER), keys(KEY), False, "not a trusted key")
    out["invalid_operator_key_on_hosted_cert"] = (ct.sign(hosted(), KEY), keys(KEY), False, mode_msg)
    out["invalid_hosted_key_on_operator_cert"] = (ct.sign(base(), HOSTED), hosted_keys, False, mode_msg)
    another_host = ct.key_id(OTHER.public_key())
    out["invalid_host_mismatch"] = (ct.sign(hosted(another_host), HOSTED), hosted_keys, False, mode_msg)
    out["invalid_earlier_spec_under_hosted_key"] = (
        ct.sign(make_base(ct.SPEC_V1_4), HOSTED),
        hosted_keys,
        False,
        mode_msg,
    )

    bare = sign_bare(base(), KEY)  # v1.4's signed bytes, without the v1.5 prefix
    out["invalid_v1_5_signature_over_bare_jcs"] = (bare, keys(KEY), False, sig_msg)
    v14 = ct.sign(make_base(ct.SPEC_V1_4), KEY)  # a valid v1.4 certificate, relabelled v1.5 with its signature
    relabelled = {**v14, "spec": ct.SPEC_V1_5, "tenant": TENANT, "signer": {"mode": "operator"}}
    out["invalid_v1_4_signature_under_v1_5_framing"] = (relabelled, keys(KEY), False, sig_msg)
    framed = ct.sign(base(), KEY, tenant="other-bank")  # the field says acme-bank; the prefix signed other-bank
    out["invalid_prefix_for_another_tenant"] = (framed, keys(KEY), False, sig_msg)

    for name, field in [("invalid_missing_tenant", "tenant"), ("invalid_missing_signer", "signer")]:
        cert = base()
        del cert[field]
        out[name] = (ct.sign(cert, KEY, tenant=TENANT), keys(KEY), False, field_msg)
    for name, tenant in [
        ("invalid_tenant_bad_charset", "acme bank/eu"),
        ("invalid_tenant_too_long", "a" * 129),
        ("invalid_tenant_empty", ""),
    ]:
        cert = base()
        cert["tenant"] = tenant
        out[name] = (ct.sign(cert, KEY, tenant=TENANT), keys(KEY), False, tenant_msg)
    for name, signer, error in [
        ("invalid_host_not_key_id", {"mode": "hosted", "host": "hosting.example"}, signer_msg),
        ("invalid_operator_with_host", {"mode": "operator", "host": host_id}, signer_msg),
        ("invalid_hosted_without_host", {"mode": "hosted"}, signer_msg),
        ("invalid_unknown_signer_mode", {"mode": "delegated"}, signer_msg),
        ("invalid_unknown_signer_field", {"mode": "operator", "on_behalf_of": TENANT}, "unknown field"),
    ]:
        cert = base()
        cert["signer"] = signer
        trusted = hosted_keys if signer.get("mode") == "hosted" else keys(KEY)
        out[name] = (ct.sign(cert, HOSTED if signer.get("mode") == "hosted" else KEY), trusted, False, error)
    in_v14 = make_base(ct.SPEC_V1_4)
    in_v14.update(tenant=TENANT, signer={"mode": "operator"})  # a v1.4 certificate with the v1.5 fields
    out["invalid_v1_5_fields_in_v1_4"] = (ct.sign(in_v14, KEY), keys(KEY), False, "unknown field")
    return tenants


def costed(cert: dict[str, Any], cost: dict[str, Any], loss: int, segment: int | None = None) -> dict[str, Any]:
    """A `selective_cost` certificate: the cost risk, its p-value, the costs, and each test's loss sum (the
    first segment's, if any; an inherited segment has none) and realized cost, every option automated."""
    ls, rc = realized_of(loss, cost["c_max"], cert["coverage"], cert["n"])
    cert.update(
        risk="selective_cost", pvalue="hoeffding_bentkus", cost=copy.deepcopy(cost), loss_sum=ls, realized_cost=rc
    )
    for s in cert["segments"]:
        own = segment is not None and not s["inherited"]
        s["loss_sum"], s["realized_cost"] = (
            realized_of(segment, cost["c_max"], s["coverage"], s["n"]) if segment is not None and own else (None, None)
        )
    return sync(cert)


Out = dict[str, tuple[dict[str, Any], dict[str, Any], bool, str | None]]


def _cost_cases(out: Out, base: Any, segmented: Any, spec: str) -> None:
    """v1.4's cases: `selective_cost` certificates, and what a verifier must refuse in them."""
    matrix_msg = "cost.matrix must be options x options"
    pair_msg = "cost, pvalue and risk disagree"
    real_msg = "realized_cost and loss_sum must be null"
    exact_msg = "realized_cost must be loss_sum / (c_max * answered)"

    def two() -> dict[str, Any]:
        return costed(base(), COST, 37)  # 37 / (5 · 1029)

    def seg() -> dict[str, Any]:
        return costed(segmented(), COST, 37, 7)  # the segment: 7 / (5 · 150)

    out["valid_cost_basic"] = (ct.sign(two(), KEY), keys(KEY), True, None)
    out["valid_cost_segments"] = (ct.sign(seg(), KEY), keys(KEY, OTHER), True, None)

    three = make_base(spec)
    three["options"] = ["yes", "no", "refer"]
    three["automate_options"] = ["yes", "no", "refer"]
    three["calibration_map"] = {"kind": "temperature", "params": {"temperature": 1.25}, "label_budget": None}
    cost3 = {"matrix": [[0, 2, 1], [16, 0, 4], [6, 3, 0]], "c_max": 16, "unit": None}
    out["valid_cost_three_options"] = (ct.sign(costed(three, cost3, 203), KEY), keys(KEY), True, None)

    sub = costed(segmented(), COST, 37, 7)
    band = {"level": 0.95, "low": 0.0019, "high": 0.0571}
    sub["automate_options"] = ["yes"]  # approvals automated; their realized cost is the approvals' own
    sub["automated"] = auto_block(spec, 0.3, 0.0447, band, realized_of(38, 5, 0.3, 2500))
    sub["segments"][0]["automated"] = auto_block(spec, 0.2, 0.0513, band, realized_of(8, 5, 0.2, 600))
    sub["segments"][1]["automated"] = auto_block(spec, 0.15, None, None, None)  # inherited
    out["valid_cost_automated_subset"] = (ct.sign(sub, KEY), keys(KEY, OTHER), True, None)

    matrices: dict[str, dict[str, Any]] = {
        "invalid_cost_diagonal_not_zero": {**COST, "matrix": [[1, 1], [5, 0]]},
        "invalid_cost_c_max_not_largest": {**COST, "c_max": 6},
        "invalid_cost_entry_above_c_max": {**COST, "matrix": [[0, 1], [6, 0]]},
        "invalid_cost_not_square": {**COST, "matrix": [[0, 1], [5, 0], [1, 1]]},
        "invalid_cost_row_short": {**COST, "matrix": [[0, 1, 2], [5, 0]]},
        "invalid_cost_unit_empty": {**COST, "unit": ""},
        "invalid_cost_c_max_above_limit": {"matrix": [[0, 1], [2_000_000, 0]], "c_max": 2_000_000, "unit": None},
    }
    for name, m in matrices.items():
        out[name] = (ct.sign(costed(base(), m, 37), KEY), keys(KEY), False, matrix_msg)
    fractional = costed(base(), COST, 37)
    fractional["cost"]["matrix"][0][1] = 1.5  # costs are whole numbers in `unit`
    out["invalid_cost_fractional_entry"] = (ct.sign(fractional, KEY), keys(KEY), False, "invalid type: floating point")
    equal = costed(base(), {**COST, "matrix": [[0, 5], [5, 0]]}, 37)
    out["invalid_cost_equal_off_diagonal"] = (ct.sign(equal, KEY), keys(KEY), False, "a cost risk needs unequal")

    binomial = two()
    binomial["pvalue"] = "binomial"  # selective_cost uses Hoeffding-Bentkus
    out["invalid_cost_pvalue_binomial"] = (ct.sign(binomial, KEY), keys(KEY), False, pair_msg)
    no_cost = two()
    no_cost["cost"] = None
    out["invalid_cost_risk_without_cost"] = (ct.sign(no_cost, KEY), keys(KEY), False, pair_msg)
    error_cost = base()
    error_cost["cost"] = copy.deepcopy(COST)  # an error risk has no costs
    out["invalid_cost_under_selective_error"] = (ct.sign(error_cost, KEY), keys(KEY), False, pair_msg)
    error_hb = base()
    error_hb["pvalue"] = "hoeffding_bentkus"
    out["invalid_hb_under_selective_error"] = (ct.sign(error_hb, KEY), keys(KEY), False, pair_msg)
    crc = copy.deepcopy(out["valid_crc_abstain_all"][0])
    del crc["signature"]
    crc["pvalue"] = "binomial"  # crc has no p-value
    out["invalid_crc_pvalue"] = (ct.sign(crc, KEY), keys(KEY), False, pair_msg)

    def realized(
        cert: dict[str, Any], value: float | None, where: int | None = None, field: str = "realized_cost"
    ) -> dict[str, Any]:
        t = cert if where is None else cert["segments"][where]
        t[field] = value
        t["automated"][field] = value  # every option automated: the block repeats its test
        return cert

    bad_realized: dict[str, dict[str, Any]] = {
        "invalid_realized_cost_under_selective_error": realized(base(), 0.004),
        "invalid_realized_cost_null_under_cost": realized(two(), None),
        "invalid_realized_cost_above_one": realized(two(), 1.5),
        "invalid_realized_cost_inherited_segment": realized(seg(), 0.0094, 1),
        "invalid_segment_realized_cost_null": realized(seg(), None, 0),
        "invalid_loss_sum_null_under_cost": realized(two(), None, field="loss_sum"),
        "invalid_loss_sum_under_selective_error": realized(base(), 3, field="loss_sum"),
        "invalid_segment_loss_sum_inherited": realized(seg(), 7, 1, field="loss_sum"),
    }
    for name, cert in bad_realized.items():
        trusted = keys(KEY, OTHER) if cert["segments"] else keys(KEY)
        out[name] = (ct.sign(cert, KEY), trusted, False, real_msg)
    rc = 37 / 5145
    inexact: dict[str, dict[str, Any]] = {
        # the same mean summed another way, one ulp off: a verifier refuses it, whatever its own float order
        "invalid_realized_cost_one_ulp_off": realized(two(), math.nextafter(rc, 1.0)),
        "invalid_segment_realized_cost_one_ulp_off": realized(seg(), math.nextafter(7 / 750, 0.0), 0),
        "invalid_loss_sum_above_c_max_answered": realized(realized(two(), 5146, field="loss_sum"), 1.0),
        "invalid_realized_cost_other_loss_sum": realized(two(), 36 / 5145),
    }
    for name, cert in inexact.items():
        trusted = keys(KEY, OTHER) if cert["segments"] else keys(KEY)
        out[name] = (ct.sign(cert, KEY), trusted, False, exact_msg)
    fudged = two()  # coverage (1029 + 0.4) / 2500 rounds to 1029 answered, but it is not 1029 / 2500
    fudged["coverage"] = fudged["automated"]["coverage"] = (1029 + 0.4) / 2500
    out["invalid_coverage_not_whole_answered"] = (
        ct.sign(fudged, KEY),
        keys(KEY),
        False,
        "coverage must be exactly answered / n",
    )
    for name, (ls, why) in {
        "invalid_automated_realized_cost_differs": (31, "a different automated mean"),
        "invalid_automated_loss_sum_off_by_one": (38, "one cost unit off"),
    }.items():
        differs = two()  # every option is automated: the block must be its test's 37 and 37 / 5145
        differs["automated"]["loss_sum"], differs["automated"]["realized_cost"] = realized_of(ls, 5, 0.4116, 2500)
        assert why
        out[name] = (ct.sign(differs, KEY), keys(KEY), False, "automated must equal its test")

    in_v13 = make_base(ct.SPEC_V1_3)
    in_v13["risk"] = "selective_cost"  # v1.3 has no cost risk
    out["invalid_selective_cost_in_v1_3"] = (ct.sign(in_v13, KEY), keys(KEY), False, "method, risk, delta and ucb")
    field_v13 = make_base(ct.SPEC_V1_3)
    field_v13.update(
        cost=None, pvalue="binomial", loss_sum=None, realized_cost=None
    )  # a v1.3 certificate with v1.4 fields
    out["invalid_v1_4_field_in_v1_3"] = (ct.sign(field_v13, KEY), keys(KEY), False, "unknown field")
    for name, where in [
        ("invalid_missing_v1_4_field", ("pvalue",)),
        ("invalid_automated_missing_realized_cost", ("automated", "realized_cost")),
        ("invalid_segment_missing_realized_cost", ("segments", 0, "realized_cost")),
        ("invalid_missing_loss_sum", ("loss_sum",)),
        ("invalid_automated_missing_loss_sum", ("automated", "loss_sum")),
        ("invalid_segment_missing_loss_sum", ("segments", 0, "loss_sum")),
    ]:
        cert = seg()
        parent: Any = cert
        for p in where[:-1]:
            parent = parent[p]
        del parent[where[-1]]
        out[name] = (ct.sign(cert, KEY), keys(KEY, OTHER), False, "spec is not consistent")


def _paths(v: Any, path: tuple[str | int, ...] = ()) -> Iterator[tuple[str | int, ...]]:
    """Every object key path in a certificate body, nested into the first segment."""
    if isinstance(v, dict):
        for k, x in v.items():
            yield (*path, k)
            yield from _paths(x, (*path, k))
    elif isinstance(v, list) and v and isinstance(v[0], dict):
        yield from _paths(v[0], (*path, 0))


def mutations(spec: str = ct.SPEC_V1) -> list[dict[str, Any]]:
    """Signed certificates that the schema rejects, one per field and edit: dropped, null, wrong
    type, empty string, a string with a newline. Every verifier must reject every one. v1.5 also edits
    a hosted certificate's `signer`, signed with the hosted key, and signs every case's prefix with
    TENANT."""
    start = "valid_cost_segments" if spec in FROM_V1_4 else "valid_segments_unicode"
    all_fixtures = fixtures(spec)
    starts: list[tuple[dict[str, Any], Ed25519PrivateKey, str | None]] = [
        (all_fixtures[start]["certificate"], KEY, None)
    ]
    if spec == ct.SPEC_V1_5:
        starts.append((all_fixtures["valid_hosted"]["certificate"], HOSTED, "signer"))
    schema = ct.schema(spec)
    out = []
    for cert0, key, only in starts:
        body0 = {k: v for k, v in cert0.items() if k not in ("signature", "signer_key_id")}
        out += _mutated(body0, key, only, schema, spec)
    return out


def _mutated(
    body0: dict[str, Any], key: Ed25519PrivateKey, only: str | None, schema: dict[str, Any], spec: str
) -> list[dict[str, Any]]:
    tenant = TENANT if spec in (ct.SPEC_V1_5, ct.SPEC_V1_6, ct.SPEC_V1_7) else None
    out = []
    for path in _paths(body0):
        if only is not None and path[0] != only:
            continue
        for edit, value in [("drop", None), ("null", None), ("type", [1]), ("empty", ""), ("newline", "a\n")]:
            body = copy.deepcopy(body0)
            parent: Any = body
            for p in path[:-1]:
                parent = parent[p]
            if edit == "drop":
                del parent[path[-1]]
            else:
                parent[path[-1]] = value
            cert = ct.sign(body, key, tenant=tenant)
            try:
                jsonschema.validate(cert, schema)
            except jsonschema.ValidationError:
                out.append({"path": ".".join(map(str, path)), "edit": edit, "certificate": cert})
    return out


# ---------- v1.6: the sequential certificate (spec v1.6) ----------

FLOW = "loan-intake"  # the flow and environment every v1.6 fixture is issued for and verified with
ENV = "live"
V16_ALPHA, V16_DELTA, V16_N = 0.05, 0.05, 2500
V16_SEALED, V16_START, V16_END = "2026-08-01T00:00:00Z", "2026-08-03T00:00:00Z", "2026-10-12T00:00:00Z"
V16_CUTOFF, V16_FITTED, V16_EXPIRES = "2026-11-12T00:00:00Z", "2026-11-12T06:00:00Z", "2027-02-10T00:00:00Z"
V16_HORIZON, V16_CYCLES, V16_TTL = 30, 4, 90


def _rec(tag: str) -> str:
    return "decision-api:sha256:" + hashlib.sha256(tag.encode()).hexdigest()


def _cp_band(n: int, e: int) -> dict[str, float]:
    """The v1.6 fixtures' Clopper-Pearson band, rounded outward to 12 significant digits. The beta quantile's last
    bit differs between platforms' maths libraries; rounding outward keeps the fixtures byte-identical everywhere
    and the band no narrower than the exact interval."""
    from decimal import ROUND_CEILING, ROUND_FLOOR, Context, Decimal

    from decision_cert.issue import stats

    def outward(x: float, rounding: str) -> float:
        return float(Context(prec=12, rounding=rounding).plus(Decimal(x))) if 0.0 < x < 1.0 else x

    low, high = stats.band(n, e, 0.95)
    return {"level": 0.95, "low": outward(low, ROUND_FLOOR), "high": outward(high, ROUND_CEILING)}


def first_crossing(errors: int, alpha: float, delta_c: float) -> int:
    """The least n at which a class with `errors` errors crosses (spec v1.6 §1.3)."""
    n = errors
    while not crossed(n, errors, alpha, delta_c):
        n += 1
    return n


V16_SALT = hashlib.sha256(b"decision-cert v1.6 fixture exploration salt").hexdigest()  # a TEST salt
V16_EXPERIMENT = "exp-01JD7Q2M8V0000000000000001"
V16_UNIT_KEY_ID = "unit-key-2026-11"
V16_W = 24  # the resolution window, hours
STATUS_ZERO = dict.fromkeys(dc.STATUSES, 0)


def v16_base(
    results: Sequence[tuple[str | None, int, int]] | None = None,
    *,
    by: str = "none",
    field: str | None = None,
    basis: str = "exploration",
    rule: str | None = None,
    options: list[str] | None = None,
    automate: list[str] | None = None,
    unclassifiable: int = 0,
    verification: str = "recompute",
    unit_source: str = "decision_id",
    delta: float = V16_DELTA,
) -> dict[str, Any]:
    """A v1.6 certificate whose counts agree with `results` [(class, n, errors)] and the pre-registration;
    `rule` the no-news label (None: missing outcomes count as errors), `basis` the counting basis, `unclassifiable`
    the units counted as errors in every class (included in each class's n and errors)."""
    out = make_base(ct.SPEC_V1_5)
    results = results if results is not None else [(None, 300, 5)]
    options = options or ["yes", "no"]
    automate = automate or list(options)
    k = len(results)
    delta_c = delta / float(k)
    tested = sum(n for _, n, _ in results) - (k - 1) * unclassifiable
    errors = sum(e for _, _, e in results) - (k - 1) * unclassifiable
    band = _cp_band(tested, errors)
    coverage, automated = 0.4116, 0.4116 if automate == options else 0.3
    exploration = basis == "exploration"
    rate = 0.2 if exploration else 0.0
    out.update(
        spec=ct.SPEC_V1_6,
        issuer={"tool": "decision-cert", "version": "0.10.0"},
        options=options,
        automate_options=automate,
        method="confidence_sequence",
        risk="automated_error",
        alpha=V16_ALPHA,
        delta=delta,
        n=V16_N,
        n_cal=V16_N,
        n_temperature=0,
        split={"method": "time", "seed": None},
        ucb=None,
        coverage=coverage,
        realized_band=band,
        segments=[],
        cost=None,
        pvalue=None,
        loss_sum=None,
        realized_cost=None,
        window={"start": V16_START, "end": V16_END},
        fitted_at=V16_FITTED,
        expires_at=V16_EXPIRES,
        audit={
            "mode": "sample" if exploration else "full-label",
            "rate": rate if exploration else 1,
            "n": tested,
            "propensity_logged": exploration,
        },
    )
    out["automated"] = {
        "coverage": automated,
        "ucb": None,
        "realized_band": copy.deepcopy(band),
        "loss_sum": None,
        "realized_cost": None,
    }
    no_news = tested // 10 if rule is not None else 0
    missing = 0 if rule is not None else errors // 2
    not_executed = errors // 3 if exploration else 0
    kind = "action_conditional" if exploration else "ground_truth"
    lb = {"ground_truth": 0, "action_conditional": 0, "decider_choice": 0}
    lb[kind] = tested

    def statuses(n: int) -> tuple[dict[str, int], int]:
        st = dict(STATUS_ZERO)
        unscored = min(2, n)
        refused = min(3, n - unscored) if exploration else 0
        st.update(answered=n - unscored - refused, score_unavailable=unscored, explore_refused=refused)
        return st, (unscored if verification == "recompute" else 0)

    result_rows = []
    for v, n, e in results:
        st, rescored = statuses(n)
        result_rows.append(
            {"value": v, "n": n, "errors": e, "delta": delta_c, "status": st, "unsealed": 0, "rescored": rescored}
        )
    tail_status = dict(STATUS_ZERO)
    if exploration:
        tail_status.update(answered=150, cap_exhausted=4, explore_refused=6)
    out["sequential"] = {
        "flow": FLOW,
        "env": ENV,
        "attempt": "att-2026-08-01-1",
        "preregistration": {
            "digest": "sha256:" + hashlib.sha256(b"sealed pre-registration").hexdigest(),
            "config_digest": "sha256:" + hashlib.sha256(b"frozen configuration").hexdigest(),
            "sealed_at": V16_SEALED,
            "classes": {"by": by, "field": field, "values": [v for v, _, _ in results if v is not None]},
            "basis": basis,
            "exploration_rate": rate,
            "exploration": {
                "experiment_id": V16_EXPERIMENT,
                "bucket_version": "bp2",
                "unit": "decision",
                "unit_source": unit_source,
                "unit_key_id": V16_UNIT_KEY_ID if unit_source == "business_event_id" else None,
                "salt_commitment": dc.salt_commitment(V16_SALT),
                "salt": V16_SALT,
            }
            if exploration
            else None,
            "resolution_window_hours": V16_W if exploration else None,
            "model_verification": verification,
            "eligibility": ["max_amount"],
            "limits": {"unclassifiable": 5, "lost_draws": 0, "duplicates": 3, "pre_known": 2, "erased": 2},
            "fidelity_sample": 50 if verification == "recompute" else 0,
            "interim_rule": "escalate",
            "label_horizon_days": V16_HORIZON,
            "adjudication_days": 0,
            "no_news_rule": None if rule is None else {"label": rule, "observable_options": [options[0]]},
            "min_weekly_cycles": V16_CYCLES,
            "max_window_days": 90,
            "pause_budget": {"count": 2, "seconds": 86400},
            "tail_level": 0.01,
            "ttl_days": V16_TTL,
            "stopping_rule": "every_class_crosses",
        },
        "record_range": {
            "cutoff": V16_CUTOFF,
            "revision_from": 3,
            "revision_to": 4,
            "first": _rec("first"),
            "last": _rec("last"),
            "decided": V16_N,
            "tested": tested,
            "outcome_source": {"table": "tenant_lake.outcomes", "snapshot_id": "8233445566778899001"},
        },
        "labels": {
            "basis": lb,
            "resolution": {
                "observed": tested - no_news - missing - not_executed,
                "no_news": no_news,
                "missing_as_error": missing,
                "not_executed": not_executed,
            },
            "contested": 0,
            "adjudicated": 0,
        },
        "reconciliation": {
            "health_digest": "sha256:" + hashlib.sha256(b"attempt-health artifact").hexdigest(),
            "draws": {"answered": 540, "sealed": 531, "unsealed": 9, "lost": 0}
            if exploration
            else {"answered": 0, "sealed": 0, "unsealed": 0, "lost": 0},
            "unclassifiable": unclassifiable,
            "duplicates": 1,
            "pre_known": 0,
            "erased": 0,
            "rescored_untested": 1 if verification == "recompute" else 0,
            "fidelity_checked": 50 if verification == "recompute" else 0,
            "pauses": {"count": 1, "seconds": 3600},
            "tail": {
                "decided": 812,
                "selected": sum(tail_status.values()),
                "status": tail_status,
                "resolved": 120 if exploration else 140,
                "errors": 3,
            },
        },
        "results": result_rows,
    }
    return out


V16Out = dict[str, tuple[dict[str, Any], dict[str, Any], bool, str | None]]


def v16_fixtures() -> dict[str, dict[str, Any]]:
    """The v1.6 set: valid certificates for each class dimension, basis, label rule and signer, the crossing at
    its boundary, and a certificate a verifier must refuse for each check of spec v1.6 §2.6 and §4."""
    op = moded(keys(KEY))
    hosted_keys = {**op, **moded(keys(HOSTED), HOST)}
    out: V16Out = {}
    expect: dict[str, tuple[str, str, str]] = {}  # a case's expected (tenant, flow, env), when not the defaults

    def ok(name: str, cert: dict[str, Any], key: Ed25519PrivateKey = KEY, trusted: dict[str, Any] = op) -> None:
        out[name] = (ct.sign(cert, key), trusted, True, None)

    def bad(name: str, cert: dict[str, Any], error: str, **kw: Any) -> None:
        signed = kw.get("signed") or ct.sign(cert, kw.get("key", KEY), tenant=kw.get("tenant"))
        out[name] = (signed, kw.get("trusted", op), False, error)

    ok("valid_basic", v16_base())
    segment = [("east", 200, 1), ("north", 150, 0), ("west", 400, 6)]
    ok("valid_segment_classes", v16_base(segment, by="segment", field="region"))
    three = ["approve", "refer", "decline"]
    option = [("approve", 250, 2), ("decline", 180, 0)]
    ok(
        "valid_option_classes",
        v16_base(option, by="option", options=three, automate=["approve", "decline"]),
    )
    ok("valid_ground_truth_no_news", v16_base(basis="ground_truth", rule="no"))
    ok("valid_exploration_no_news", v16_base(rule="yes"))
    ok("valid_zero_errors", v16_base([(None, first_crossing(0, V16_ALPHA, V16_DELTA), 0)]))
    hosted = v16_base()
    hosted["signer"] = {"mode": "hosted", "host": ct.key_id(HOST.public_key())}
    ok("valid_hosted", hosted, HOSTED, hosted_keys)
    # a feed outage voids no-news for the units it spans: missing_as_error under a no-news rule (spec v1.6 §1.1)
    outage = v16_base(rule="yes")
    outage["sequential"]["labels"]["resolution"].update(observed=268, missing_as_error=1)
    ok("valid_feed_outage_missing_with_rule", outage)
    k3 = V16_DELTA / 3.0
    unclassified = [(v, first_crossing(e, V16_ALPHA, k3) + 10, e) for v, e in (("east", 4), ("north", 2), ("west", 8))]
    ok("valid_unclassifiable_in_every_class", v16_base(unclassified, by="segment", field="region", unclassifiable=2))
    ok("valid_receipt_release", v16_base(verification="receipt"))
    ok("valid_business_event_units", v16_base(unit_source="business_event_id"))
    no_source = v16_base()
    no_source["sequential"]["record_range"]["outcome_source"] = None
    no_source["sequential"]["preregistration"]["eligibility"] = []
    ok("valid_no_outcome_source_no_eligibility", no_source)

    # the crossing at its boundary: the least n crosses, one record fewer does not
    edge = first_crossing(5, V16_ALPHA, V16_DELTA)
    ok("valid_crossing_at_boundary", v16_base([(None, edge, 5)]))
    bad("invalid_not_crossed_one_record_short", v16_base([(None, edge - 1, 5)]), "class (all) did not cross")
    short = [("east", first_crossing(1, V16_ALPHA, k3) - 1, 1), ("north", 150, 0), ("west", 400, 6)]
    bad("invalid_one_class_not_crossed", v16_base(short, by="segment", field="region"), "class east did not cross")
    # crosses at delta (one class's level) but not at delta / 3: the split is applied
    at_delta = first_crossing(1, V16_ALPHA, V16_DELTA)
    assert at_delta < first_crossing(1, V16_ALPHA, k3)
    split = [("east", at_delta, 1), ("north", 150, 0), ("west", 400, 6)]
    bad("invalid_class_crosses_only_at_whole_delta", v16_base(split, by="segment", field="region"), "did not cross")

    def edit(name: str, error: str, change: Any, base: dict[str, Any] | None = None, **kw: Any) -> None:
        cert = copy.deepcopy(base) if base is not None else v16_base()
        change(cert)
        bad(name, cert, error, **kw)

    def seq(c: dict[str, Any]) -> Any:
        return c["sequential"]

    def pre(c: dict[str, Any]) -> Any:
        return c["sequential"]["preregistration"]

    def rr(c: dict[str, Any]) -> Any:
        return c["sequential"]["record_range"]

    seg = v16_base(segment, by="segment", field="region")
    fixed = "a v1.6 certificate has n_cal = n"

    # §2.6: the v1.5 fields' fixed values
    edit("invalid_method_ltt", "method, risk, delta and ucb disagree", lambda c: c.update(method="ltt"))
    edit(
        "invalid_risk_selective_error",
        "method, risk, delta and ucb disagree",
        lambda c: c.update(risk="selective_error"),
    )
    edit("invalid_delta_null", "method, risk, delta and ucb disagree", lambda c: c.update(delta=None))
    edit("invalid_ucb_not_null", "method, risk, delta and ucb disagree", lambda c: c.update(ucb=0.04))
    edit("invalid_n_temperature", fixed, lambda c: c.update(n_temperature=2500))
    edit("invalid_n_cal_differs", fixed, lambda c: c.update(n_cal=2400))
    edit("invalid_split_seeded", fixed, lambda c: c.update(split={"method": "seeded", "seed": 7}))
    edit("invalid_pvalue_binomial", "cost, pvalue and risk disagree", lambda c: c.update(pvalue="binomial"))
    edit("invalid_automated_ucb", "automated must agree with its test", lambda c: c["automated"].update(ucb=0.04))
    edit(
        "invalid_automated_band_differs",
        fixed,
        lambda c: c["automated"].update(realized_band={"level": 0.95, "low": 0.0, "high": 0.5}),
        base=v16_base(option, by="option", options=three, automate=["approve", "decline"]),
    )
    edit("invalid_abstain_below_above_1", fixed, lambda c: c.update(abstain_below=1.01))
    edit("invalid_window_null", "has a window", lambda c: c.update(window=None))

    # §2.6: the sequential block
    edit("invalid_flow_bad_charset", "flow, env and attempt", lambda c: seq(c).update(flow="loan intake"))
    edit("invalid_attempt_empty", "flow, env and attempt", lambda c: seq(c).update(attempt=""))
    edit("invalid_preregistration_digest", "preregistration digest", lambda c: pre(c).update(digest="sha256:00"))
    edit(
        "invalid_classes_none_with_values",
        "classes must be",
        lambda c: pre(c)["classes"].update(values=["east"]),
    )
    edit(
        "invalid_option_classes_differ_from_automate_options",
        "classes must be",
        lambda c: c.update(automate_options=["approve", "refer"]),
        base=v16_base(option, by="option", options=three, automate=["approve", "decline"]),
    )
    edit(
        "invalid_segment_values_unsorted",
        "classes must be",
        lambda c: pre(c)["classes"].update(values=["north", "east", "west"]),
        base=seg,
    )
    edit(
        "invalid_segment_without_field",
        "classes must be",
        lambda c: pre(c)["classes"].update(field=None),
        base=seg,
    )
    prereg_msg = "preregistration out of range"
    edit("invalid_exploration_rate_zero", prereg_msg, lambda c: pre(c).update(exploration_rate=0.0))
    edit("invalid_interim_rule", prereg_msg, lambda c: pre(c).update(interim_rule="follow_agent"))
    edit("invalid_stopping_rule", prereg_msg, lambda c: pre(c).update(stopping_rule="fixed_n"))
    edit("invalid_horizon_zero", prereg_msg, lambda c: pre(c).update(label_horizon_days=0))
    edit("invalid_ttl_above_limit", prereg_msg, lambda c: pre(c).update(ttl_days=3651))
    edit("invalid_cycles_zero", prereg_msg, lambda c: pre(c).update(min_weekly_cycles=0))
    edit(
        "invalid_no_news_label_not_an_option",
        prereg_msg,
        lambda c: pre(c).update(no_news_rule={"label": "maybe", "observable_options": ["yes"]}),
    )
    results_msg = "results must have one entry per pre-registered class, in order"
    edit("invalid_results_order", results_msg, lambda c: seq(c)["results"].reverse(), base=seg)
    edit("invalid_results_missing_class", results_msg, lambda c: seq(c)["results"].pop(), base=seg)
    each_msg = "each result has errors at most n"
    edit(
        "invalid_delta_not_split", each_msg, lambda c: [r.update(delta=V16_DELTA) for r in seq(c)["results"]], base=seg
    )
    edit("invalid_errors_above_n", each_msg, lambda c: seq(c)["results"][0].update(errors=301))
    huge = v16_base([(None, 1_000_000_001, 0)])
    bad("invalid_n_above_cap", huge, each_msg)
    edit(
        "invalid_record_ref_untyped", "record_range first and last", lambda c: rr(c).update(first="sha256:" + "0" * 64)
    )
    edit(
        "invalid_record_ref_uppercase_hex",
        "record_range first and last",
        lambda c: rr(c).update(last=_rec("x").upper()),
    )
    range_msg = "record_range: decided equals n"
    edit("invalid_decided_differs_from_n", range_msg, lambda c: rr(c).update(decided=2499))
    edit("invalid_tested_differs_from_results", range_msg, lambda c: rr(c).update(tested=301))
    edit("invalid_audit_n_differs", range_msg, lambda c: c["audit"].update(n=299))
    edit("invalid_revision_order", range_msg, lambda c: rr(c).update(revision_from=5))
    labels_msg = "labels: each group sums to tested"
    edit(
        "invalid_decider_choice_counted",
        labels_msg,
        lambda c: seq(c)["labels"]["basis"].update(action_conditional=299, decider_choice=1),
    )
    edit("invalid_basis_sum", labels_msg, lambda c: seq(c)["labels"]["basis"].update(action_conditional=299))
    edit(
        "invalid_resolution_sum",
        labels_msg,
        lambda c: seq(c)["labels"]["resolution"].update(observed=1),
    )
    edit(
        "invalid_action_conditional_under_ground_truth",
        labels_msg,
        lambda c: seq(c)["labels"]["basis"].update(ground_truth=290, action_conditional=10),
        base=v16_base(basis="ground_truth", rule="no"),
    )
    edit(
        "invalid_no_news_without_rule",
        labels_msg,
        lambda c: seq(c)["labels"]["resolution"].update(observed=296, no_news=1, missing_as_error=2),
    )
    audit_msg = "audit must be sample at the exploration rate"
    edit("invalid_audit_rate_differs", audit_msg, lambda c: c["audit"].update(rate=0.5))
    edit(
        "invalid_audit_full_label_under_exploration",
        audit_msg,
        lambda c: c["audit"].update(mode="full-label", rate=1, propensity_logged=False),
    )
    edit(
        "invalid_audit_sample_under_ground_truth",
        audit_msg,
        lambda c: c["audit"].update(mode="sample", rate=0.2, propensity_logged=True),
        base=v16_base(basis="ground_truth", rule="no"),
    )
    dates_msg = "dates: sealed_at <= window.start"
    edit("invalid_sealed_after_window_start", dates_msg, lambda c: pre(c).update(sealed_at="2026-08-04T00:00:00Z"))
    edit("invalid_horizon_not_passed", dates_msg, lambda c: rr(c).update(cutoff="2026-11-10T00:00:00Z"))
    edit("invalid_cutoff_after_fitted_at", dates_msg, lambda c: c.update(fitted_at="2026-11-11T00:00:00Z"))
    edit("invalid_window_shorter_than_cycles", dates_msg, lambda c: pre(c).update(min_weekly_cycles=11))
    edit(
        "invalid_expires_from_window_end",
        "expires_at must be record_range.cutoff + ttl_days",
        lambda c: c.update(expires_at="2027-01-10T00:00:00Z"),
    )

    edit(
        "invalid_cutoff_before_resolution_window",
        dates_msg,
        lambda c: rr(c).update(cutoff="2026-11-11T12:00:00Z"),  # the horizon passed, the window + horizon has not
    )
    # §2.7: levels below 10^-12, dates past 9999 and leap seconds are refused, not computed
    floor_msg = "alpha and delta / K must each be at least 10^-12"
    edit(
        "invalid_delta_below_floor",
        floor_msg,
        lambda c: [c.update(delta=1e-308), *(r.update(delta=1e-308) for r in seq(c)["results"])],
    )
    edit("invalid_tail_level_below_floor", prereg_msg, lambda c: pre(c).update(tail_level=1e-308))
    edit(
        "invalid_expires_past_9999",
        "expires_at must be record_range.cutoff + ttl_days",
        lambda c: [rr(c).update(cutoff="9999-12-01T00:00:00Z"), c.update(fitted_at="9999-12-01T06:00:00Z")],
    )
    edit(
        "invalid_window_end_past_9999",
        dates_msg,
        lambda c: [
            pre(c).update(sealed_at="9999-10-19T00:00:00Z"),
            c["window"].update(start="9999-10-21T00:00:00Z", end="9999-12-30T00:00:00Z"),
        ],
    )
    leap_msg = "a v1.6 date has no leap second"
    edit(
        "invalid_leap_second_cutoff",
        leap_msg,
        lambda c: [rr(c).update(cutoff="2026-11-11T23:59:60Z"), c.update(expires_at="2027-02-09T23:59:60Z")],
    )

    # §2.7: the exploration draw (§1.7)
    def exp(c: dict[str, Any]) -> Any:
        return c["sequential"]["preregistration"]["exploration"]

    explore_msg = "under exploration:"
    edit("invalid_salt_mismatch", "does not match salt_commitment", lambda c: exp(c).update(salt="0" * 64))
    edit("invalid_salt_null", "reveals its salt", lambda c: exp(c).update(salt=None))
    edit("invalid_salt_uppercase", "reveals its salt", lambda c: exp(c).update(salt=V16_SALT.upper()))
    edit("invalid_salt_commitment_form", explore_msg, lambda c: exp(c).update(salt_commitment=V16_SALT))
    edit("invalid_exploration_null", explore_msg, lambda c: pre(c).update(exploration=None))
    edit("invalid_bucket_version", explore_msg, lambda c: exp(c).update(bucket_version="bp1"))
    edit("invalid_unit_subject", explore_msg, lambda c: exp(c).update(unit="subject"))
    edit("invalid_unit_source", explore_msg, lambda c: exp(c).update(unit_source="subject_id"))
    edit("invalid_unit_key_id_under_decision_id", explore_msg, lambda c: exp(c).update(unit_key_id="unit-key-1"))
    edit(
        "invalid_unit_key_id_missing",
        explore_msg,
        lambda c: exp(c).update(unit_source="business_event_id", unit_key_id=None),
    )
    edit("invalid_experiment_id_charset", explore_msg, lambda c: exp(c).update(experiment_id="exp 1"))
    edit("invalid_resolution_window_null", explore_msg, lambda c: pre(c).update(resolution_window_hours=None))
    edit(
        "invalid_resolution_window_longer_than_horizon",
        explore_msg,
        lambda c: pre(c).update(resolution_window_hours=24 * V16_HORIZON + 1),
    )
    edit(
        "invalid_rate_not_whole_basis_points",
        explore_msg,
        lambda c: [pre(c).update(exploration_rate=0.20005), c["audit"].update(rate=0.20005)],
    )
    gt = v16_base(basis="ground_truth", rule="no")
    gt_null = "under ground_truth, exploration and resolution_window_hours are null"
    edit(
        "invalid_exploration_under_ground_truth",
        gt_null,
        lambda c: pre(c).update(exploration=copy.deepcopy(exp(v16_base()))),
        base=gt,
    )
    edit(
        "invalid_resolution_window_under_ground_truth",
        gt_null,
        lambda c: pre(c).update(resolution_window_hours=24),
        base=gt,
    )
    edit("invalid_model_verification", prereg_msg, lambda c: pre(c).update(model_verification="trusted"))
    edit(
        "invalid_eligibility_unsorted",
        prereg_msg,
        lambda c: pre(c).update(eligibility=["max_amount", "country_list"]),
    )
    edit("invalid_eligibility_charset", prereg_msg, lambda c: pre(c).update(eligibility=["max amount"]))

    # §2.7: per-class status counts, re-scores and the reconciliation
    edit(
        "invalid_status_sum",
        each_msg,
        lambda c: seq(c)["results"][0]["status"].update(answered=296),
    )
    edit("invalid_rescored_above_n", each_msg, lambda c: seq(c)["results"][0].update(rescored=301))
    edit(
        "invalid_rescored_under_receipt",
        each_msg,
        lambda c: seq(c)["results"][0].update(rescored=1),
        base=v16_base(verification="receipt"),
    )

    def rec(c: dict[str, Any]) -> Any:
        return c["sequential"]["reconciliation"]

    gt_msg = gt_msg_early = "under ground_truth: no not_executed"
    rec_msg = "reconciliation: unclassifiable, duplicates, pre_known and erased at most their limits"
    u_base = v16_base(unclassified, by="segment", field="region", unclassifiable=2)
    edit(
        "invalid_unclassifiable_above_limit",
        rec_msg,
        lambda c: pre(c)["limits"].update(unclassifiable=1),
        base=u_base,
    )
    edit(
        "invalid_unclassifiable_above_errors",
        rec_msg,
        lambda c: rec(c).update(unclassifiable=5),  # at its limit, but above the class's 4 errors
        base=v16_base([(None, first_crossing(4, V16_ALPHA, V16_DELTA), 4)]),
    )
    edit("invalid_draws_sum", rec_msg, lambda c: rec(c)["draws"].update(unsealed=10))
    edit("invalid_lost_draws_above_limit", rec_msg, lambda c: rec(c)["draws"].update(lost=1))
    edit("invalid_tail_status_sum", rec_msg, lambda c: rec(c)["tail"].update(selected=159))
    # the statistics review's fields (spec v1.6 §1.1, §1.3, §1.6, §2.3, §2.5, §2.6)
    edit("invalid_duplicates_above_limit", rec_msg, lambda c: rec(c).update(duplicates=4))
    edit("invalid_pre_known_above_limit", rec_msg, lambda c: rec(c).update(pre_known=3))
    edit("invalid_erased_above_limit", rec_msg, lambda c: rec(c).update(erased=3))
    edit("invalid_pauses_above_budget_count", rec_msg, lambda c: rec(c)["pauses"].update(count=3))
    edit("invalid_pauses_above_budget_seconds", rec_msg, lambda c: rec(c)["pauses"].update(seconds=86401))
    edit(
        "invalid_pauses_longer_than_window",
        dates_msg,
        lambda c: [pre(c)["pause_budget"].update(seconds=7_000_000), rec(c)["pauses"].update(seconds=6_048_001)],
    )
    edit("invalid_fidelity_checked_above_sample", rec_msg, lambda c: rec(c).update(fidelity_checked=51))
    edit("invalid_fidelity_checked_short_of_sample", rec_msg, lambda c: rec(c).update(fidelity_checked=49))
    edit(
        "invalid_rescored_untested_under_receipt",
        rec_msg,
        lambda c: rec(c).update(rescored_untested=1),
        base=v16_base(verification="receipt"),
    )
    edit("invalid_tail_errors_above_resolved", rec_msg, lambda c: rec(c)["tail"].update(resolved=2, errors=3))
    edit(
        "invalid_lost_draw_not_charged",
        rec_msg,
        lambda c: [pre(c)["limits"].update(lost_draws=1), rec(c)["draws"].update(lost=1)],
    )  # a lost draw is an unsealed unit of every class: unsealed stays 0 here
    lost_one = v16_base()
    pre(lost_one)["limits"].update(lost_draws=1)
    rec(lost_one)["draws"].update(lost=1)
    r0 = seq(lost_one)["results"][0]
    r0["unsealed"] = 1
    r0["status"]["answered"] -= 1
    ok("valid_lost_draw_charged", lost_one)
    edit(
        "invalid_lost_draw_above_errors",
        rec_msg,
        lambda c: [
            pre(c)["limits"].update(lost_draws=6),
            rec(c)["draws"].update(lost=6),
            seq(c)["results"][0].update(unsealed=6),
            seq(c)["results"][0]["status"].update(answered=seq(c)["results"][0]["status"]["answered"] - 6),
        ],
    )
    tail_msg = "the tail monitor tripped"
    edit("invalid_tail_monitor_tripped", tail_msg, lambda c: rec(c)["tail"].update(resolved=120, errors=18))
    edit("invalid_tail_level_one", prereg_msg, lambda c: pre(c).update(tail_level=1.0))
    edit("invalid_fidelity_sample_zero_under_recompute", prereg_msg, lambda c: pre(c).update(fidelity_sample=0))
    edit(
        "invalid_fidelity_sample_under_receipt",
        prereg_msg,
        lambda c: pre(c).update(fidelity_sample=1),
        base=v16_base(verification="receipt"),
    )
    edit("invalid_max_window_below_cycles", prereg_msg, lambda c: pre(c).update(max_window_days=27))
    edit("invalid_adjudication_days_above_limit", prereg_msg, lambda c: pre(c).update(adjudication_days=366))
    edit(
        "invalid_observable_options_empty",
        prereg_msg,
        lambda c: pre(c)["no_news_rule"].update(observable_options=[]),
        base=v16_base(rule="yes"),
    )
    edit(
        "invalid_observable_option_not_an_option",
        prereg_msg,
        lambda c: pre(c)["no_news_rule"].update(observable_options=["maybe"]),
        base=v16_base(rule="yes"),
    )
    edit(
        "invalid_observable_options_unsorted",
        prereg_msg,
        lambda c: pre(c)["no_news_rule"].update(observable_options=["yes", "no"]),
        base=v16_base(rule="yes"),
    )
    edit("invalid_window_longer_than_max", dates_msg, lambda c: pre(c).update(max_window_days=69))
    edit(
        "invalid_cutoff_before_adjudication",
        dates_msg,
        lambda c: pre(c).update(adjudication_days=1),
    )
    edit(
        "invalid_unsealed_status_sum",
        each_msg,
        lambda c: seq(c)["results"][0].update(unsealed=1),  # the status count still sums to n
    )
    edit(
        "invalid_unsealed_under_ground_truth",
        gt_msg_early,
        lambda c: [
            seq(c)["results"][0].update(unsealed=1),
            seq(c)["results"][0]["status"].update(answered=seq(c)["results"][0]["status"]["answered"] - 1),
        ],
        base=v16_base(basis="ground_truth", rule="no"),
    )
    edit(
        "invalid_adjudicated_above_contested",
        labels_msg,
        lambda c: seq(c)["labels"].update(contested=1, adjudicated=2),
    )
    edit(
        "invalid_unadjudicated_above_missing",
        labels_msg,
        lambda c: seq(c)["labels"].update(contested=3, adjudicated=0),
        base=v16_base(rule="yes"),
    )
    contested = v16_base()
    seq(contested)["labels"].update(contested=4, adjudicated=2)
    ok("valid_contested_labels", contested)
    edit(
        "invalid_pre_known_above_tested",
        range_msg,
        lambda c: [pre(c)["limits"].update(pre_known=10**6), rec(c).update(pre_known=301)],
    )
    edit(
        "invalid_results_sum_ignores_unclassifiable",
        range_msg,
        lambda c: rec(c).update(unclassifiable=1),
        base=u_base,
    )
    edit("invalid_health_digest", "health_digest", lambda c: rec(c).update(health_digest="sha256:" + "A" * 64))
    edit(
        "invalid_outcome_source_table",
        "outcome_source",
        lambda c: rr(c).update(outcome_source={"table": "lake outcomes", "snapshot_id": "1"}),
    )
    edit(
        "invalid_outcome_source_snapshot",
        "outcome_source",
        lambda c: rr(c).update(outcome_source={"table": "lake.outcomes", "snapshot_id": "12345678901234567890"}),
    )
    edit(
        "invalid_not_executed_under_ground_truth",
        gt_msg,
        lambda c: seq(c)["labels"]["resolution"].update(
            observed=seq(c)["labels"]["resolution"]["observed"] - 1, not_executed=1
        ),
        base=gt,
    )
    edit(
        "invalid_explore_refused_under_ground_truth",
        gt_msg,
        lambda c: seq(c)["results"][0]["status"].update(answered=297, explore_refused=1),
        base=gt,
    )
    edit("invalid_draws_under_ground_truth", gt_msg, lambda c: rec(c)["draws"].update(answered=1, unsealed=1), base=gt)
    edit(
        "invalid_tail_selected_under_ground_truth",
        gt_msg,
        lambda c: rec(c)["tail"].update(selected=1, status={**STATUS_ZERO, "answered": 1}),
        base=gt,
    )

    # the fields of another spec
    missing = v16_base()
    del missing["sequential"]
    bad("invalid_missing_sequential", missing, "requires `sequential`")
    in_v15 = make_base(ct.SPEC_V1_5)
    in_v15["sequential"] = copy.deepcopy(v16_base()["sequential"])
    bad("invalid_sequential_in_v1_5", in_v15, "unknown field `sequential`")
    edit("invalid_unknown_sequential_field", "unknown field", lambda c: seq(c).update(ucb=0.04))
    edit("invalid_unknown_result_field", "unknown field", lambda c: seq(c)["results"][0].update(ucb=0.04))

    # the tenant, key, signed bytes and the expected flow and environment (spec v1.6 §3, §4)
    v15_ok = ct.sign(make_base(ct.SPEC_V1_5), KEY)
    out["invalid_v1_5_certificate"] = (v15_ok, op, False, "verify_sequential verifies a decision-certificate.v1.6")
    body = {k: v for k, v in v16_base().items() if k != "signature"}
    body["signer_key_id"] = ct.key_id(KEY.public_key())
    v15_framed = {
        **body,
        "signature": ct.b64url(KEY.sign(f"{ct.CONTEXTS[ct.SPEC_V1_5]}\n{TENANT}\n".encode() + ct.canonical(body))),
    }
    bad("invalid_signed_with_v1_5_context", {}, "signature", signed=v15_framed)
    bad("invalid_signature_over_bare_jcs", {}, "signature", signed=sign_bare(v16_base(), KEY))
    whole = {
        **body,
        "signature": ct.b64url(KEY.sign(f"{ct.CONTEXTS[ct.SPEC_V1_6]}\n{TENANT}\n".encode() + ct.canonical(body))),
    }  # the v1.6 prefix over the whole JCS, not its digest: not the v1.6 signed message (spec v1.6 §3)
    bad("invalid_signed_over_whole_document", {}, "signature", signed=whole)
    bad("invalid_prefix_for_another_tenant", v16_base(), "signature", tenant="other-bank")
    other = v16_base()
    other["tenant"] = "other-bank"
    bad("invalid_wrong_tenant", other, "is for tenant other-bank")
    bad("invalid_key_not_in_tenant_set", v16_base(), "not a trusted key", key=OTHER)
    bad("invalid_operator_key_on_hosted_cert", hosted, "may not sign in this mode")
    bad("invalid_wrong_flow", v16_base(), "is for flow loan-intake")
    expect["invalid_wrong_flow"] = (TENANT, "card-disputes", ENV)
    bad("invalid_wrong_env", v16_base(), "is for environment live")
    expect["invalid_wrong_env"] = (TENANT, FLOW, "sandbox")
    tampered = ct.sign(v16_base(), KEY)
    tampered["sequential"]["results"][0]["errors"] = 4  # fewer errors after signing: still crosses, never verifies
    out["invalid_tampered_errors"] = (tampered, op, False, "signature")

    result = {}
    for name, (cert, trusted, valid, error) in out.items():
        t, flow, env = expect.get(name, (TENANT, FLOW, ENV))
        body = {k: v for k, v in cert.items() if k != "signature"}
        result[name] = {
            "name": name,
            "certificate": cert,
            "tenant": t,
            "flow": flow,
            "env": env,
            "keys": trusted,
            "body_jcs_b64": base64.b64encode(ct.canonical(body)).decode(),
            "certificate_id": ct.certificate_id(cert),
            "valid": valid,
            "error": error,
        }
    return result


def v16_mutations() -> list[dict[str, Any]]:
    """Signed v1.6 certificates the schema rejects, one per field and edit, from a segment-class certificate and,
    for `signer`, a hosted one."""
    fx = v16_fixtures()
    schema = ct.schema(ct.SPEC_V1_6)
    out = []
    for start, key, only in [("valid_segment_classes", KEY, None), ("valid_hosted", HOSTED, "signer")]:
        cert0 = fx[start]["certificate"]
        body0 = {k: v for k, v in cert0.items() if k not in ("signature", "signer_key_id")}
        out += _mutated(body0, key, only, schema, ct.SPEC_V1_6)
    return out


def _v16_set(root: Path) -> dict[Path, str]:
    files = {root / f"{n}.json": json.dumps(f, indent=2, ensure_ascii=False) + "\n" for n, f in v16_fixtures().items()}
    m = {
        "tenant": TENANT,
        "flow": FLOW,
        "env": ENV,
        "keys": {**moded(keys(KEY)), **moded(keys(HOSTED), HOST)},
        "cases": v16_mutations(),
    }
    assert len(m["cases"]) > 150
    files[root / "mutations" / "schema_invalid.json"] = json.dumps(m, indent=1, ensure_ascii=False) + "\n"
    return files


# ---------- v1.7: challenger attempts, release trains and the delta budget (spec v1.7) ----------

# A control plane's READY refuses an attempt above 0.02, its per-READY debit (spec v1.7 §1.5): every v1.7 fixture, and
# the v1.6 champion beside it, seals delta = 0.02, a debit of 20000 ppm against 0.1 per rolling year.
V17_DELTA = 0.02
V17_BUDGET = {"window_days": 365, "total_ppm": 100000, "spent_ppm": 20000, "debit_ppm": 20000}
# a challenger beside the v1.6 champion `v17_v16()`: pre-registered after the champion was issued and before it
# expires, measured over four weekly cycles, issued before the champion expires
V17_DATES = {
    "sealed": "2026-11-13T00:00:00Z",
    "start": "2026-11-14T00:00:00Z",
    "end": "2026-12-12T00:00:00Z",
    "cutoff": "2027-01-12T00:00:00Z",
    "fitted": "2027-01-12T06:00:00Z",
    "expires": "2027-04-12T00:00:00Z",
}
V17_NOW = "2027-01-20T00:00:00Z"  # a promotion time before both certificates' expires_at


def v17_v16(**kw: Any) -> dict[str, Any]:
    """`v16_base(**kw)` at delta `V17_DELTA`, with counts that cross there."""
    return v16_base(**{"results": [(None, 320, 5)], "delta": V17_DELTA, **kw})


V17_SALT = hashlib.sha256(b"decision-cert v1.7 fixture challenger salt").hexdigest()  # a TEST salt
V17_EXPERIMENT = "exp-01JD7Q2M8V0000000000000002"


def v17_base(
    champion: dict[str, Any] | None = None,
    changes: Sequence[str] = (),
    *,
    budget: dict[str, int] | None = None,
    attempt: str = "att-2026-11-13-1",
    model_id: str | None = None,
    config: bytes | None = None,
    eligibility: list[str] | None = None,
    **kw: Any,
) -> dict[str, Any]:
    """A v1.7 certificate: `v17_v16(**kw)` with role, challenger and budget. With `champion` (a signed v1.6 or v1.7
    certificate) it is a challenger beside it, dated after it (`V17_DATES`), citing it and declaring `changes`;
    `model_id`, `config` (the frozen configuration's bytes) and `eligibility` change those values."""
    out = v17_v16(**kw)
    out.update(spec=ct.SPEC_V1_7, issuer={"tool": "decision-cert", "version": "0.11.0"})
    s = out["sequential"]
    p = s["preregistration"]
    if champion is not None:
        d = V17_DATES
        out.update(window={"start": d["start"], "end": d["end"]}, fitted_at=d["fitted"], expires_at=d["expires"])
        s["attempt"] = attempt
        p["digest"] = "sha256:" + hashlib.sha256(f"sealed pre-registration {attempt}".encode()).hexdigest()
        p["sealed_at"] = d["sealed"]
        s["record_range"].update(cutoff=d["cutoff"], revision_from=5, revision_to=6)
        if p["exploration"] is not None:
            p["exploration"].update(experiment_id=V17_EXPERIMENT, salt_commitment=dc.salt_commitment(V17_SALT))
            p["exploration"]["salt"] = V17_SALT
    if model_id is not None:
        out["model_id"] = model_id
    if config is not None:
        p["config_digest"] = "sha256:" + hashlib.sha256(config).hexdigest()
    if eligibility is not None:
        p["eligibility"] = eligibility
    s["role"] = "standalone" if champion is None else "challenger"
    s["challenger"] = (
        None if champion is None else {"champion": ct.champion_citation(champion), "changes": list(changes)}
    )
    s["budget"] = dict(budget or V17_BUDGET)
    return out


V17_RELEASE = "b1/lightgbm@lgbm-4.8.0-seed7"  # the challenger's model release in a release train


def v17_champion() -> dict[str, Any]:
    """The v1.6 champion every challenger fixture runs beside: `v17_v16()`, signed."""
    return ct.sign(v17_v16(), KEY)


def v17_fixtures() -> dict[str, dict[str, Any]]:
    """The v1.7 set: standalone and challenger attempts under both bases, a renewal, a hosted signer, and a
    certificate a verifier must refuse for each check of spec v1.7 §2.5, §3 and §4.1."""
    op = moded(keys(KEY))
    hosted_keys = {**op, **moded(keys(HOSTED), HOST)}
    champion = v17_champion()
    out: V16Out = {}

    def ok(name: str, cert: dict[str, Any], key: Ed25519PrivateKey = KEY, trusted: dict[str, Any] = op) -> None:
        out[name] = (ct.sign(cert, key), trusted, True, None)

    def bad(name: str, cert: dict[str, Any], error: str, **kw: Any) -> None:
        signed = kw.get("signed") or ct.sign(cert, kw.get("key", KEY), tenant=kw.get("tenant"))
        out[name] = (signed, kw.get("trusted", op), False, error)

    def release() -> dict[str, Any]:
        return v17_base(champion, ["model_release"], model_id=V17_RELEASE)

    ok("valid_standalone", v17_base())
    ok("valid_standalone_ground_truth", v17_base(basis="ground_truth", rule="no"))
    ok("valid_challenger_model_release", release())
    ok(
        "valid_challenger_ground_truth_shadow",
        v17_base(champion, ["model_release"], model_id=V17_RELEASE, basis="ground_truth", rule="no"),
    )
    ok("valid_challenger_renewal", v17_base(champion))
    ok(
        "valid_challenger_train",
        v17_base(
            champion,
            ["configuration", "eligibility", "model_release"],
            model_id=V17_RELEASE,
            config=b"frozen configuration, train 2",
            eligibility=["max_amount", "min_tenure"],
        ),
    )
    hosted = release()
    hosted["signer"] = {"mode": "hosted", "host": ct.key_id(HOST.public_key())}
    ok("valid_challenger_hosted", hosted, HOSTED, hosted_keys)
    ok("valid_budget_spent_to_total", v17_base(budget={**V17_BUDGET, "spent_ppm": 80000}))
    ok("valid_challenger_beside_v1_7_champion", v17_base(ct.sign(v17_base(), KEY), attempt="att-2026-11-13-2"))

    def edit(name: str, error: str, change: Any, base: dict[str, Any] | None = None, **kw: Any) -> None:
        cert = copy.deepcopy(base) if base is not None else release()
        change(cert)
        bad(name, cert, error, **kw)

    def seq(c: dict[str, Any]) -> Any:
        return c["sequential"]

    def cited(c: dict[str, Any]) -> Any:
        return c["sequential"]["challenger"]["champion"]

    def budget(c: dict[str, Any]) -> Any:
        return c["sequential"]["budget"]

    # §2.2: the role
    role = "role must be standalone with challenger null"
    edit("invalid_standalone_with_challenger", role, lambda c: seq(c).update(role="standalone"))
    edit("invalid_challenger_without_champion", role, lambda c: seq(c).update(role="challenger"), v17_base())
    edit("invalid_role_unknown", role, lambda c: seq(c).update(role="shadow"))
    # §2.4, §2.5: the budget
    ranges = "budget: window_days 1 to 3650"
    edit("invalid_budget_window_zero", ranges, lambda c: budget(c).update(window_days=0))
    edit("invalid_budget_window_long", ranges, lambda c: budget(c).update(window_days=3651))
    edit("invalid_budget_total_zero", ranges, lambda c: budget(c).update(total_ppm=0))
    edit("invalid_budget_total_whole", ranges, lambda c: budget(c).update(total_ppm=1000000))
    edit("invalid_budget_spent_whole", ranges, lambda c: budget(c).update(spent_ppm=1000000))
    edit("invalid_budget_debit_zero", ranges, lambda c: budget(c).update(debit_ppm=0))
    ledger = "budget: delta must be debit_ppm / 10^6"
    edit("invalid_budget_debit_not_delta", ledger, lambda c: budget(c).update(debit_ppm=50000))
    edit("invalid_budget_overspent", ledger, lambda c: budget(c).update(spent_ppm=80001))
    # §2.3, §2.5: the champion and the changes
    names = "challenger changes must be distinct names"
    edit("invalid_changes_unknown", names, lambda c: seq(c)["challenger"].update(changes=["model_release", "prompt"]))
    edit(
        "invalid_changes_unsorted",
        names,
        lambda c: seq(c)["challenger"].update(changes=["model_release", "alpha"]),
    )
    edit(
        "invalid_changes_repeated",
        names,
        lambda c: seq(c)["challenger"].update(changes=["model_release", "model_release"]),
    )
    forms = "challenger champion: certificate_id"
    edit("invalid_champion_id_form", forms, lambda c: cited(c).update(certificate_id="sha256:AB"))
    edit("invalid_champion_spec_v1_5", forms, lambda c: cited(c).update(spec=ct.SPEC_V1_5))
    edit("invalid_champion_attempt_form", forms, lambda c: cited(c).update(attempt="a b"))
    edit("invalid_champion_model_id_form", forms, lambda c: cited(c).update(model_id="lightgbm"))
    edit("invalid_champion_manifest_form", forms, lambda c: cited(c).update(manifest_hash="ab"))
    edit(
        "invalid_sealed_at_champion_expiry",
        "pre-registered before its champion's expires_at",
        lambda c: cited(c).update(expires_at=V17_DATES["sealed"]),
    )
    edit(
        "invalid_champion_expiry_leap_second",
        "no leap second",
        lambda c: cited(c).update(expires_at="2027-02-10T23:59:60Z"),
    )
    edit(
        "invalid_champion_expiry_form",
        "is not YYYY-MM-DDTHH:MM:SSZ",
        lambda c: cited(c).update(expires_at="2027-02-10"),
    )
    same = "a challenger's attempt and pre-registration differ from its champion's"
    edit("invalid_same_attempt", same, lambda c: seq(c).update(attempt=cited(c)["attempt"]))
    edit(
        "invalid_same_preregistration",
        same,
        lambda c: seq(c)["preregistration"].update(digest=cited(c)["preregistration_digest"]),
    )
    edit(
        "invalid_same_experiment",
        "experiment_id differs from its champion's",
        lambda c: seq(c)["preregistration"]["exploration"].update(experiment_id=cited(c)["experiment_id"]),
    )
    release_msg = "challenger changes list model_release exactly when"
    edit("invalid_release_not_listed", release_msg, lambda c: seq(c)["challenger"].update(changes=[]))
    edit("invalid_release_listed_unchanged", release_msg, lambda c: c.update(model_id=cited(c)["model_id"]))
    edit(
        "invalid_manifest_changed_unlisted",
        release_msg,
        lambda c: c.update(manifest_hash="sha256:" + "cd" * 32),
        v17_base(champion),
    )
    # a v1.6 check still applies to a v1.7 certificate, and so do v1.2's and v1.3's
    edit("invalid_v1_6_check_still_applies", "did not cross", lambda c: seq(c)["results"][0].update(errors=40))
    edit(
        "invalid_automate_options_not_options",
        "automate_options must name one or more of the options",
        lambda c: c.update(automate_options=["yes", "maybe"]),
    )
    edit(
        "invalid_confidence_bins_not_rising",
        "confidence_bins must rise strictly from 0 to 1",
        lambda c: c.update(confidence_bins=[0, 0.9, 0.5, 1]),
    )
    edit(
        "invalid_temperature_negative",
        "temperature",
        lambda c: c["calibration_map"]["params"].update(temperature=-1.0),
    )

    # the fields of another spec
    for f in ("role", "challenger", "budget"):
        edit(f"invalid_missing_{f}", f"missing field `{f}`", lambda c, f=f: seq(c).pop(f))
    edit("invalid_unknown_budget_field", "unknown field `refund_ppm`", lambda c: budget(c).update(refund_ppm=0))
    edit("invalid_unknown_champion_field", "unknown field `alpha`", lambda c: cited(c).update(alpha=0.05))
    edit("invalid_unknown_sequential_field", "unknown field `ucb`", lambda c: seq(c).update(ucb=0.04))
    in_v16 = release()
    in_v16["spec"] = ct.SPEC_V1_6
    bad("invalid_challenger_in_v1_6", in_v16, "unknown field `budget`")

    # the tenant, key, signed bytes, flow and environment (spec v1.7 §3, §4.1)
    body = {k: v for k, v in release().items() if k != "signature"}
    body["signer_key_id"] = ct.key_id(KEY.public_key())
    v16_framed = {
        **body,
        "signature": ct.b64url(KEY.sign(dc.signed_bytes_v1_6(TENANT, ct.canonical(body)))),
    }  # the v1.6 message over a v1.7 body: a v1.7 signature never verifies as v1.6, or the reverse (spec v1.7 §3)
    bad("invalid_signed_with_v1_6_context", {}, "signature", signed=v16_framed)
    bad("invalid_signature_over_bare_jcs", {}, "signature", signed=sign_bare(release(), KEY))
    bad("invalid_prefix_for_another_tenant", release(), "signature", tenant="other-bank")
    other = release()
    other["tenant"] = "other-bank"
    bad("invalid_wrong_tenant", other, "is for tenant other-bank")
    bad("invalid_key_not_in_tenant_set", release(), "not a trusted key", key=OTHER)
    bad("invalid_operator_key_on_hosted_cert", hosted, "may not sign in this mode")
    tampered = ct.sign(release(), KEY)
    tampered["sequential"]["budget"]["spent_ppm"] = 0  # less spent after signing: still in budget, never verifies
    out["invalid_tampered_budget"] = (tampered, op, False, "signature")
    expect = {"invalid_wrong_flow": (TENANT, "card-disputes", ENV), "invalid_wrong_env": (TENANT, FLOW, "sandbox")}
    bad("invalid_wrong_flow", release(), "is for flow loan-intake")
    bad("invalid_wrong_env", release(), "is for environment live")

    result = {}
    for name, (cert, trusted, valid, error) in out.items():
        t, flow, env = expect.get(name, (TENANT, FLOW, ENV))
        body = {k: v for k, v in cert.items() if k != "signature"}
        result[name] = {
            "name": name,
            "certificate": cert,
            "tenant": t,
            "flow": flow,
            "env": env,
            "keys": trusted,
            "body_jcs_b64": base64.b64encode(ct.canonical(body)).decode(),
            "certificate_id": ct.certificate_id(cert),
            "valid": valid,
            "error": error,
        }
    return result


def v17_mutations() -> list[dict[str, Any]]:
    """Signed v1.7 certificates the schema rejects, one per field and edit of `sequential`'s role, challenger and
    budget, from a challenger certificate and a standalone one."""
    fx = v17_fixtures()
    schema = ct.schema(ct.SPEC_V1_7)
    out = []
    for start in ("valid_challenger_model_release", "valid_standalone"):
        cert0 = fx[start]["certificate"]
        body0 = {k: v for k, v in cert0.items() if k not in ("signature", "signer_key_id")}
        out += [
            m
            for m in _mutated(body0, KEY, "sequential", schema, ct.SPEC_V1_7)
            if m["path"].split(".")[1:2] and m["path"].split(".")[1] in dc._challenger.FIELDS
        ]
    return out


def v17_promotions() -> dict[str, dict[str, Any]]:
    """Promotion vectors (spec v1.7 §4.2): a challenger, the champion it would replace, the expected tenant, flow,
    environment and `now`, and the verdict of `verify_promotion`."""
    op = moded(keys(KEY))
    champion = v17_champion()
    out: dict[str, tuple[dict[str, Any], dict[str, Any], str, bool, str | None]] = {}

    def case(name: str, challenger: dict[str, Any], champ: dict[str, Any], error: str | None = None, **kw: Any) -> None:
        signed = challenger if "signature" in challenger else ct.sign(challenger, KEY)
        out[name] = (signed, champ, kw.get("now", V17_NOW), error is None, error)

    def release(champ: dict[str, Any] = champion, **kw: Any) -> dict[str, Any]:
        return v17_base(champ, ["model_release"], model_id=V17_RELEASE, **kw)

    case("valid_model_release", release(), champion)
    case("valid_renewal", v17_base(champion), champion)
    case(
        "valid_train",
        v17_base(
            champion,
            ["configuration", "eligibility", "model_release"],
            model_id=V17_RELEASE,
            config=b"frozen configuration, train 2",
            eligibility=["max_amount", "min_tenure"],
        ),
        champion,
    )
    case("valid_shadow", release(basis="ground_truth", rule="no"), champion)
    v17_champ = ct.sign(v17_base(), KEY)
    case("valid_beside_v1_7_champion", v17_base(v17_champ, attempt="att-2026-11-13-2"), v17_champ)
    case("valid_just_before_champion_expiry", release(), champion, now="2027-02-09T23:59:59Z")

    np = "challenger is not promotable: "
    case("invalid_standalone", v17_base(), champion, np + "the certificate is a standalone attempt")
    tampered = copy.deepcopy(champion)
    tampered["sequential"]["results"][0]["errors"] = 4
    case("invalid_champion_tampered", release(), tampered, np + "the champion does not verify")
    v15 = ct.sign(make_base(ct.SPEC_V1_5), KEY)
    case("invalid_champion_v1_5", release(), v15, np + "the champion does not verify: certificate is not a valid")
    other_flow = v17_v16()
    other_flow["sequential"]["flow"] = "card-disputes"
    other_flow = ct.sign(other_flow, KEY)
    case("invalid_champion_other_flow", release(other_flow), other_flow, np + "the champion does not verify")
    renewal_champ = ct.sign(v17_v16(rule="yes"), KEY)
    case(
        "invalid_not_the_cited_champion",
        release(),
        renewal_champ,
        np + "the champion is not the certificate the challenger cites: its certificate_id differs",
    )
    other_domain = v17_v16()
    other_domain["domain"] = "card-limit"
    other_domain = ct.sign(other_domain, KEY)
    case(
        "invalid_domain_differs",
        release(other_domain),
        other_domain,
        np + "the champion and the challenger differ in domain, decision or options",
    )
    early = release()
    early["sequential"]["preregistration"]["sealed_at"] = "2026-11-12T03:00:00Z"  # before the champion's fitted_at
    case(
        "invalid_sealed_before_champion_issued",
        early,
        champion,
        np + "the challenger was pre-registered before its champion was issued (fitted_at)",
    )
    case(
        "invalid_eligibility_changed_unlisted",
        release(eligibility=["max_amount", "min_tenure"]),
        champion,
        np + "changes must list eligibility",
    )
    case(
        "invalid_rule_listed_unchanged",
        v17_base(champion, ["model_release", "rule"], model_id=V17_RELEASE),
        champion,
        np + "changes must list rule",
    )
    case(
        "invalid_classes_changed_unlisted",
        release(results=[("east", 200, 1), ("north", 150, 0), ("west", 400, 6)], by="segment", field="region"),
        champion,
        np + "changes must list classes",
    )
    case(
        "invalid_renewal_new_configuration",
        v17_base(champion, config=b"frozen configuration, train 2"),
        champion,
        np + "a renewal (no changes) pre-registers its champion's config_digest",
    )
    case(
        "invalid_configuration_listed_unchanged",
        v17_base(champion, ["configuration", "model_release"], model_id=V17_RELEASE),
        champion,
        np + "changes lists configuration, but the config_digest is the champion's",
    )
    low_alpha = ct.sign(v17_v16(), KEY)
    raised = release()
    raised["alpha"] = 0.06
    raised["sequential"]["challenger"]["changes"] = ["alpha", "model_release"]
    case("invalid_alpha_raised", raised, low_alpha, np + "a promotion never raises alpha")
    case("invalid_champion_expired", release(), champion, np + "the champion has expired", now=V16_EXPIRES)
    # check 8: one account, and the champion's READY in the challenger's spent (spec v1.7 §1.5)
    standalone = ct.sign(v17_base(), KEY)
    case(
        "invalid_other_account",
        v17_base(standalone, attempt="att-2026-11-13-2", budget={**V17_BUDGET, "window_days": 180}),
        standalone,
        np + "the challenger's window_days and total_ppm differ from its champion's",
    )
    case(
        "invalid_spent_omits_v1_7_champion",
        v17_base(standalone, attempt="att-2026-11-13-2", budget={**V17_BUDGET, "spent_ppm": 10000}),
        standalone,
        np + "the challenger's spent_ppm omits its champion's debit",
    )
    case(
        "invalid_spent_omits_v1_6_champion",
        release(budget={**V17_BUDGET, "spent_ppm": 0}),
        champion,
        np + "the challenger's spent_ppm omits its champion's debit",
    )
    case(
        "valid_champion_sealed_before_window",
        release(budget={**V17_BUDGET, "window_days": 30, "spent_ppm": 0}),
        champion,
    )
    lowered = release(results=[(None, first_crossing(5, 0.045, V17_DELTA), 5)])
    lowered["alpha"] = 0.045
    lowered["sequential"]["challenger"]["changes"] = ["alpha", "model_release"]
    case("valid_alpha_lowered", lowered, champion)
    threshold = release()
    threshold["abstain_below"] = 0.9
    case("invalid_abstain_below_changed_unlisted", threshold, champion, np + "changes must list abstain_below")
    lasting = v17_v16()
    lasting["sequential"]["preregistration"]["ttl_days"] = 365
    lasting["expires_at"] = "2027-11-12T00:00:00Z"  # record_range.cutoff + 365 days
    lasting = ct.sign(lasting, KEY)
    case(
        "invalid_challenger_expired",
        release(lasting),
        lasting,
        np + "the challenger has expired",
        now=V17_DATES["expires"],
    )
    bad_sig = ct.sign(release(), KEY)
    bad_sig["sequential"]["budget"]["spent_ppm"] = 0
    case("invalid_challenger_tampered", bad_sig, champion, "signature")

    result = {}
    for name, (ch, champ, now, valid, error) in out.items():
        result[name] = {
            "name": name,
            "challenger": ch,
            "champion": champ,
            "tenant": TENANT,
            "flow": FLOW,
            "env": ENV,
            "keys": op,
            "now": now,
            "valid": valid,
            "error": error,
        }
    return result


def _v17_set(root: Path) -> dict[Path, str]:
    files = {root / f"{n}.json": json.dumps(f, indent=2, ensure_ascii=False) + "\n" for n, f in v17_fixtures().items()}
    m = {
        "tenant": TENANT,
        "flow": FLOW,
        "env": ENV,
        "keys": {**moded(keys(KEY)), **moded(keys(HOSTED), HOST)},
        "cases": v17_mutations(),
    }
    assert len(m["cases"]) > 40
    files[root / "mutations" / "schema_invalid.json"] = json.dumps(m, indent=1, ensure_ascii=False) + "\n"
    return files


def _v17_promotion_set(root: Path) -> dict[Path, str]:
    files = {
        root / f"{n}.json": json.dumps(f, indent=2, ensure_ascii=False) + "\n" for n, f in v17_promotions().items()
    }
    lines = [f"{hashlib.sha256(t.encode()).hexdigest()}  {p.relative_to(root).as_posix()}" for p, t in files.items()]
    files[root / "PROMOTION.sha256"] = "\n".join(sorted(lines, key=lambda x: x.split("  ")[1])) + "\n"
    return files


def _set(spec: str, root: Path) -> dict[Path, str]:
    files = {root / f"{n}.json": json.dumps(f, indent=2, ensure_ascii=False) + "\n" for n, f in fixtures(spec).items()}
    m: dict[str, Any] = {"keys": keys(KEY), "cases": mutations(spec)}
    if spec == ct.SPEC_V1_5:
        m = {"tenant": TENANT, "keys": {**moded(keys(KEY)), **moded(keys(HOSTED), HOST)}, "cases": m["cases"]}
    assert len(m["cases"]) > 150
    files[root / "mutations" / "schema_invalid.json"] = json.dumps(m, indent=1, ensure_ascii=False) + "\n"
    return files


def _with_manifest(files: dict[Path, str], root: Path) -> dict[Path, str]:
    lines = [f"{hashlib.sha256(t.encode()).hexdigest()}  {p.relative_to(root).as_posix()}" for p, t in files.items()]
    return {**files, root / "FIXTURES.sha256": "\n".join(sorted(lines, key=lambda x: x.split("  ")[1])) + "\n"}


def rendered() -> dict[Path, str]:
    files = _set(ct.SPEC_V1, FIXTURES)
    v11 = _with_manifest(_set(ct.SPEC_V1_1, V11), V11)
    v12 = _with_manifest(_set(ct.SPEC_V1_2, V12), V12)
    v13 = _with_manifest(_set(ct.SPEC_V1_3, V13), V13)
    v14 = _with_manifest(_set(ct.SPEC_V1_4, V14), V14)
    v15 = _with_manifest(_set(ct.SPEC_V1_5, V15), V15)
    v16 = _with_manifest(_v16_set(V16), V16)
    v17 = _with_manifest(_v17_set(V17), V17)
    return {**files, **v11, **v12, **v13, **v14, **v15, **v16, **v17, **_v17_promotion_set(V17_PROMOTION)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if any fixture would change")
    args = ap.parse_args()
    stale = []
    for path, text in rendered().items():
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(path.relative_to(FIXTURES).as_posix())
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
    if stale and args.check:
        print(f"stale: {', '.join(stale)}; run tools/gen_positive_fixtures.py", file=sys.stderr)
        return 1
    print(f"{'checked' if args.check else 'wrote'} the reference issuer's fixtures ({len(stale)} changed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
