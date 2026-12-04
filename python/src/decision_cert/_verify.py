"""A port of the Rust crate's `verify` (rust/src/lib.rs). The Rust crate is the oracle: where the two
disagree on a certificate, this module is wrong.

The typed read mirrors serde's: every field is required, nullable fields must be present (as null),
unknown fields are rejected at every level, booleans are never numbers, and integer fields reject
floats even when integral. `check` then mirrors the crate's `check`, the schema constraints a typed
read does not enforce.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import itertools
import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import _challenger, _ed25519, _map, _sequential
from ._monitor import Histogram

#: The `spec` of a certificate produced by the v1 procedure.
SPEC = "decision-certificate.v1"
#: The `spec` of a certificate produced by the v1.1 procedure (the per-test grid start).
SPEC_V1_1 = "decision-certificate.v1.1"
#: The `spec` of a v1.2 certificate: v1.1's procedure, plus the stored confidence histogram.
SPEC_V1_2 = "decision-certificate.v1.2"
#: The `spec` of a v1.3 certificate: v1.2, plus the automated options and their answered share and
#: error per test.
SPEC_V1_3 = "decision-certificate.v1.3"
#: The `spec` of a v1.4 certificate: v1.3, plus the cost risk `selective_cost`.
SPEC_V1_4 = "decision-certificate.v1.4"
#: The `spec` of a v1.5 certificate: v1.4, plus `tenant` and `signer`, signed over bytes that bind
#: the tenant.
SPEC_V1_5 = "decision-certificate.v1.5"
#: The `spec` of a v1.6 certificate: v1.5's fields, with fixed values for the calibration split, and the
#: `sequential` block; method `confidence_sequence`, risk `automated_error`.
SPEC_V1_6 = "decision-certificate.v1.6"
#: The `spec` of a v1.7 certificate: v1.6, plus the attempt's role (standalone or challenger, with the champion it
#: runs beside) and its delta budget, in `sequential`.
SPEC_V1_7 = "decision-certificate.v1.7"
#: Every `spec` this verifier accepts. v1 and v1.1 have the same fields; v1.2 adds some
#: (`V1_2_FIELDS`), v1.3 more (`V1_3_FIELDS`), v1.4 more again (`V1_4_FIELDS`), v1.5 more again
#: (`V1_5_FIELDS`), v1.6 one more (`sequential`), v1.7 three more inside it.
SPECS = (SPEC, SPEC_V1_1, SPEC_V1_2, SPEC_V1_3, SPEC_V1_4, SPEC_V1_5, SPEC_V1_6, SPEC_V1_7)
#: The context string a v1.5 signature's bytes start with (spec v1.5 §3).
CONTEXT_V1_5 = "decision-cert/certificate.v1.5"
#: The context string a v1.6 signature's bytes start with (spec v1.6 §3).
CONTEXT_V1_6 = "decision-cert/certificate.v1.6"
#: The context string a v1.7 signature's bytes start with (spec v1.7 §3).
CONTEXT_V1_7 = "decision-cert/certificate.v1.7"
#: The longest `tenant` (spec v1.5 §2).
MAX_TENANT = 128
#: The fields a v1.2 or v1.3 certificate has and a v1 or v1.1 certificate must not: top level, and
#: per segment.
V1_2_FIELDS = (("confidence_bins", "confidence_histogram"), ("confidence_histogram",))
#: The fields a v1.3 certificate has and an earlier one must not: top level, and per segment.
V1_3_FIELDS = (("automate_options", "automated"), ("automated",))
#: The fields a v1.4 certificate has and an earlier one must not: top level, per segment, and in every
#: `automated` block.
V1_4_FIELDS = (
    ("cost", "pvalue", "loss_sum", "realized_cost"),
    ("loss_sum", "realized_cost"),
    ("loss_sum", "realized_cost"),
)
#: The fields a v1.5 certificate has and an earlier one must not (top level only).
V1_5_FIELDS = ("tenant", "signer")
#: The field a v1.6 certificate has and an earlier one must not (top level only).
V1_6_FIELDS = ("sequential",)
MAX_C = 10**6  # v1.4: the largest c_max
#: Most bins a `confidence_bins` may define.
MAX_BINS = 100
#: `abstain_below` that abstains on every case.
ABSTAIN_ALL = 1.01

_U64_MAX = 2**64 - 1
_I64 = (-(2**63), 2**63 - 1)
_SAFE_INT = 2**53 - 1


class CertError(Exception):
    """A certificate that does not verify. The message matches the Rust crate's `CertError`."""


class Invalid(CertError):
    def __init__(self, reason: str) -> None:
        super().__init__(f"certificate is not a valid decision certificate: {reason}")


class UntrustedKey(CertError):
    def __init__(self, key_id: str) -> None:
        super().__init__(f"certificate signed by {key_id}, which is not a trusted key")


class BadKey(CertError):
    def __init__(self, key_id: str) -> None:
        super().__init__(f"trusted key {key_id} is malformed or does not hash to its id")


class BadSignature(CertError):
    def __init__(self) -> None:
        super().__init__("certificate signature does not verify")


class WrongTenant(CertError):
    """v1.5 check 1: the certificate's `tenant` is not the tenant the verifier expects."""

    def __init__(self, tenant: str) -> None:
        super().__init__(f"certificate is for tenant {tenant}, not the expected tenant")


class KeyMode(CertError):
    """v1.5 check 3 (and an earlier certificate under a hosted key): the key's entry does not allow
    the certificate's signer mode, or its `host` is not the certificate's."""

    def __init__(self, key_id: str) -> None:
        super().__init__(f"trusted key {key_id} may not sign in this mode")


class WrongFlow(CertError):
    """v1.6 check 5: the certificate's `sequential.flow` is not the flow the verifier expects."""

    def __init__(self, flow: str) -> None:
        super().__init__(f"certificate is for flow {flow}, not the expected flow")


class WrongEnv(CertError):
    """v1.6 check 6: the certificate's `sequential.env` is not the environment the verifier expects."""

    def __init__(self, env: str) -> None:
        super().__init__(f"certificate is for environment {env}, not the expected environment")


class NotPromotable(CertError):
    """v1.7 §4.2: the pair of certificates does not allow the promotion, with the reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"challenger is not promotable: {reason}")


class _TypeError(Exception):
    """A serde-style typed-read error; becomes `Invalid`."""


# ---------- typed read (serde's semantics) ----------


def _unexpected(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return f"boolean `{'true' if v else 'false'}`"
    if isinstance(v, int):
        return f"integer `{v}`"
    if isinstance(v, float):
        return f"floating point `{v!r}`"
    if isinstance(v, str):
        return f"string {json.dumps(v, ensure_ascii=False)}"
    if isinstance(v, list):
        return "sequence"
    if isinstance(v, Mapping):
        return "map"
    return type(v).__name__


def _bad_type(v: Any, expected: str) -> _TypeError:
    return _TypeError(f"invalid type: {_unexpected(v)}, expected {expected}")


Reader = Callable[[Any], Any]


def _string(v: Any) -> str:
    if not isinstance(v, str):
        raise _bad_type(v, "a string")
    return v


def _boolean(v: Any) -> bool:
    if not isinstance(v, bool):
        raise _bad_type(v, "a boolean")
    return v


def _f64(v: Any) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise _bad_type(v, "f64")
    try:
        x = float(v)
    except OverflowError:
        raise _TypeError(f"invalid value: {_unexpected(v)}, expected f64") from None
    if not math.isfinite(x):
        raise _TypeError(f"invalid value: {_unexpected(v)}, expected a finite f64")
    return x


def _integer(lo: int, hi: int, name: str) -> Reader:
    def read(v: Any) -> int:
        if isinstance(v, bool) or not isinstance(v, int):
            raise _bad_type(v, name)
        if not lo <= v <= hi:
            raise _TypeError(f"invalid value: {_unexpected(v)}, expected {name}")
        return v

    return read


_u64 = _integer(0, _U64_MAX, "u64")
_u32 = _integer(0, 2**32 - 1, "u32")
_i64 = _integer(*_I64, "i64")


def _nullable(inner: Reader) -> Reader:
    return lambda v: None if v is None else inner(v)


def _seq(inner: Reader) -> Reader:
    def read(v: Any) -> list[Any]:
        if not isinstance(v, list):
            raise _bad_type(v, "a sequence")
        return [inner(x) for x in v]

    return read


def _map_of(inner: Reader) -> Reader:
    def read(v: Any) -> dict[str, Any]:
        if not isinstance(v, Mapping):
            raise _bad_type(v, "a map")
        return {_string(k): inner(x) for k, x in sorted(v.items())}

    return read


def _struct(name: str, fields: dict[str, Reader], optional: tuple[str, ...] = ()) -> Reader:
    """A `#[serde(deny_unknown_fields)]` struct with no defaults. Keys are read in sorted order (as
    serde_json's map holds them), and missing fields are reported after the present ones. A field in
    `optional` may be absent (`#[serde(default)]`); it is then left out of the result, so `check` can
    tell absent from null."""

    def read(v: Any) -> dict[str, Any]:
        if not isinstance(v, Mapping):
            raise _bad_type(v, f"struct {name}")
        out: dict[str, Any] = {}
        for k in sorted(v):
            if not isinstance(k, str):
                raise _bad_type(k, "a string")
            if k not in fields:
                raise _TypeError(f"unknown field `{k}`, expected one of {', '.join(f'`{f}`' for f in fields)}")
            out[k] = fields[k](v[k])
        for f in fields:
            if f not in out and f not in optional:
                raise _TypeError(f"missing field `{f}`")
        return out

    return read


_band = _struct("Band", {"level": _f64, "low": _f64, "high": _f64})
_histogram = _nullable(_struct("Histogram", {"counts": _seq(_u64), "unscored": _u64}))
_automated = _struct(
    "Automated",
    {
        "coverage": _f64,
        "ucb": _nullable(_f64),
        "realized_band": _nullable(_band),
        "loss_sum": _nullable(_u64),
        "realized_cost": _nullable(_f64),
    },
    optional=V1_4_FIELDS[2],
)
_cost = _nullable(_struct("Cost", {"matrix": _seq(_seq(_u64)), "c_max": _u64, "unit": _nullable(_string)}))
_segment = _struct(
    "Segment",
    {
        "field": _string,
        "value": _string,
        "n": _u64,
        "abstain_below": _f64,
        "coverage": _f64,
        "ucb": _nullable(_f64),
        "realized_band": _nullable(_band),
        "inherited": _boolean,
        "confidence_histogram": _histogram,
        "automated": _automated,
        "loss_sum": _nullable(_u64),
        "realized_cost": _nullable(_f64),
    },
    optional=V1_2_FIELDS[1] + V1_3_FIELDS[1] + V1_4_FIELDS[1],
)
STATUSES = (
    "answered",
    "score_unavailable",
    "explore_skipped",
    "cap_exhausted",
    "gate_unavailable",
    "explore_refused",
    "explore_prepared",
)  # a record's sealed status (spec v1.6 §1.1), in the order of a status count (§2.2)
_status_count = _struct("StatusCount", dict.fromkeys(STATUSES, _u64))
_pauses = _struct("Pauses", {"count": _u64, "seconds": _u64})
_sequential_block = _struct(
    "Sequential",
    {
        "flow": _string,
        "env": _string,
        "attempt": _string,
        "preregistration": _struct(
            "Preregistration",
            {
                "digest": _string,
                "config_digest": _string,
                "sealed_at": _string,
                "classes": _struct("Classes", {"by": _string, "field": _nullable(_string), "values": _seq(_string)}),
                "basis": _string,
                "exploration_rate": _f64,
                "exploration": _nullable(
                    _struct(
                        "Exploration",
                        {
                            "experiment_id": _string,
                            "bucket_version": _string,
                            "unit": _string,
                            "unit_source": _string,
                            "unit_key_id": _nullable(_string),
                            "salt_commitment": _string,
                            "salt": _nullable(_string),
                        },
                    )
                ),
                "resolution_window_hours": _nullable(_u32),
                "model_verification": _string,
                "eligibility": _seq(_string),
                "limits": _struct(
                    "Limits",
                    dict.fromkeys(("unclassifiable", "lost_draws", "duplicates", "pre_known", "erased"), _u64),
                ),
                "fidelity_sample": _u64,
                "interim_rule": _string,
                "label_horizon_days": _u32,
                "adjudication_days": _u32,
                "no_news_rule": _nullable(
                    _struct("NoNewsRule", {"label": _string, "observable_options": _seq(_string)})
                ),
                "min_weekly_cycles": _u32,
                "max_window_days": _u32,
                "pause_budget": _pauses,
                "tail_level": _f64,
                "ttl_days": _u32,
                "stopping_rule": _string,
            },
        ),
        "record_range": _struct(
            "RecordRange",
            {
                "cutoff": _string,
                "revision_from": _u64,
                "revision_to": _u64,
                "first": _string,
                "last": _string,
                "decided": _u64,
                "tested": _u64,
                "outcome_source": _nullable(_struct("OutcomeSource", {"table": _string, "snapshot_id": _string})),
            },
        ),
        "labels": _struct(
            "Labels",
            {
                "basis": _struct(
                    "LabelBasis", {"ground_truth": _u64, "action_conditional": _u64, "decider_choice": _u64}
                ),
                "resolution": _struct(
                    "LabelResolution",
                    {"observed": _u64, "no_news": _u64, "missing_as_error": _u64, "not_executed": _u64},
                ),
                "contested": _u64,
                "adjudicated": _u64,
            },
        ),
        "reconciliation": _struct(
            "Reconciliation",
            {
                "health_digest": _string,
                "draws": _struct("Draws", {"answered": _u64, "sealed": _u64, "unsealed": _u64, "lost": _u64}),
                "unclassifiable": _u64,
                "duplicates": _u64,
                "pre_known": _u64,
                "erased": _u64,
                "rescored_untested": _u64,
                "fidelity_checked": _u64,
                "pauses": _pauses,
                "tail": _struct(
                    "Tail",
                    {
                        "decided": _u64,
                        "selected": _u64,
                        "status": _status_count,
                        "resolved": _u64,
                        "errors": _u64,
                    },
                ),
            },
        ),
        "results": _seq(
            _struct(
                "ClassResult",
                {
                    "value": _nullable(_string),
                    "n": _u64,
                    "errors": _u64,
                    "delta": _f64,
                    "status": _status_count,
                    "unsealed": _u64,
                    "rescored": _u64,
                },
            )
        ),
    },
)
_attempt_role = _struct(
    "AttemptRole",
    {
        "role": _string,
        "challenger": _nullable(
            _struct(
                "Challenger",
                {
                    "champion": _struct(
                        "Champion",
                        {
                            "certificate_id": _string,
                            "spec": _string,
                            "attempt": _string,
                            "preregistration_digest": _string,
                            "experiment_id": _nullable(_string),
                            "model_id": _string,
                            "manifest_hash": _nullable(_string),
                            "expires_at": _string,
                        },
                    ),
                    "changes": _seq(_string),
                },
            )
        ),
        "budget": _struct("Budget", {"window_days": _u32, "total_ppm": _u32, "spent_ppm": _u32, "debit_ppm": _u32}),
    },
)
_certificate = _struct(
    "Certificate",
    {
        "spec": _string,
        "domain": _string,
        "decision": _string,
        "options": _seq(_string),
        "model_id": _string,
        "manifest_hash": _nullable(_string),
        "data_hash": _string,
        "n_cal": _u64,
        "n_temperature": _u64,
        "split": _struct("Split", {"method": _string, "seed": _nullable(_i64)}),
        "calibration_map": _struct(
            "CalibrationMap", {"kind": _string, "params": _map_of(_f64), "label_budget": _nullable(_u64)}
        ),
        "rule": _struct("Rule", {"cannot_tell_above": _nullable(_f64), "unscored": _string}),
        "alpha": _f64,
        "delta": _nullable(_f64),
        "method": _string,
        "risk": _string,
        "n": _u64,
        "abstain_below": _f64,
        "coverage": _f64,
        "ucb": _nullable(_f64),
        "realized_band": _band,
        "segments": _seq(_segment),
        "window": _nullable(_struct("Window", {"start": _string, "end": _string})),
        "fitted_at": _string,
        "expires_at": _string,
        "audit": _struct("Audit", {"mode": _string, "rate": _f64, "n": _u64, "propensity_logged": _boolean}),
        "issuer": _struct("Issuer", {"tool": _string, "version": _string}),
        "signer_key_id": _string,
        "signature": _string,
        "confidence_bins": _seq(_f64),
        "confidence_histogram": _histogram,
        "automate_options": _seq(_string),
        "automated": _automated,
        "cost": _cost,
        "pvalue": _nullable(_string),
        "loss_sum": _nullable(_u64),
        "realized_cost": _nullable(_f64),
        "tenant": _string,
        "signer": _struct("Signer", {"mode": _string, "host": _string}, optional=("host",)),
        "sequential": _sequential_block,
    },
    optional=V1_2_FIELDS[0] + V1_3_FIELDS[0] + V1_4_FIELDS[0] + V1_5_FIELDS + V1_6_FIELDS,
)


# ---------- check (the schema constraints a typed read doesn't enforce) ----------


def _unit(x: float) -> bool:
    return 0.0 <= x <= 1.0


def _open(x: float) -> bool:
    return 0.0 < x < 1.0


def _threshold(x: float) -> bool:
    return 0.0 <= x <= ABSTAIN_ALL


def _band_ok(b: Mapping[str, float]) -> bool:
    return _open(b["level"]) and _unit(b["low"]) and _unit(b["high"])


def _lower_hex(s: str) -> bool:
    return all(c in "0123456789abcdef" for c in s)


def _sha256_ok(h: str) -> bool:
    return h.startswith("sha256:") and len(h) == 71 and _lower_hex(h[7:])


def _model_id_ok(m: str) -> bool:
    """`^[^/]+/.+@.+$`, and not ending in `@?`. The pattern's `.` matches no line terminator."""
    if any(c in "\n\r\u2028\u2029" for c in m):
        return False
    backend, slash, rest = m.partition("/")
    if not slash or not backend:
        return False
    at = any(ch == "@" and i + 1 < len(rest) for i, ch in enumerate(rest) if i >= 1)
    return at and not m.endswith("@?")


_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _check(c: Mapping[str, Any]) -> None:
    def bad(m: str) -> Invalid:
        return Invalid(m)

    if c["spec"] not in SPECS:
        raise bad(
            "spec is not decision-certificate.v1, decision-certificate.v1.1, decision-certificate.v1.2, "
            "decision-certificate.v1.3, decision-certificate.v1.4, decision-certificate.v1.5, "
            "decision-certificate.v1.6 or decision-certificate.v1.7"
        )
    _check_fields_for_spec(c)
    opts = c["options"]
    if len(opts) < 2 or not all(o for o in opts) or len(set(opts)) != len(opts):
        raise bad("options needs at least 2 distinct non-empty ids")
    if not all((c["domain"], c["decision"], c["calibration_map"]["kind"], c["issuer"]["tool"], c["issuer"]["version"])):
        raise bad("domain, decision, calibration_map.kind and issuer must be non-empty")
    method, risk, delta, ucb = c["method"], c["risk"], c["delta"], c["ucb"]
    v17 = c["spec"] == SPEC_V1_7  # a v1.6 certificate with three more fields (spec v1.7 §2.1)
    v16 = c["spec"] == SPEC_V1_6 or v17
    v15 = c["spec"] == SPEC_V1_5 or v16
    v14 = c["spec"] == SPEC_V1_4 or v15
    ltt_risks = ("selective_error", "selective_cost") if v14 else ("selective_error",)
    if not (
        (not v16 and method == "ltt" and risk in ltt_risks and delta is not None and _open(delta))
        or (not v16 and method == "crc" and risk == "joint_error" and delta is None and ucb is None)
        or (
            v16
            and method == "confidence_sequence"
            and risk == "automated_error"
            and delta is not None
            and _open(delta)
            and ucb is None
        )
    ):
        raise bad("method, risk, delta and ucb disagree")
    if not _open(c["alpha"]) or not _threshold(c["abstain_below"]) or not _unit(c["coverage"]):
        raise bad("alpha, abstain_below or coverage out of range")
    if (ucb is not None and not _unit(ucb)) or not _band_ok(c["realized_band"]):
        raise bad("ucb or realized_band out of range")
    for s in c["segments"]:
        if (
            not s["field"]
            or not _threshold(s["abstain_below"])
            or not _unit(s["coverage"])
            or (s["ucb"] is not None and not _unit(s["ucb"]))
            or (s["realized_band"] is not None and not _band_ok(s["realized_band"]))
        ):
            raise bad("a segment is out of range")
    split = c["split"]
    if not (
        (split["method"] == "time" and split["seed"] is None)
        or (split["method"] == "seeded" and split["seed"] is not None)
    ):
        raise bad("split.method and split.seed disagree")
    rule = c["rule"]
    if rule["unscored"] != "abstain" or (
        rule["cannot_tell_above"] is not None and not _unit(rule["cannot_tell_above"])
    ):
        raise bad("rule out of range")
    audit = c["audit"]
    if audit["mode"] not in ("sample", "full-label") or not 0.0 < audit["rate"] <= 1.0:
        raise bad("audit out of range")
    if not _model_id_ok(c["model_id"]):
        raise bad("model_id must be <backend>/<model>@<version>")
    if not _sha256_ok(c["data_hash"]) or (c["manifest_hash"] is not None and not _sha256_ok(c["manifest_hash"])):
        raise bad("data_hash and manifest_hash must be sha256:<64 hex>")
    if not _key_id_form(c["signer_key_id"]):
        raise bad("signer_key_id must be ed25519:<16 hex>")
    sig = c["signature"]
    if len(sig) != 86 or not set(sig) <= _B64URL:
        raise bad("signature must be 86 base64url characters")
    timestamp(c["fitted_at"])
    timestamp(c["expires_at"])
    if c["window"] is not None:
        timestamp(c["window"]["start"])
        timestamp(c["window"]["end"])
    if c["spec"] in (SPEC_V1_2, SPEC_V1_3, SPEC_V1_4, SPEC_V1_5, SPEC_V1_6, SPEC_V1_7):
        _check_histograms(c)
        if (msg := _map.check(c["calibration_map"], len(opts))) is not None:
            raise Invalid(msg)
    if c["spec"] in (SPEC_V1_3, SPEC_V1_4, SPEC_V1_5, SPEC_V1_6, SPEC_V1_7):
        _check_automated(c)
    if v14:
        _check_cost(c)
    if v15:
        if not _tenant_ok(c["tenant"]):
            raise bad(f"tenant must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -")
        signer = c["signer"]
        mode, host = signer["mode"], signer.get("host")
        if not (
            (mode == "operator" and host is None) or (mode == "hosted" and host is not None and _key_id_form(host))
        ):
            raise bad('signer must be {"mode": "operator"} or {"mode": "hosted", "host": "ed25519:<16 hex>"}')
    if v16 and (msg := _sequential.check(c)) is not None:
        raise Invalid(msg)
    if v17 and (msg := _challenger.check(c)) is not None:
        raise Invalid(msg)


_TENANT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-")


def _tenant_ok(t: Any) -> bool:
    """1 to 128 characters of `A-Z a-z 0-9 . _ : -` (spec v1.5 §2)."""
    return isinstance(t, str) and 1 <= len(t) <= MAX_TENANT and set(t) <= _TENANT_CHARS


def _key_id_form(s: str) -> bool:
    """`ed25519:` and 16 lowercase hex characters: a key id's form."""
    return s.startswith("ed25519:") and len(s) == 24 and _lower_hex(s[8:])


def _check_fields_for_spec(c: Mapping[str, Any]) -> None:
    """A v1.2 certificate has every v1.2 field, a v1.3 certificate every v1.2 and v1.3 field, and an
    earlier certificate none of them, at the top level and in every segment. A certificate whose
    fields belong to another spec is refused as a spec it is not, so a v1.1-shaped certificate naming
    v1.2, or a v1.2-shaped one naming v1.3, is still refused as an unknown spec."""
    v16 = c["spec"] in (SPEC_V1_6, SPEC_V1_7)
    v15 = c["spec"] == SPEC_V1_5 or v16
    v14 = c["spec"] == SPEC_V1_4 or v15
    v13 = c["spec"] == SPEC_V1_3 or v14
    v12 = c["spec"] == SPEC_V1_2 or v13
    top = [(f, v12) for f in V1_2_FIELDS[0]] + [(f, v13) for f in V1_3_FIELDS[0]] + [(f, v14) for f in V1_4_FIELDS[0]]
    top += [(f, v15) for f in V1_5_FIELDS] + [(f, v16) for f in V1_6_FIELDS]
    per_segment = (
        [(f, v12) for f in V1_2_FIELDS[1]] + [(f, v13) for f in V1_3_FIELDS[1]] + [(f, v14) for f in V1_4_FIELDS[1]]
    )
    per_automated = [(f, v14) for f in V1_4_FIELDS[2]]
    where_obj = [("", c, top), *(("segments[]", s, per_segment) for s in c["segments"])]
    where_obj += [("automated", c["automated"], per_automated)] if "automated" in c else []
    where_obj += [("segments[].automated", s["automated"], per_automated) for s in c["segments"] if "automated" in s]
    for where, obj, names in where_obj:
        for f, required in names:
            name = f"{where}.{f}" if where else f
            if required and f not in obj:
                raise Invalid(f"spec is not consistent with the fields: {c['spec']} requires `{name}`")
            if not required and f in obj:
                raise Invalid(f"unknown field `{name}` in a {c['spec']} certificate")


def _check_automated(c: Mapping[str, Any]) -> None:
    """v1.3's checks beyond the schema: `automate_options` names options of the certificate, once
    each and in their order; each test's `automated` share is at most its `coverage`, its numbers
    are in range, and its `ucb` and `realized_band` are null exactly where the test's are; with every
    option automated, each `automated` block is its test's own numbers."""
    auto, opts = c["automate_options"], iter(c["options"])
    if not auto or not all(any(x == o for x in opts) for o in auto):
        raise Invalid("automate_options must name one or more of the options, once each and in their order")
    tests = [(c["automated"], c["coverage"], c["ucb"] is not None, True)]
    tests += [
        (s["automated"], s["coverage"], s["ucb"] is not None, s["realized_band"] is not None) for s in c["segments"]
    ]
    for a, coverage, ucb, band in tests:
        if (
            not _unit(a["coverage"])
            or a["coverage"] > coverage
            or (a["ucb"] is not None and not _unit(a["ucb"]))
            or (a["realized_band"] is not None and not _band_ok(a["realized_band"]))
            or (a["ucb"] is not None) != ucb
            or (a["realized_band"] is not None) != band
        ):
            raise Invalid(
                "automated must agree with its test: coverage at most the test's, and ucb and realized_band "
                "null exactly where the test's are"
            )
    if len(auto) == len(c["options"]):
        names = ("coverage", "ucb", "realized_band", "loss_sum", "realized_cost")
        for t in [c, *c["segments"]]:
            if t["automated"] != {k: t[k] for k in names if k in t["automated"]}:
                raise Invalid(
                    "automated must equal its test's coverage, ucb and realized_band when every option is automated"
                )


def _check_cost(c: Mapping[str, Any]) -> None:
    """v1.4's checks beyond the schema (spec v1.4 §2): `cost` and `pvalue` pair with `risk`; the cost
    matrix is options x options with a zero diagonal, whole-number entries in [0, c_max], `c_max` its
    largest entry, above 0 and at most 10^6, and its off-diagonal entries not all equal; `loss_sum` and
    `realized_cost` are null for the error risks, for an inherited segment and wherever their test
    answered no case, and otherwise `loss_sum` is at most c_max · k and `realized_cost` is exactly
    loss_sum / (c_max · k), k = ⌊coverage · n + ½⌋ the answered cases (spec v1.4 §2)."""
    risk, cost, pvalue = c["risk"], c["cost"], c["pvalue"]
    want = {"selective_error": "binomial", "selective_cost": "hoeffding_bentkus"}.get(risk)
    if (cost is not None) != (risk == "selective_cost") or pvalue != want:
        raise Invalid("cost, pvalue and risk disagree")
    if cost is not None:
        k, m, cmax = len(c["options"]), cost["matrix"], cost["c_max"]
        if not (
            len(m) == k
            and all(len(r) == k for r in m)
            and all(m[i][i] == 0 for i in range(k))
            and all(0 <= x <= cmax for r in m for x in r)
            and 0 < cmax <= MAX_C
            and max(x for r in m for x in r) == cmax
            and (cost["unit"] is None or cost["unit"] != "")
        ):
            raise Invalid(
                "cost.matrix must be options x options with a zero diagonal and entries in [0, c_max], "
                "c_max its largest entry, above 0 and at most 10^6"
            )
        if len({m[i][j] for i in range(k) for j in range(k) if i != j}) == 1:
            raise Invalid("a cost risk needs unequal off-diagonal costs; with equal costs it is selective_error")
    # (block, its test's n, own test): each test, and each test's automated cases (a share of the test's n)
    tests = [(c, c["n"], True), *((s, s["n"], not s["inherited"]) for s in c["segments"])]
    tests += [(c["automated"], c["n"], True)]
    tests += [(s["automated"], s["n"], not s["inherited"]) for s in c["segments"]]
    for t, n, own in tests:
        rc, ls = t["realized_cost"], t["loss_sum"]
        expect = cost is not None and own and t["coverage"] > 0.0
        if (rc is not None) != expect or (ls is not None) != expect or (rc is not None and not _unit(rc)):
            raise Invalid(
                "realized_cost and loss_sum must be null for the error risks, an inherited segment and a test "
                "that answered no case, and only there"
            )
        if ls is not None:
            # whole costs: one exact division, so every verifier, in any language, gets the same number
            k = math.floor(t["coverage"] * n + 0.5)
            if not (0 < n <= _SAFE_INT + 1 and t["coverage"] == k / n):
                raise Invalid("coverage must be exactly answered / n, a whole number of answered cases")
            scale = cost["c_max"] * k
            if not (0 < scale <= _SAFE_INT + 1 and ls <= scale and rc == ls / scale):
                raise Invalid(
                    "realized_cost must be loss_sum / (c_max * answered), with loss_sum at most c_max * answered"
                )


def _check_histograms(c: Mapping[str, Any]) -> None:
    """v1.2's checks beyond the schema: the bins rise strictly from 0 to 1, and each histogram has
    one count per bin and counts exactly its test's `n` cases."""
    bins = c["confidence_bins"]
    if not (
        2 <= len(bins) <= MAX_BINS + 1
        and bins[0] == 0.0
        and bins[-1] == 1.0
        and all(a < b for a, b in itertools.pairwise(bins))
    ):
        raise Invalid(f"confidence_bins must rise strictly from 0 to 1, with 1 to {MAX_BINS} bins")
    for h, n in [(c["confidence_histogram"], c["n"]), *((s["confidence_histogram"], s["n"]) for s in c["segments"])]:
        if h is not None and (len(h["counts"]) != len(bins) - 1 or sum(h["counts"]) + h["unscored"] != n):
            raise Invalid("a confidence_histogram needs one count per bin, and its counts and unscored must sum to n")


# ---------- timestamps ----------


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def timestamp(s: str) -> dt.datetime:
    """Parse the spec's timestamp form, `YYYY-MM-DDTHH:MM:SSZ`, exactly as the Rust crate does.

    Like the Rust crate, a leap second (`:60`) and year 0000 are accepted. Python's datetime can
    hold neither, so `:60` reads as `:59.999999` and year 0000 as `datetime.min`; both keep
    `is_expired` correct at microsecond resolution.
    """
    digits = "0123456789"
    shape = len(s) == 20 and all(
        (ch == "-")
        if i in (4, 7)
        else (ch == "T")
        if i == 10
        else (ch == ":")
        if i in (13, 16)
        else (ch == "Z")
        if i == 19
        else (ch in digits)
        for i, ch in enumerate(s)
    )
    if shape:
        y, mo, d, h, mi, se = (int(s[a:b]) for a, b in ((0, 4), (5, 7), (8, 10), (11, 13), (14, 16), (17, 19)))
        if 1 <= mo <= 12 and 1 <= d <= _days_in_month(y, mo) and h <= 23 and mi <= 59 and se <= 60:
            if y == 0:
                return dt.datetime.min.replace(tzinfo=dt.UTC)
            if se == 60:
                return dt.datetime(y, mo, d, h, mi, 59, 999999, tzinfo=dt.UTC)
            return dt.datetime(y, mo, d, h, mi, se, tzinfo=dt.UTC)
    raise Invalid(f"timestamp {json.dumps(s, ensure_ascii=False)} is not YYYY-MM-DDTHH:MM:SSZ")


# ---------- canonical bytes, ids, keys ----------


def _as_serde_number(v: Any) -> Any:
    """serde_jcs writes every number through f64, so an integer beyond 2^53 loses precision there;
    rfc8785 refuses it instead. Convert such integers the way the crate does."""
    if isinstance(v, bool) or v is None or isinstance(v, (str, float)):
        return v
    if isinstance(v, int):
        return float(v) if abs(v) > _SAFE_INT else v
    if isinstance(v, Mapping):
        return {k: _as_serde_number(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_as_serde_number(x) for x in v]
    return v


def canonical(v: Any) -> bytes:
    """The RFC 8785 (JCS) bytes of a JSON value, identical to the crate's `canonical`."""
    try:
        return rfc8785.dumps(_as_serde_number(v))
    except Exception as e:  # noqa: BLE001 - rfc8785 raises several unrelated types
        raise Invalid(f"not canonicalisable: {e}") from None


def certificate_id(v: Any) -> str:
    """`sha256:` + hex SHA-256 of the signed certificate's canonical bytes."""
    return "sha256:" + hashlib.sha256(canonical(v)).hexdigest()


def key_id(raw_public_key: bytes) -> str:
    """`ed25519:` + the first 16 hex chars of SHA-256 of the raw 32-byte public key."""
    return "ed25519:" + hashlib.sha256(raw_public_key).hexdigest()[:16]


def b64url_decode(s: str) -> bytes | None:
    """Strict base64url without padding, as the crate's `URL_SAFE_NO_PAD`: no `=`, no characters
    outside the alphabet, no non-zero trailing bits. None when `s` is not such a string."""
    if not isinstance(s, str) or not set(s) <= _B64URL or len(s) % 4 == 1:
        return None
    try:
        b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None
    return b if b64url_encode(b) == s else None


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _verify_strict(raw_key: bytes, sig: bytes, msg: bytes) -> bool:
    """ed25519-dalek's `verify_strict`: canonical S, neither A nor R of small order, then RFC 8032."""
    if int.from_bytes(sig[32:], "little") >= _ed25519.L:
        return False
    a = _ed25519.decode(raw_key)
    r = _ed25519.decode(sig[:32])
    if a is None or r is None or _ed25519.is_small_order(a) or _ed25519.is_small_order(r):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(sig, msg)
    except (InvalidSignature, ValueError):
        return False
    return True


# ---------- verify ----------


@dataclass(frozen=True)
class Verified:
    """A certificate whose signature verified against a trusted key."""

    #: `sha256:<hex>` of the signed certificate's canonical bytes.
    id: str
    #: The certificate as received.
    cert: Mapping[str, Any]
    expires_at: dt.datetime
    _typed: Mapping[str, Any] = field(repr=False, compare=False)

    def threshold_for(self, segment: str | None) -> float:
        """The threshold for a case in `segment`: a certified segment's own, else the top-level one."""
        if segment is not None:
            for s in self._typed["segments"]:
                if not s["inherited"] and s["value"] == segment:
                    return float(s["abstain_below"])
        return float(self._typed["abstain_below"])

    def is_expired(self, now: dt.datetime) -> bool:
        """True from `expires_at` on. `now` must be timezone-aware."""
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        return now >= self.expires_at

    def confidence_bins(self) -> tuple[float, ...] | None:
        """The bin edges of a v1.2 certificate's confidence histograms; None before v1.2."""
        bins = self._typed.get("confidence_bins")
        return None if bins is None else tuple(float(x) for x in bins)

    def histogram_for(self, segment: str | None) -> Histogram | None:
        """The stored confidence histogram of the cases decided by the same threshold as a case in
        `segment`: a certified segment's own, else the top level's. None before v1.2, or when the
        issuer withheld it."""
        h = self._typed.get("confidence_histogram")
        if segment is not None:
            for s in self._typed["segments"]:
                if not s["inherited"] and s["value"] == segment:
                    h = s.get("confidence_histogram")
                    break
        return None if h is None else Histogram(tuple(h["counts"]), h["unscored"])

    def automate_options(self) -> tuple[str, ...] | None:
        """The options a v1.3 certificate's consumer automates; None before v1.3. A consumer refuses a
        certificate whose list differs from the options it automates (spec v1.3 §4)."""
        auto = self._typed.get("automate_options")
        return None if auto is None else tuple(auto)

    def automated_for(self, segment: str | None) -> Mapping[str, Any] | None:
        """The automated cases of the test that decides a case in `segment` (a certified segment's
        own, else the top level's): `coverage`, `ucb` and `realized_band`. None before v1.3."""
        a = self._typed.get("automated")
        if segment is not None:
            for s in self._typed["segments"]:
                if not s["inherited"] and s["value"] == segment:
                    a = s.get("automated")
                    break
        return a

    def cost(self) -> Mapping[str, Any] | None:
        """A v1.4 `selective_cost` certificate's cost block `{matrix, c_max, unit}`; None otherwise. A
        consumer refuses a certificate whose matrix differs from the costs it is configured with
        (spec v1.4 §4), and reports the bound as `alpha * c_max` in `unit`."""
        return self._typed.get("cost")

    def tenant(self) -> str | None:
        """A v1.5 certificate's tenant (equal to the expected tenant it was verified with); None before
        v1.5."""
        t = self._typed.get("tenant")
        return None if t is None else str(t)

    def sequential(self) -> Mapping[str, Any] | None:
        """A v1.6 certificate's attempt, pre-registration citation, records and per-class results; None
        before v1.6."""
        seq: Mapping[str, Any] | None = self._typed.get("sequential")
        return seq

    def attempt_role(self) -> Mapping[str, Any] | None:
        """A v1.7 certificate's role, the champion a challenger runs beside, and its delta budget
        (`{role, challenger, budget}`); None before v1.7."""
        role: Mapping[str, Any] | None = self._typed.get("attempt_role")
        return role

    def signer(self) -> Mapping[str, Any] | None:
        """Who signed a v1.5 certificate, `{"mode": "operator"}` or `{"mode": "hosted", "host": ...}`;
        None before v1.5."""
        signer: Mapping[str, Any] | None = self._typed.get("signer")
        return signer

    def probabilities(self, scores: Sequence[float]) -> tuple[float, ...] | None:
        """The probabilities the certificate's calibration map gives a case's raw scores, one per
        option (spec v1.2 §1, `decision_cert.probabilities`). None when the map's kind is not one
        this package applies (`MAP_KINDS`), its params do not fit that kind, or `scores` does not
        have one score per option, or the map is `dr` in a certificate before v1.2, which did not
        define it. A consumer refuses a certificate whose map it does not apply (spec v1.2 §4)."""
        m = self._typed["calibration_map"]
        if m["kind"] != "temperature" and self._typed["spec"] not in (
            SPEC_V1_2,
            SPEC_V1_3,
            SPEC_V1_4,
            SPEC_V1_5,
            SPEC_V1_6,
            SPEC_V1_7,
        ):
            return None
        if len(scores) != len(self._typed["options"]):
            return None
        return _map.probabilities(self._typed["calibration_map"], scores)

    def confidence(self, scores: Sequence[float]) -> float | None:
        """A case's confidence: the largest of its `probabilities`. A case is answered when this is
        at least `threshold_for` its segment (and the rule does not abstain on it)."""
        p = self.probabilities(scores)
        return None if p is None else max(p)

    def temperature(self) -> float | None:
        """The temperature of a `kind: temperature` calibration map; None for other kinds."""
        m = self._typed["calibration_map"]
        if m["kind"] != "temperature":
            return None
        t = m["params"].get("temperature")
        return None if t is None else float(t)


def _read(v: Any) -> Mapping[str, Any]:
    """The typed, checked certificate."""
    if not isinstance(v, Mapping):
        raise Invalid("not a JSON object")
    # A v1.7 certificate's role, challenger and budget are read apart from the v1.6 block, so a v1.6
    # certificate is read, and refused, exactly as before (spec v1.7 §2.5).
    body, role = v, None
    seq = v.get("sequential")
    if v.get("spec") == SPEC_V1_7 and isinstance(seq, Mapping):
        role = {k: seq[k] for k in _challenger.FIELDS if k in seq}
        body = {**v, "sequential": {k: x for k, x in seq.items() if k not in _challenger.FIELDS}}
    try:
        typed: dict[str, Any] = _certificate(body)
        if role is not None:
            typed["attempt_role"] = _attempt_role(role)
    except _TypeError as e:
        raise Invalid(str(e)) from None
    _check(typed)
    return typed


def _public_key(raw_b64: Any, kid: str) -> bytes:
    """A trusted key's raw public key, which must hash to `kid`."""
    raw = b64url_decode(raw_b64)
    if raw is None or len(raw) != 32 or _ed25519.decode(raw) is None or key_id(raw) != kid:
        raise BadKey(kid)
    return raw


def _bare_body(v: Mapping[str, Any]) -> bytes:
    return canonical({k: x for k, x in v.items() if k != "signature"})


def _check_signature(raw: bytes, typed: Mapping[str, Any], msg: bytes) -> None:
    sig = b64url_decode(typed["signature"])
    if sig is None or len(sig) != 64:
        raise BadSignature()
    if not _verify_strict(raw, sig, msg):
        raise BadSignature()


def _verified(v: Mapping[str, Any], typed: Mapping[str, Any]) -> Verified:
    return Verified(id=certificate_id(v), cert=v, expires_at=timestamp(typed["expires_at"]), _typed=typed)


def signed_bytes_v1_5(tenant: str, body_jcs: bytes) -> bytes:
    """The bytes a v1.5 signature covers: `"decision-cert/certificate.v1.5" 0x0A tenant 0x0A JCS(body)`,
    the body being the certificate without `signature` (spec v1.5 §3)."""
    return f"{CONTEXT_V1_5}\n{tenant}\n".encode() + body_jcs


def signed_bytes_v1_6(tenant: str, body_jcs: bytes) -> bytes:
    """The fixed-size message a v1.6 signature covers: `"decision-cert/certificate.v1.6" 0x0A tenant 0x0A
    SHA-256(JCS(body))`, the digest as its 32 raw bytes (spec v1.6 §3). Signed by pure Ed25519."""
    return f"{CONTEXT_V1_6}\n{tenant}\n".encode() + hashlib.sha256(body_jcs).digest()


def signed_bytes_v1_7(tenant: str, body_jcs: bytes) -> bytes:
    """The fixed-size message a v1.7 signature covers: v1.6's, with the context string
    `"decision-cert/certificate.v1.7"` (spec v1.7 §3). Signed by pure Ed25519."""
    return f"{CONTEXT_V1_7}\n{tenant}\n".encode() + hashlib.sha256(body_jcs).digest()


_V1_6_ONLY_SEQUENTIAL = (
    "a v1.6 certificate is verified with its expected tenant, flow and environment (verify_sequential)"
)
_V1_7_ONLY_ATTEMPT = "a v1.7 certificate is verified with its expected tenant, flow and environment (verify_attempt)"


def verify(v: Any, keys: Mapping[str, str]) -> Verified:
    """Verify `v` (a parsed JSON value) against `keys` (key id → base64url raw public key) and read it.

    For v1 to v1.4. A v1.5 certificate binds a tenant, so it is refused here; verify it with the tenant
    the consumer expects, `verify_for_tenant`. A v1.6 certificate is refused too (`verify_sequential`).

    Raises `Invalid`, `UntrustedKey`, `BadKey` or `BadSignature`, in that order of checking.
    """
    typed = _read(v)
    if typed["spec"] == SPEC_V1_5:
        raise Invalid("a v1.5 certificate is verified with its expected tenant (verify_for_tenant)")
    if typed["spec"] == SPEC_V1_6:
        raise Invalid(_V1_6_ONLY_SEQUENTIAL)
    if typed["spec"] == SPEC_V1_7:
        raise Invalid(_V1_7_ONLY_ATTEMPT)
    kid = typed["signer_key_id"]
    if kid not in keys:
        raise UntrustedKey(kid)
    raw = _public_key(keys[kid], kid)
    _check_signature(raw, typed, _bare_body(v))
    return _verified(v, typed)


@dataclass(frozen=True)
class TrustedKey:
    """A trusted certificate-signing key of one tenant: the base64url raw Ed25519 public key, and the
    mode it may sign in, `operator` or `hosted` by the hosting service whose own key id is `host`."""

    key: str
    mode: str = "operator"
    host: str | None = None


def tenant_keys_from_json(v: Any) -> dict[str, TrustedKey]:
    """A tenant's trusted keys from a JSON object of key id → entry. An entry is a bare base64url string
    (an `operator` key, as in a v1 to v1.4 key map), `{"key": ..., "mode": "operator"}`, or
    `{"key": ..., "mode": "hosted", "host": "ed25519:<16 lowercase hex>"}` (spec v1.5 §4). Any other
    entry, an unknown field, or a `host` not in that form raises `BadKey`. The key is checked against
    its id when a certificate is verified, as in `verify`."""
    if not isinstance(v, Mapping):
        raise Invalid("trusted keys are not a JSON object of key id -> key entry")
    out: dict[str, TrustedKey] = {}
    for kid, entry in sorted(v.items()):
        if isinstance(entry, str):
            out[kid] = TrustedKey(entry)
            continue
        if not isinstance(entry, Mapping) or not set(entry) <= {"key", "mode", "host"}:
            raise BadKey(kid)
        key, mode, host = entry.get("key"), entry.get("mode"), entry.get("host", None)
        if not isinstance(key, str):
            raise BadKey(kid)
        if mode == "operator" and "host" not in entry:
            out[kid] = TrustedKey(key)
        elif mode == "hosted" and isinstance(host, str) and _key_id_form(host):
            out[kid] = TrustedKey(key, "hosted", host)
        else:
            raise BadKey(kid)
    return out


def verify_for_tenant(v: Any, tenant: str, keys: Mapping[str, TrustedKey]) -> Verified:
    """Verify `v` for the tenant the consumer expects, against that tenant's moded keys
    (`tenant_keys_from_json`), and read it (spec v1.5 §4).

    A v1.5 certificate: its `tenant` equals `tenant` (check 1, `WrongTenant`); its key is in `keys` and
    hashes to its id (check 2, `UntrustedKey`, `BadKey`); the key's entry allows the certificate's signer
    mode, a hosted entry with the certificate's `host` (check 3, `KeyMode`); and the signature verifies
    strictly over the v1.5 signed bytes built with the expected `tenant` (check 4, `BadSignature`). A v1
    to v1.4 certificate binds no tenant: it verifies as with `verify`, and only under an `operator` entry. A
    v1.6 certificate is refused: it is verified with its expected flow and environment, `verify_sequential`.
    """
    if not _tenant_ok(tenant):
        raise Invalid(f"the expected tenant must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -")
    typed = _read(v)
    if typed["spec"] == SPEC_V1_6:
        raise Invalid(_V1_6_ONLY_SEQUENTIAL)
    if typed["spec"] == SPEC_V1_7:
        raise Invalid(_V1_7_ONLY_ATTEMPT)
    kid = typed["signer_key_id"]
    if typed["spec"] != SPEC_V1_5:
        if kid not in keys:
            raise UntrustedKey(kid)
        raw = _public_key(keys[kid].key, kid)
        if keys[kid].mode != "operator":
            raise KeyMode(kid)
        _check_signature(raw, typed, _bare_body(v))
        return _verified(v, typed)
    return _tenant_bound(v, typed, tenant, keys, signed_bytes_v1_5)


def verify_sequential(v: Any, tenant: str, keys: Mapping[str, TrustedKey], flow: str, env: str) -> Verified:
    """Verify `v`, a `decision-certificate.v1.6`, for the expected `tenant`, `flow` and `env` (spec v1.6 §4), and
    read it. The schema, every v1.5 check and v1.6's checks beyond the schema (§2.7, among them that every
    pre-registered class crossed); then v1.5's checks 1 to 4 over the v1.6 signed bytes built with the expected
    `tenant`; then check 5, `sequential.flow` equals `flow` (`WrongFlow`), and check 6, `sequential.env` equals
    `env` (`WrongEnv`). Any other spec is refused."""
    if not _tenant_ok(tenant):
        raise Invalid(f"the expected tenant must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -")
    if not _tenant_ok(flow) or not _tenant_ok(env):
        raise Invalid(f"the expected flow and environment must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -")
    typed = _read(v)
    if typed["spec"] != SPEC_V1_6:
        raise Invalid(f"verify_sequential verifies a {SPEC_V1_6} certificate, not {typed['spec']}")
    verified = _tenant_bound(v, typed, tenant, keys, signed_bytes_v1_6)
    seq = typed["sequential"]
    if seq["flow"] != flow:
        raise WrongFlow(seq["flow"])
    if seq["env"] != env:
        raise WrongEnv(seq["env"])
    return verified


def verify_attempt(v: Any, tenant: str, keys: Mapping[str, TrustedKey], flow: str, env: str) -> Verified:
    """Verify `v`, a `decision-certificate.v1.7`, for the expected `tenant`, `flow` and `env` (spec v1.7 §4.1), and
    read it. As `verify_sequential` does for v1.6: the schema, every v1.6 check and v1.7's (§2.5: the role, the
    champion a challenger cites, the delta budget); v1.5's checks 1 to 4 over the v1.7 signed bytes built with the
    expected `tenant`; then the flow (`WrongFlow`) and the environment (`WrongEnv`). Any other spec is refused. A
    challenger's certificate takes force only by promotion: see `verify_promotion`."""
    if not _tenant_ok(tenant):
        raise Invalid(f"the expected tenant must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -")
    if not _tenant_ok(flow) or not _tenant_ok(env):
        raise Invalid(f"the expected flow and environment must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -")
    typed = _read(v)
    if typed["spec"] != SPEC_V1_7:
        raise Invalid(f"verify_attempt verifies a {SPEC_V1_7} certificate, not {typed['spec']}")
    verified = _tenant_bound(v, typed, tenant, keys, signed_bytes_v1_7)
    seq = typed["sequential"]
    if seq["flow"] != flow:
        raise WrongFlow(seq["flow"])
    if seq["env"] != env:
        raise WrongEnv(seq["env"])
    return verified


def verify_promotion(
    challenger: Any,
    champion: Any,
    tenant: str,
    keys: Mapping[str, TrustedKey],
    flow: str,
    env: str,
    now: dt.datetime,
) -> Verified:
    """Verify that `challenger` may replace `champion` as the certificate a domain automates under (spec v1.7 §4.2),
    for the expected `tenant`, `flow` and `env` at the caller's `now`, and read the challenger.

    The challenger verifies (`verify_attempt`) and is a challenger; the champion verifies (`verify_sequential` for
    v1.6, `verify_attempt` for v1.7) for the same tenant, flow and environment; the champion's id and values are the
    ones the challenger cites; the two share `domain`, `decision` and `options`; the champion was issued before the
    challenger was pre-registered; `changes` lists exactly the changes that differ, a renewal keeps the champion's
    `config_digest`; `alpha` is not raised; and `now` is before both certificates' `expires_at`. The challenger's own
    failure is raised as it is; every other refusal is `NotPromotable`. Whether the champion is the certificate in
    force in the revision the promotion replaces is the caller's to check."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    ch = verify_attempt(challenger, tenant, keys, flow, env)
    role = ch.attempt_role()
    cited = None if role is None else role["challenger"]
    if cited is None:
        raise NotPromotable("the certificate is a standalone attempt, not a challenger")
    spec = champion.get("spec") if isinstance(champion, Mapping) else None
    try:
        if spec == SPEC_V1_6:
            cv = verify_sequential(champion, tenant, keys, flow, env)
        elif spec == SPEC_V1_7:
            cv = verify_attempt(champion, tenant, keys, flow, env)
        else:
            raise Invalid("the champion's spec is not decision-certificate.v1.6 or decision-certificate.v1.7")
    except CertError as e:
        raise NotPromotable(f"the champion does not verify: {e}") from None
    a, b = ch._typed, cv._typed
    sa, sb = a["sequential"], b["sequential"]
    cp = cited["champion"]
    exploration = sb["preregistration"]["exploration"]
    own = (
        ("certificate_id", certificate_id(champion) == cp["certificate_id"]),
        ("spec", b["spec"] == cp["spec"]),
        ("attempt", sb["attempt"] == cp["attempt"]),
        ("preregistration_digest", sb["preregistration"]["digest"] == cp["preregistration_digest"]),
        ("experiment_id", (None if exploration is None else exploration["experiment_id"]) == cp["experiment_id"]),
        ("model_id", b["model_id"] == cp["model_id"]),
        ("manifest_hash", b["manifest_hash"] == cp["manifest_hash"]),
        ("expires_at", b["expires_at"] == cp["expires_at"]),
    )
    for name, same in own:
        if not same:
            raise NotPromotable(f"the champion is not the certificate the challenger cites: its {name} differs")
    if a["domain"] != b["domain"] or a["decision"] != b["decision"] or a["options"] != b["options"]:
        raise NotPromotable("the champion and the challenger differ in domain, decision or options")
    if timestamp(b["fitted_at"]) > timestamp(sa["preregistration"]["sealed_at"]):
        raise NotPromotable("the challenger was pre-registered before its champion was issued (fitted_at)")
    changes = cited["changes"]
    for name, differs in _challenger.differences((a, challenger), (b, champion)):
        if differs != (name in changes):
            raise NotPromotable(f"changes must list {name} exactly when the two certificates differ in it")
    same_config = sa["preregistration"]["config_digest"] == sb["preregistration"]["config_digest"]
    if not changes and not same_config:
        raise NotPromotable("a renewal (no changes) pre-registers its champion's config_digest")
    if "configuration" in changes and same_config:
        raise NotPromotable("changes lists configuration, but the config_digest is the champion's")
    if a["alpha"] > b["alpha"]:
        raise NotPromotable("a promotion never raises alpha")
    # check 8: one account, and the champion's READY in the challenger's spent (spec v1.7 §1.5)
    ab = cited_budget = role["budget"]  # type: ignore[index]
    bb = None if b.get("attempt_role") is None else b["attempt_role"]["budget"]
    if bb is not None and (ab["window_days"] != bb["window_days"] or ab["total_ppm"] != bb["total_ppm"]):
        raise NotPromotable(
            "the challenger's window_days and total_ppm differ from its champion's: one account (spec v1.7 §1.5)"
        )
    sealed_a = _challenger._v16_timestamp(sa["preregistration"]["sealed_at"])
    sealed_b = _challenger._v16_timestamp(sb["preregistration"]["sealed_at"])
    try:
        start: dt.datetime | None = sealed_a - dt.timedelta(days=ab["window_days"])
    except OverflowError:
        start = None
    if (start is None or start < sealed_b) and sealed_b <= sealed_a:
        debit = bb["debit_ppm"] if bb is not None else _challenger.debit_ppm(b["delta"] or 0.0)
        if cited_budget["spent_ppm"] < debit:
            raise NotPromotable(
                "the challenger's spent_ppm omits its champion's debit, sealed in its window (spec v1.7 §1.5)"
            )
    if cv.is_expired(now):
        raise NotPromotable("the champion has expired")
    if ch.is_expired(now):
        raise NotPromotable("the challenger has expired")
    return ch


def _tenant_bound(
    v: Any,
    typed: Mapping[str, Any],
    tenant: str,
    keys: Mapping[str, TrustedKey],
    framing: Callable[[str, bytes], bytes],
) -> Verified:
    """v1.5's checks 1 to 4 for a certificate that binds its tenant (v1.5 or v1.6), with its signed bytes."""
    kid = typed["signer_key_id"]
    if typed["tenant"] != tenant:
        raise WrongTenant(typed["tenant"])
    if kid not in keys:
        raise UntrustedKey(kid)
    entry = keys[kid]
    raw = _public_key(entry.key, kid)
    signer = typed["signer"]
    allowed = (entry.mode == "operator" and signer["mode"] == "operator") or (
        entry.mode == "hosted" and signer["mode"] == "hosted" and signer.get("host") == entry.host
    )
    if not allowed:
        raise KeyMode(kid)
    _check_signature(raw, typed, framing(tenant, _bare_body(v)))
    return _verified(v, typed)


def is_expired(cert: Verified, now: dt.datetime) -> bool:
    """Module-level form of `Verified.is_expired`."""
    return cert.is_expired(now)


def threshold_for(cert: Verified, segment: str | None) -> float:
    """Module-level form of `Verified.threshold_for`."""
    return cert.threshold_for(segment)


def _reject_constant(name: str) -> Any:
    raise Invalid(f"{name} is not a JSON number")


def _parse_int(s: str) -> int | float:
    # serde_json reads `-0` as the float -0.0, so an integer field rejects it.
    return -0.0 if s == "-0" else int(s)


def _parse_float(s: str) -> float:
    x = float(s)
    if not math.isfinite(x):
        raise Invalid(f"number {s} is out of range")
    return x


def _no_surrogates(v: Any) -> None:
    if isinstance(v, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise Invalid("string contains a lone surrogate")
    elif isinstance(v, Mapping):
        for k, x in v.items():
            _no_surrogates(k)
            _no_surrogates(x)
    elif isinstance(v, list):
        for x in v:
            _no_surrogates(x)


def loads(text: str | bytes) -> Any:
    """Parse JSON as the crate's serde_json does: no NaN or Infinity, no out-of-range numbers, no lone
    surrogates, `-0` read as a float. A duplicate key keeps its last value, as in serde_json."""
    try:
        v = json.loads(text, parse_constant=_reject_constant, parse_int=_parse_int, parse_float=_parse_float)
    except (ValueError, RecursionError) as e:
        raise Invalid(f"not JSON: {e}") from None
    _no_surrogates(v)
    return v
