"""Differential test: Python and the Rust crate (the oracle) agree on hundreds of edited,
re-signed certificates. Runs the crate through `cargo run --example verdict`; skipped when cargo is
not on PATH (CI always has it)."""

from __future__ import annotations

import json
import random
import shutil
import subprocess
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest
from support import HOST_ID, KEYS, KID, base, resign, resign_for, set_path

import decision_cert as dc

RUST = Path(__file__).resolve().parents[2] / "rust"

EDGE_VALUES: list[Any] = [
    None,
    True,
    False,
    0,
    1,
    -1,
    1.0,
    0.5,
    1.01,
    1.0100000000000002,
    2,
    2**53 + 1,
    2**63,
    2**64,
    -(2**63) - 1,
    5e-324,
    1e300,
    "",
    "x",
    "\n",
    [],
    {},
    ["a"],
    {"a": 1},
    "2027-01-23T12:00:00Z",
    "2026-12-31T23:59:60Z",
    "0000-01-01T00:00:00Z",
    "2023-02-29T00:00:00Z",
    "2024-02-29T00:00:00Z",
    "2027-01-23T12:00:00+00:00",
    "b/m@v",
    "b/@v",
    "b/m@?",
    "/m@v",
    "b/m@",
    "b/m\u2028@v",
    "sha256:" + "a" * 64,
    "sha256:" + "A" * 64,
    "time",
    "seeded",
    "ltt",
    "crc",
    "sample",
    "full-label",
    "abstain",
    "decision-certificate.v1.1",
    "decision-certificate.v1.2",
    "decision-certificate.v1.3",
    0.0,
    0.99,
    [0, 1],
    [0, 0.5, 1],
    [0, 0.5, 0.5, 1],
    [1, 0.5, 0],
    {"counts": [2500], "unscored": 0},
    {"counts": [2450, 0], "unscored": 50},
    {"counts": [1, 2], "unscored": -1},
    "dr",
    "temperature",
    "platt",
    {"temperature": 1.3},
    {"a": 1, "b0": 0, "b1": 0},
    {"a": 1, "b0": 0},
    -0.5,
    ["yes"],
    ["no"],
    ["yes", "no"],
    ["no", "yes"],
    ["yes", "yes"],
    ["maybe"],
    "yes",
    0.4116,
    0.25,
    {"coverage": 0.1, "ucb": None, "realized_band": None},
    {"coverage": 0.1, "ucb": 0.05, "realized_band": {"level": 0.95, "low": 0.0, "high": 0.1}},
]

PATHS = [
    "spec",
    "domain",
    "decision",
    "options",
    "options.0",
    "model_id",
    "manifest_hash",
    "data_hash",
    "n_cal",
    "n_temperature",
    "split",
    "split.method",
    "split.seed",
    "calibration_map.kind",
    "calibration_map.params",
    "calibration_map.params.temperature",
    "calibration_map.label_budget",
    "rule.cannot_tell_above",
    "rule.unscored",
    "alpha",
    "delta",
    "method",
    "risk",
    "n",
    "abstain_below",
    "coverage",
    "ucb",
    "realized_band.level",
    "realized_band.low",
    "realized_band.high",
    "segments",
    "window",
    "fitted_at",
    "expires_at",
    "audit.mode",
    "audit.rate",
    "audit.n",
    "audit.propensity_logged",
    "issuer.tool",
    "issuer.version",
    "extra",
]

V12_PATHS = [
    "confidence_bins",
    "confidence_bins.0",
    "confidence_bins.1",
    "confidence_bins.9",
    "confidence_histogram",
    "confidence_histogram.counts",
    "confidence_histogram.counts.0",
    "confidence_histogram.counts.8",
    "confidence_histogram.unscored",
    "confidence_histogram.extra",
    "segments.0.confidence_histogram",
    "segments.0.confidence_histogram.counts.1",
    "segments.0.confidence_histogram.unscored",
    "segments.1.confidence_histogram",
    "n",
    "segments.0.n",
    "calibration_map.kind",
    "calibration_map.params",
    "calibration_map.params.temperature",
    "calibration_map.label_budget",
]

V13_PATHS = [
    "automate_options",
    "automate_options.0",
    "automate_options.1",
    "automated",
    "automated.coverage",
    "automated.ucb",
    "automated.realized_band",
    "automated.realized_band.low",
    "automated.extra",
    "segments.0.automated",
    "segments.0.automated.coverage",
    "segments.0.automated.ucb",
    "segments.0.automated.realized_band",
    "segments.1.automated",
    "segments.1.automated.ucb",
    "segments.1.automated.realized_band",
    "segments.0.coverage",
    "segments.0.ucb",
    "segments.1.coverage",
    "coverage",
    "ucb",
    "method",
]

V14_PATHS = [
    "risk",
    "pvalue",
    "cost",
    "cost.matrix",
    "cost.matrix.0",
    "cost.matrix.1",
    "cost.matrix.0.0",
    "cost.matrix.1.0",
    "cost.c_max",
    "cost.unit",
    "cost.extra",
    "realized_cost",
    "loss_sum",
    "automated.loss_sum",
    "segments.0.loss_sum",
    "segments.1.loss_sum",
    "segments.0.automated.loss_sum",
    "automated.realized_cost",
    "segments.0.realized_cost",
    "segments.1.realized_cost",
    "segments.0.automated.realized_cost",
    "segments.1.automated.realized_cost",
    "spec",
]

V14_VALUES: list[Any] = [
    "selective_cost",
    "selective_error",
    "hoeffding_bentkus",
    "binomial",
    "decision-certificate.v1.3",
    "decision-certificate.v1.4",
    0.0071,
    0.0094,
    5,
    5.0,
    8,
    [[0, 1], [5, 0]],
    [[0, 5], [5, 0]],
    [[0, 2, 1], [16, 0, 4], [6, 3, 0]],
    [[0, 1.5], [5, 0]],
    37,
    36,
    7,
    5146,
    2_000_000,
    37 / 5145,
    7 / 750,
    1.0,
    [0, 1],
    {"matrix": [[0, 1], [5, 0]], "c_max": 5, "unit": None},
    {"matrix": [[0, 1], [5, 0]], "c_max": 5, "unit": "usd"},
]

V15_PATHS = [
    "tenant",
    "signer",
    "signer.mode",
    "signer.host",
    "signer.extra",
    "spec",
    "cost",
    "automate_options",
]

V15_VALUES: list[Any] = [
    "acme-bank",
    "other-bank",
    "acme bank",
    "a" * 128,
    "a" * 129,
    "operator",
    "hosted",
    HOST_ID,
    "ed25519:0123456789ABCDEF",
    {"mode": "operator"},
    {"mode": "hosted", "host": HOST_ID},
    {"mode": "hosted"},
    {"mode": "operator", "host": HOST_ID},
    "decision-certificate.v1.4",
    "decision-certificate.v1.5",
]

V16_PATHS = [
    "sequential.flow",
    "sequential.env",
    "sequential.attempt",
    "sequential.preregistration.sealed_at",
    "sequential.preregistration.classes.by",
    "sequential.preregistration.classes.field",
    "sequential.preregistration.classes.values",
    "sequential.preregistration.basis",
    "sequential.preregistration.exploration_rate",
    "sequential.preregistration.interim_rule",
    "sequential.preregistration.label_horizon_days",
    "sequential.preregistration.no_news_rule",
    "sequential.preregistration.min_weekly_cycles",
    "sequential.preregistration.ttl_days",
    "sequential.record_range.cutoff",
    "sequential.record_range.revision_from",
    "sequential.record_range.first",
    "sequential.record_range.decided",
    "sequential.record_range.tested",
    "sequential.labels.basis.decider_choice",
    "sequential.labels.resolution.no_news",
    "sequential.results.0.n",
    "sequential.results.0.errors",
    "sequential.results.0.delta",
    "sequential.results.0.value",
    "sequential.results.0.rescored",
    "sequential.results.0.status.answered",
    "sequential.results.0.status.explore_refused",
    "sequential.preregistration.exploration",
    "sequential.preregistration.exploration.salt",
    "sequential.preregistration.exploration.unit_key_id",
    "sequential.preregistration.exploration.salt_commitment",
    "sequential.preregistration.exploration.unit_source",
    "sequential.preregistration.exploration.experiment_id",
    "sequential.preregistration.resolution_window_hours",
    "sequential.preregistration.model_verification",
    "sequential.preregistration.eligibility",
    "sequential.preregistration.limits.unclassifiable",
    "sequential.preregistration.limits.lost_draws",
    "sequential.record_range.outcome_source",
    "sequential.labels.resolution.not_executed",
    "sequential.reconciliation.health_digest",
    "sequential.reconciliation.unclassifiable",
    "sequential.reconciliation.draws.lost",
    "sequential.reconciliation.draws.unsealed",
    "sequential.reconciliation.tail.selected",
    "sequential.reconciliation.tail.resolved",
    "sequential.reconciliation.tail.errors",
    "sequential.reconciliation.duplicates",
    "sequential.reconciliation.pre_known",
    "sequential.reconciliation.erased",
    "sequential.reconciliation.rescored_untested",
    "sequential.reconciliation.fidelity_checked",
    "sequential.reconciliation.pauses.count",
    "sequential.reconciliation.pauses.seconds",
    "sequential.preregistration.limits.duplicates",
    "sequential.preregistration.limits.pre_known",
    "sequential.preregistration.limits.erased",
    "sequential.preregistration.fidelity_sample",
    "sequential.preregistration.adjudication_days",
    "sequential.preregistration.max_window_days",
    "sequential.preregistration.pause_budget.seconds",
    "sequential.preregistration.tail_level",
    "sequential.preregistration.no_news_rule.observable_options",
    "sequential.results.0.unsealed",
    "sequential.labels.contested",
    "sequential.labels.adjudicated",
    "audit.n",
    "audit.rate",
    "delta",
    "alpha",
    "method",
    "risk",
    "n_temperature",
    "expires_at",
    "window",
    "spec",
]

V16_VALUES: list[Any] = [
    "loan-intake",
    "live",
    "sandbox",
    "loan intake",
    "none",
    "option",
    "segment",
    "exploration",
    "ground_truth",
    "region",
    ["east", "north", "west"],
    ["west", "east"],
    {"label": "yes"},
    {"label": "maybe"},
    0.05,
    0.025,
    0.05 / 3,
    0.2,
    89,
    90,
    275,
    276,
    300,
    2500,
    1_000_000_001,
    30,
    3650,
    3651,
    "decision-api:sha256:" + "0" * 64,
    "2026-11-12T00:00:00Z",
    "2027-02-10T00:00:00Z",
    "confidence_sequence",
    "automated_error",
    "decision-certificate.v1.5",
    "decision-certificate.v1.6",
    "recompute",
    "receipt",
    "trusted",
    "decision_id",
    "business_event_id",
    "0" * 64,
    "A" * 64,
    "sha256:" + "0" * 64,
    24,
    720,
    721,
    ["max_amount"],
    ["max_amount", "country"],
    {"table": "tenant_lake.outcomes", "snapshot_id": "-1"},
    {"table": "lake outcomes", "snapshot_id": "1"},
    0,
    1,
    2,
    5,
    9,
    None,
]

DR_PATHS = [
    "calibration_map.kind",
    "calibration_map.params",
    "calibration_map.params.a",
    "calibration_map.params.b0",
    "calibration_map.params.b1",
    "calibration_map.params.b2",
    "calibration_map.label_budget",
]

SEGMENT_PATHS = [
    f"segments.0.{k}"
    for k in ["field", "value", "n", "abstain_below", "coverage", "ucb", "realized_band", "inherited", "extra"]
]


V17_PATHS = [
    "sequential.role",
    "sequential.challenger",
    "sequential.challenger.changes",
    "sequential.challenger.champion.certificate_id",
    "sequential.challenger.champion.spec",
    "sequential.challenger.champion.attempt",
    "sequential.challenger.champion.preregistration_digest",
    "sequential.challenger.champion.experiment_id",
    "sequential.challenger.champion.model_id",
    "sequential.challenger.champion.manifest_hash",
    "sequential.challenger.champion.expires_at",
    "sequential.budget.window_days",
    "sequential.budget.total_ppm",
    "sequential.budget.spent_ppm",
    "sequential.budget.debit_ppm",
    "sequential.attempt",
    "sequential.preregistration.sealed_at",
    "sequential.preregistration.digest",
    "model_id",
    "manifest_hash",
    "delta",
    "spec",
    "automate_options",
    "confidence_bins",
    "calibration_map.kind",
    "calibration_map.params.temperature",
    "confidence_histogram.counts",
]

V17_VALUES: list[Any] = [
    "standalone",
    "challenger",
    "shadow",
    None,
    [],
    ["model_release"],
    ["alpha", "model_release"],
    ["model_release", "alpha"],
    ["model_release", "model_release"],
    ["prompt"],
    "decision-certificate.v1.5",
    "decision-certificate.v1.6",
    "decision-certificate.v1.7",
    "att-2026-08-01-1",
    "att-2026-11-13-1",
    "exp-01JD7Q2M8V0000000000000001",
    "b1/lightgbm@lgbm-4.7.0-seed7",
    "b1/lightgbm@lgbm-4.8.0-seed7",
    "lightgbm",
    "sha256:" + "ab" * 32,
    "sha256:" + "0" * 64,
    "2026-11-13T00:00:00Z",
    "2027-02-10T00:00:00Z",
    "2027-02-10T23:59:60Z",
    "2026-08-01T00:00:00Z",
    0,
    1,
    365,
    3650,
    3651,
    20000,
    50000,
    100000,
    999999,
    1000000,
    2**32,
    0.05,
    0.02,
    ["yes", "maybe"],
    ["no", "yes"],
    ["yes"],
    [0, 0.9, 0.5, 1],
    [0, 0.5, 1],
    "nonsense",
    "temperature",
    -1.0,
]


def cases() -> list[tuple[str, str]]:
    """(name, fixture-file text). Most are a single edit, re-signed; some are raw JSON text."""
    rng = random.Random(20261107)
    out: list[tuple[str, str]] = []

    def add(name: str, cert: Any, keys: dict[str, str] = KEYS) -> None:
        out.append((name, json.dumps({"certificate": cert, "keys": keys}, ensure_ascii=False)))

    for i in range(300):
        seg = rng.random() < 0.3
        c = base("valid_segments_unicode" if seg else "valid_basic")
        path = rng.choice(PATHS + (SEGMENT_PATHS if seg else []))
        value = rng.choice(EDGE_VALUES)
        try:
            c = set_path(c, path, value)
        except (KeyError, IndexError, TypeError):
            continue
        try:
            add(f"edit{i}-{path}", resign(c))
        except dc.Invalid:
            add(f"unsigned{i}-{path}", c)  # not canonicalisable: both must refuse it unsigned
    for i in range(300):
        c = base("v1.2/valid_segments_unicode")
        path = rng.choice(V12_PATHS + PATHS)
        value = rng.choice(EDGE_VALUES)
        try:
            c = set_path(c, path, value)
        except (KeyError, IndexError, TypeError):
            continue
        try:
            add(f"v12-edit{i}-{path}", resign(c))
        except dc.Invalid:
            add(f"v12-unsigned{i}-{path}", c)
    for i in range(300):
        c = base(
            rng.choice(["v1.3/valid_automated_subset", "v1.3/valid_segments_unicode", "v1.3/valid_crc_abstain_all"])
        )
        path = rng.choice(V13_PATHS + V12_PATHS[:6] + PATHS[:4])
        value = rng.choice(EDGE_VALUES)
        try:
            c = set_path(c, path, value)
        except (KeyError, IndexError, TypeError):
            continue
        try:
            add(f"v13-edit{i}-{path}", resign(c))
        except dc.Invalid:
            add(f"v13-unsigned{i}-{path}", c)
    for i in range(200):
        c = base("v1.2/valid_dr_map")
        path = rng.choice([*DR_PATHS, "options", "options.0"])
        value = rng.choice(EDGE_VALUES)
        try:
            c = set_path(c, path, value)
        except (KeyError, IndexError, TypeError):
            continue
        try:
            add(f"dr-edit{i}-{path}", resign(c))
        except dc.Invalid:
            add(f"dr-unsigned{i}-{path}", c)
    v14 = [
        "v1.4/valid_cost_basic",
        "v1.4/valid_cost_segments",
        "v1.4/valid_cost_three_options",
        "v1.4/valid_cost_automated_subset",
        "v1.4/valid_segments_unicode",
        "v1.4/valid_crc_abstain_all",
    ]
    for i in range(400):
        c = base(rng.choice(v14))
        path = rng.choice(V14_PATHS + V13_PATHS[:8] + PATHS[:4])
        value = rng.choice(V14_VALUES + EDGE_VALUES)
        try:
            c = set_path(c, path, value)
        except (KeyError, IndexError, TypeError):
            continue
        try:
            add(f"v14-edit{i}-{path}", resign(c))
        except dc.Invalid:
            add(f"v14-unsigned{i}-{path}", c)
    v15 = [
        "v1.5/valid_operator",
        "v1.5/valid_hosted",
        "v1.5/valid_cost_segments",
        "v1.5/valid_crc_abstain_all",
        "v1.5/valid_earlier_spec_under_operator_key",
    ]
    for i in range(400):
        c = base(rng.choice(v15))
        path = rng.choice(V15_PATHS + PATHS[:4])
        value = rng.choice(V15_VALUES + EDGE_VALUES[:24])
        try:
            c = set_path(c, path, value)
        except (KeyError, IndexError, TypeError):
            continue
        # the tenant's key entry for KEY: operator, or hosted by HOST_ID; the expected tenant, mostly acme-bank
        entry: Any = rng.choice([KEYS[KID], {"key": KEYS[KID], "mode": "operator"}])
        if rng.random() < 0.4:
            entry = {"key": KEYS[KID], "mode": "hosted", "host": HOST_ID}
        tenant = rng.choice(["acme-bank"] * 4 + ["other-bank"])
        try:
            cert = resign_for(c, tenant)
        except dc.Invalid:
            cert = c
        out.append((f"v15-edit{i}-{path}", json.dumps({"certificate": cert, "keys": {KID: entry}, "tenant": tenant})))
    v16 = [
        "v1.6/valid_basic",
        "v1.6/valid_segment_classes",
        "v1.6/valid_option_classes",
        "v1.6/valid_ground_truth_no_news",
        "v1.6/valid_crossing_at_boundary",
        "v1.6/valid_unclassifiable_in_every_class",
        "v1.6/valid_receipt_release",
        "v1.6/valid_business_event_units",
    ]
    for i in range(800):
        c = base(rng.choice(v16))
        for _ in range(1 + (rng.random() < 0.3)):
            path = rng.choice(V16_PATHS)
            value = rng.choice(V16_VALUES + EDGE_VALUES[:24])
            try:
                c = set_path(c, path, value)
            except (KeyError, IndexError, TypeError):
                continue
        flow, env = rng.choice([("loan-intake", "live")] * 4 + [("loan-intake", "sandbox"), ("other", "live")])
        try:
            cert = resign_for(c, "acme-bank")
        except dc.Invalid:
            cert = c
        f16 = {"certificate": cert, "keys": {KID: KEYS[KID]}, "tenant": "acme-bank", "flow": flow, "env": env}
        out.append((f"v16-edit{i}", json.dumps(f16)))
    v17 = [
        "v1.7/valid_standalone",
        "v1.7/valid_standalone_ground_truth",
        "v1.7/valid_challenger_model_release",
        "v1.7/valid_challenger_ground_truth_shadow",
        "v1.7/valid_challenger_renewal",
        "v1.7/valid_challenger_train",
    ]
    for i in range(600):
        c = base(rng.choice(v17))
        for _ in range(1 + (rng.random() < 0.3)):
            path = rng.choice(V17_PATHS)
            value = rng.choice(V17_VALUES + EDGE_VALUES[:24])
            try:
                c = set_path(c, path, value)
            except (KeyError, IndexError, TypeError):
                continue
        try:
            cert = resign_for(c, "acme-bank")
        except dc.Invalid:
            cert = c
        f17 = {"certificate": cert, "keys": {KID: KEYS[KID]}, "tenant": "acme-bank", "flow": "loan-intake"}
        out.append((f"v17-edit{i}", json.dumps({**f17, "env": "live"})))
    for name, raw in [("minus-zero-int", '"n": -0'), ("float-int", '"n": 2500.0'), ("exp-int", '"n": 25e2')]:
        c = resign(base())
        text = json.dumps({"certificate": c, "keys": KEYS}).replace('"n": 2500', raw, 1)
        out.append((name, text))
    return out


def python_verdict(text: str) -> dict[str, Any]:
    try:
        f = dc.loads(text)
        if "flow" in f:
            keys = dc.tenant_keys_from_json(f["keys"])
            attempt = isinstance(f["certificate"], dict) and f["certificate"].get("spec") == dc.SPEC_V1_7
            check = dc.verify_attempt if attempt else dc.verify_sequential
            v = check(f["certificate"], f["tenant"], keys, f["flow"], f["env"])
        elif "tenant" in f:
            v = dc.verify_for_tenant(f["certificate"], f["tenant"], dc.tenant_keys_from_json(f["keys"]))
        else:
            v = dc.verify(f["certificate"], f["keys"])
        return {"valid": True, "id": v.id}
    except dc.CertError as e:
        return {"valid": False, "error": str(e)}


def _reading(error: str) -> bool:
    return any(
        k in error for k in ("invalid type", "invalid value", "invalid length", "unknown field", "missing field")
    )


def kind(error: str) -> str:
    for k in (
        "not a valid",
        "is for tenant",
        "is for flow",
        "is for environment",
        "may not sign in this mode",
        "not a trusted key",
        "trusted key",
        "signature does not verify",
    ):
        if k in error:
            return k
    return error


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo not on PATH")
def test_python_and_rust_agree(tmp_path: Path) -> None:
    files = []
    for i, (name, text) in enumerate(cases()):
        p = tmp_path / f"{i:04d}.json"
        p.write_text(text, encoding="utf-8")
        files.append((name, p, text))
    run = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--example", "verdict", "--", *(str(p) for _, p, _ in files)],
        cwd=RUST,
        check=True,
        capture_output=True,
        text=True,
    )
    rust = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(rust) == len(files)
    disagree = []
    valid = 0
    for (name, _, text), r in zip(files, rust, strict=True):
        py = python_verdict(text)
        valid += py["valid"]
        if (
            py["valid"] != r["valid"]
            or (r["valid"] and py["id"] != r["id"])
            or (not r["valid"] and kind(py["error"]) != kind(r["error"]))
            # v1.6: a check's message word for word (spec v1.6 §2.6 is ported line by line); reading errors
            # (types, unknown or missing fields) on either side are compared by kind, as for every spec
            or (
                name.startswith(("v16", "v17"))
                and not r["valid"]
                and not _reading(r["error"])
                and not _reading(py["error"])
                and py["error"] != r["error"]
            )
        ):
            disagree.append(f"{name}: python {py} rust {r}")
    assert not disagree, "\n".join(disagree)
    assert valid >= 20, f"only {valid} accepted cases; the edits are not exercising the accept path"


def crossing_cases() -> list[tuple[int, int, float, float]]:
    """(n, errors, alpha, delta_c): each side of the first crossing for many counts and levels, and random
    inputs up to the cap, where the scaled arithmetic underflows 2^-1022 many times over."""
    rng = random.Random(20261129)
    out: list[tuple[int, int, float, float]] = []
    for alpha in (0.01, 0.05, 0.1, 0.2, 0.5, 0.9):
        for delta_c in (0.05, 0.025, 0.05 / 3, 0.01, 1e-6):
            for e in (0, 1, 2, 5, 17):
                n = e
                while not dc.crossed(n, e, alpha, delta_c):
                    n = n * 2 + 1 if n < 64 else n + max(1, n // 8)
                lo, hi = e, n  # bisect to the least n that crosses
                while lo < hi:
                    mid = (lo + hi) // 2
                    lo, hi = (lo, mid) if dc.crossed(mid, e, alpha, delta_c) else (mid + 1, hi)
                out += [(lo, e, alpha, delta_c), (max(e, lo - 1), e, alpha, delta_c)]
    for _ in range(400):
        n = rng.choice([rng.randrange(0, 2000), rng.randrange(0, 10**6), rng.randrange(0, 10**9 + 1)])
        e = rng.randrange(0, n + 1) if rng.random() < 0.3 else min(n, rng.randrange(0, 40))
        out.append((n, e, rng.uniform(0.001, 0.999), rng.choice([0.05, 0.01, rng.uniform(1e-9, 0.5)])))
    return out


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo not on PATH")
def test_python_and_rust_cross_alike() -> None:
    """The crossing recipe (spec v1.6 §1.3) gives the same verdict in Python and in the crate, including at the
    least n that crosses and one record before it."""
    cases = crossing_cases()
    run = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--example", "crossed"],
        cwd=RUST,
        input="".join(f"{n} {e} {a!r} {d!r}\n" for n, e, a, d in cases),
        check=True,
        capture_output=True,
        text=True,
    )
    rust = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(rust) == len(cases)
    py = [dc.crossed(*c) for c in cases]
    disagree = [f"{c}: python {p} rust {r}" for c, p, r in zip(cases, py, rust, strict=True) if p != r]
    assert not disagree, "\n".join(disagree)
    assert 0 < sum(py) < len(py)


def tail_cases() -> list[tuple[int, int, float, float]]:
    """(n, errors, alpha, level): each side of the least error count that trips the tail monitor, and random
    inputs."""
    rng = random.Random(20261130)
    out: list[tuple[int, int, float, float]] = []
    for alpha in (0.01, 0.05, 0.2, 0.5):
        for level in (0.05, 0.01, 1e-4):
            for n in (0, 1, 7, 50, 333, 10_000, 2_000_000):
                e = next((e for e in range(n + 1) if dc.tail_trips(n, e, alpha, level)), None)
                if e is None:
                    out.append((n, n, alpha, level))
                    continue
                out += [(n, e, alpha, level), (n, max(0, e - 1), alpha, level)]
    for _ in range(300):
        n = rng.choice([rng.randrange(0, 2000), rng.randrange(0, 10**7)])
        e = rng.randrange(0, n + 1) if rng.random() < 0.3 else min(n, rng.randrange(0, 60))
        out.append((n, e, rng.uniform(0.001, 0.999), rng.choice([0.01, rng.uniform(1e-9, 0.5)])))
    return out


def test_tail_monitor_matches_exact_arithmetic() -> None:
    """The tail monitor's recipe (spec v1.6 §1.3) gives the verdict of exact rational arithmetic at its boundary."""
    a, lvl = Fraction(1, 20), Fraction(1, 100)

    def exact(n: int, e: int) -> bool:
        q = [a + (1 - a) * Fraction(j, 20) for j in range(1, 20)]
        return sum((x / a) ** e * ((1 - x) / (1 - a)) ** (n - e) for x in q) / 19 >= 1 / lvl

    assert not exact(1, 1) and not dc.tail_trips(1, 1, 0.05, 0.01)  # one unit can never trip at level 0.01
    for n in (20, 50, 120, 500):
        e = next(e for e in range(n + 1) if exact(n, e))
        assert dc.tail_trips(n, e, 0.05, 0.01) and not dc.tail_trips(n, e - 1, 0.05, 0.01), (n, e)


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo not on PATH")
def test_python_and_rust_tail_monitor_alike() -> None:
    cases = tail_cases()
    run = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--example", "tail_trips"],
        cwd=RUST,
        input="".join(f"{n} {e} {a!r} {lv!r}\n" for n, e, a, lv in cases),
        check=True,
        capture_output=True,
        text=True,
    )
    rust = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(rust) == len(cases)
    py = [dc.tail_trips(*c) for c in cases]
    disagree = [f"{c}: python {p} rust {r}" for c, p, r in zip(cases, py, rust, strict=True) if p != r]
    assert not disagree, "\n".join(disagree)
    assert 0 < sum(py) < len(py)


def monitor_cases() -> list[dict[str, Any]]:
    """Windows of confidences (None = unscored) on random bins, against random baselines."""
    rng = random.Random(20261112)
    out = []
    for _ in range(300):
        k = rng.randint(1, 30)
        inner = sorted({round(rng.random(), rng.choice([2, 4, 17])) for _ in range(k - 1)} - {0.0, 1.0})
        bins = [0.0, *inner, 1.0]
        b = len(bins) - 1
        counts = [rng.choice([0, rng.randint(0, 50), rng.randint(0, 5000)]) for _ in range(b)]
        baseline: dict[str, Any] = {"counts": counts, "unscored": rng.choice([0, rng.randint(0, 100)])}
        m = rng.choice([0, 1, 5, 300, 3000])
        conf: list[float | None] = []
        like = rng.random() < 0.6 and sum(counts) > 0  # drawn like the baseline, so p-values spread
        for _ in range(m):
            r = rng.random()
            if like:
                i = rng.choices(range(b), weights=counts)[0]
                conf.append(rng.uniform(bins[i], bins[i + 1]) if r > 0.02 else None)
            else:
                conf.append(None if r < 0.05 else rng.choice([0.0, 1.0, *bins]) if r < 0.15 else rng.random() ** 0.3)
        out.append({"bins": bins, "baseline": baseline, "confidences": conf})
    return out


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo not on PATH")
def test_python_and_rust_bin_and_score_windows_alike(tmp_path: Path) -> None:
    cases = monitor_cases()
    p = tmp_path / "monitor.json"
    p.write_text(json.dumps(cases))
    run = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--example", "monitor", "--", str(p)],
        cwd=RUST,
        check=True,
        capture_output=True,
        text=True,
    )
    rust = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(rust) == len(cases)
    scored = 0
    for c, r in zip(cases, rust, strict=True):
        w = dc.Histogram.of(c["bins"], c["confidences"])
        assert r["window"] == {"counts": list(w.counts), "unscored": w.unscored}, c["bins"]
        s = dc.shift_score(dc.Histogram(tuple(c["baseline"]["counts"]), c["baseline"]["unscored"]), w)
        assert r["score"]["df"] == s.df
        assert r["score"]["statistic"] == pytest.approx(s.statistic, rel=1e-12, abs=1e-12)
        assert r["score"]["p_value"] == pytest.approx(s.p_value, rel=1e-9, abs=1e-15)
        scored += s.df > 0 and 1e-12 < s.p_value < 1
    assert scored >= 75, "too few cases exercise the chi-square tail"


def map_cases() -> list[dict[str, Any]]:
    """Raw scores under random temperature and dr maps, some with params that do not fit."""
    rng = random.Random(20261109)
    out: list[dict[str, Any]] = []
    for _ in range(400):
        k = rng.randint(1, 6)
        scale = rng.choice([1e-3, 1, 10, 1e3, 1e200])
        scores = [rng.uniform(-scale, scale) for _ in range(k)]
        if rng.random() < 0.5:
            params: dict[str, float] = {"temperature": rng.choice([rng.uniform(0.05, 5), 0.0, -1.0, 1e-300])}
            kind = "temperature"
        else:
            params = {"a": rng.choice([rng.uniform(0.05, 3), 0.0, 1e300])}
            params |= {f"b{i}": rng.uniform(-3, 3) for i in range(k + rng.choice([0, 0, 0, -1, 1]))}
            kind = "dr"
        if rng.random() < 0.05:
            kind = "platt"
        out.append({"map": {"kind": kind, "params": params, "label_budget": 9}, "scores": scores})
    return out


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo not on PATH")
def test_python_and_rust_apply_maps_alike(tmp_path: Path) -> None:
    cases = map_cases()
    p = tmp_path / "maps.json"
    p.write_text(json.dumps(cases))
    run = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--example", "probabilities", "--", str(p)],
        cwd=RUST,
        check=True,
        capture_output=True,
        text=True,
    )
    rust = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(rust) == len(cases)
    applied = 0
    for c, r in zip(cases, rust, strict=True):
        py = dc.probabilities(c["map"], c["scores"])
        if r["probabilities"] is None:
            assert py is None, c
            assert r["confidence"] is None and dc.confidence(c["map"], c["scores"]) is None
            continue
        assert py is not None, c
        assert list(py) == pytest.approx(r["probabilities"], rel=1e-12, abs=1e-300), c
        assert dc.confidence(c["map"], c["scores"]) == pytest.approx(r["confidence"], rel=1e-12), c
        applied += 1
    assert 100 <= applied < len(cases), "both the applied and the refused paths are exercised"
