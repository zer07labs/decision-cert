"""The counting vectors of spec v1.6 §7 (`fixtures/v1.6-counting/`): the reference counter reproduces every
expected unit, count and refusal; the draw and commitment reproduce every draw vector; the manifest lists every file
with its hash; and each named rule of the brief has its vector."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import decision_cert as dc
from decision_cert.issue import sequential as sq

ROOT = Path(__file__).resolve().parents[2] / "fixtures" / "v1.6-counting"


def _load(p: Path) -> dict[str, Any]:
    v: dict[str, Any] = json.loads(p.read_text(encoding="utf-8"))
    return v


UNITS = sorted((ROOT / "units").glob("*.json"))
STOPS = sorted((ROOT / "stop").glob("*.json"))


@pytest.mark.parametrize("path", UNITS, ids=lambda p: p.stem)
def test_unit_vector(path: Path) -> None:
    v = _load(path)
    try:
        units, post = sq.resolve(v["attempt"], v["records"])
        got: dict[str, Any] = {"units": sq.unit_summary(units), "post_close": post}
    except sq.Refused as e:
        got = {"refused": e.code}
    assert got == v["expect"]


@pytest.mark.parametrize("path", STOPS, ids=lambda p: p.stem)
def test_stop_vector(path: Path) -> None:
    v = _load(path)
    try:
        got = sq.summary(sq.count(v["attempt"], v["records"]))
    except sq.Refused as e:
        got = {"refused": e.code}
    assert got == v["expect"]


def test_draw_vectors() -> None:
    v = _load(ROOT / "explore_draws.json")
    for c in v["commitments"]:
        assert dc.salt_commitment(c["salt"]) == c["salt_commitment"]
    for d in v["draws"]:
        assert dc.explore_bucket(d["salt"], d["experiment_id"], d["unit"]) == d["bucket"]
    g = v["golden"]
    assert len(g["units"]) == 9
    for u in g["units"]:
        assert dc.explore_bucket(g["salt"], g["experiment_id"], u["unit"]) == u["bucket"]
    with pytest.raises(ValueError):
        dc.salt_commitment("A" * 64)


def test_manifest_lists_every_file() -> None:
    listed = {}
    for line in (ROOT / "COUNTING.sha256").read_text(encoding="utf-8").splitlines():
        h, name = line.split("  ", 1)
        listed[name] = h
    files = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*.json")}
    assert set(listed) == files
    for name, h in listed.items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == h


# The scenarios the counting rules must cover (spec v1.6 §1.1 and §1.6), each with its expected outcome.
EXPECTED_UNITS: dict[str, tuple[str, bool]] = {
    "refused_then_compliant": ("observed", False),
    "refused_no_recommit": ("not_executed", True),
    "recommit_after_window": ("not_executed", True),
    "compliant_unconfirmed": ("not_executed", True),
    "two_refusals_then_compliance": ("observed", False),
    "business_event_retry": ("observed", False),
    "business_event_ledger_same_key": ("observed", True),
    "open_across_enrollment_close": ("observed", False),
    "interim_executed_then_model": ("not_executed", True),
    "explore_prepared_then_commit": ("observed", False),
    "answer_expired_then_reasked": ("observed", False),
    "explore_skipped": ("not_executed", True),
    "cap_exhausted": ("not_executed", True),
    "gate_unavailable_only": ("not_executed", True),
    "rescored_in_region": ("not_executed", True),
    "unscored_receipt_release": ("not_executed", True),
    "prepared_no_commit": ("not_executed", True),
    "outcome_at_decision_time": ("missing_as_error", True),
    "outcome_at_horizon": ("observed", False),
    "confirmed_at_horizon": ("observed", False),
    "recommit_at_window_edge": ("observed", False),
    "provisional_outcome_ignored": ("missing_as_error", True),
    "correction_replaces_label": ("observed", True),
    "contested_unadjudicated": ("missing_as_error", True),
    "contested_adjudicated": ("observed", False),
    "contested_adjudicated_late": ("missing_as_error", True),
    "no_news_unobservable_action": ("missing_as_error", True),
    "duplicate_executes_other_action": ("not_executed", True),
    "pre_known_in_ledger": ("observed", True),
    "pre_known_record_before_seal": ("observed", True),
    "pre_known_outcome_before_seal": ("observed", True),
    "erased_before_maturity": ("missing_as_error", True),
    "erased_after_maturity": ("observed", False),
    "erased_before_rescore": ("missing_as_error", True),
}
EXPECTED_REFUSED: dict[str, str] = {
    "units/business_event_ledger_other_key": "ledger_key_mismatch",
    "units/business_event_no_unit_key_id": "unit_key_missing",
    "units/sealed_record_of_another_case": "unit_case_mismatch",
    "units/no_retained_case": "case_not_retained",
    "units/draw_mismatch": "draw_mismatch",
    "units/decider_choice_label": "decider_choice_label",
    "stop/too_many_lost_draws": "too_many_lost_draws",
    "stop/too_many_unclassifiable": "too_many_unclassifiable",
    "stop/not_mature_yet": "not_crossed",
    "units/rescore_unbound": "rescore_unbound",
    "units/unsealed_draw_not_selected": "draw_mismatch",
    "units/decided_while_paused": "decided_while_paused",
    "stop/tail_monitor_tripped": "tail_monitor_tripped",
    "stop/max_window_exceeded": "not_crossed",
    "stop/pause_budget_exceeded": "pause_budget_exceeded",
    "stop/fidelity_mismatch": "rescore_fidelity",
    "stop/too_many_duplicates": "too_many_duplicates",
    "stop/too_many_pre_known": "too_many_pre_known",
}


def test_named_scenarios_have_their_outcome() -> None:
    for name, (resolution, error) in EXPECTED_UNITS.items():
        u = _load(ROOT / "units" / f"{name}.json")["expect"]["units"]
        assert len(u) == 1 and u[0]["tested"], name
        assert (u[0]["resolution"], u[0]["error"]) == (resolution, error), name
    for name, code in EXPECTED_REFUSED.items():
        assert _load(ROOT / f"{name}.json")["expect"] == {"refused": code}, name
    for name in (
        "rescored_out_of_region",
        "above_max_amount",
        "below_threshold",
        "not_selected",
        "unlisted_segment",
        "missing_amount_ineligible",
        "duplicate_case_collapses",
    ):
        u = _load(ROOT / "units" / f"{name}.json")["expect"]["units"]
        assert not u[0]["tested"], name
    assert _load(ROOT / "units" / "first_decided_after_close.json")["expect"] == {"units": [], "post_close": 1}


def test_day_134_tail_is_monitored() -> None:
    """A 120-day horizon: the stop is a mature prefix in the first weeks; the tail is reported by count and status
    and its errors never enter the results; at a cutoff before the late tail matured only its early, error-free part
    is resolved, and once it has matured the tail monitor refuses issuance (spec v1.6 §1.3, §1.6)."""
    e = _load(ROOT / "stop" / "day_134.json")["expect"]
    # the unsealed draw and the lost draw are the only errors, each an unsealed unit of the class
    assert e["results"][0]["errors"] == 2 and e["results"][0]["unsealed"] == 2
    tail = e["reconciliation"]["tail"]
    assert tail["resolved"] > 0 and tail["errors"] == 0
    assert _load(ROOT / "stop" / "tail_monitor_tripped.json")["expect"] == {"refused": "tail_monitor_tripped"}
    quiet = _load(ROOT / "stop" / "tail_monitor_quiet.json")["expect"]["reconciliation"]["tail"]
    assert quiet["errors"] == 1 and quiet["resolved"] > tail["resolved"]
    tail_units = [u for u in e["units"] if u["in_tail"]]
    assert sum(1 for u in tail_units if u["selected"]) == e["reconciliation"]["tail"]["selected"] > 100
    assert any(u["error"] for u in tail_units if u["tested"])
    assert e["window"]["end"] < "2026-09-15"
    d = e["reconciliation"]["draws"]
    assert d["answered"] == d["sealed"] + d["unsealed"] and d["unsealed"] == 1 and d["lost"] == 1


def test_counting_vectors_are_current() -> None:
    import subprocess
    import sys

    tool = Path(__file__).resolve().parents[1] / "tools" / "gen_counting_vectors.py"
    run = subprocess.run([sys.executable, str(tool), "--check"], capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stderr


def test_unclassifiable_counts_in_every_class() -> None:
    """With K classes the results' n sum to tested + (K - 1) * (unclassifiable + lost) (spec v1.6 §1.1, §2.7)."""
    e = _load(ROOT / "stop" / "segment_classes_with_unclassifiable.json")["expect"]
    k = len(e["results"])
    u = e["reconciliation"]["unclassifiable"]
    assert k == 2 and u == 1
    assert sum(r["n"] for r in e["results"]) == e["record_range"]["tested"] + (k - 1) * u
    assert all(r["errors"] >= u for r in e["results"])


def test_stop_at_seven_day_span_by_hand() -> None:
    """Hand derivation (spec v1.6 §1.6): hourly zero-error units cross at 90 (format choice V16-3), so the stop is fixed by
    the seven-day span: the unit at exactly 168 hours, the 169th."""
    assert not dc.crossed(89, 0, 0.05, 0.05) and dc.crossed(90, 0, 0.05, 0.05)
    e = _load(ROOT / "stop" / "stop_at_seven_day_span.json")["expect"]
    assert e["window"] == {"start": "2026-09-01T00:00:00Z", "end": "2026-09-08T00:00:00Z"}
    assert e["results"][0]["n"] == 169 and e["results"][0]["errors"] == 0
    g = _load(ROOT / "stop" / "stop_after_span_at_untested_unit.json")["expect"]
    assert g["window"]["end"] == "2026-09-08T01:00:00Z" and g["results"][0]["n"] == 169


def test_statistics_review_counts() -> None:
    """Each count the statistics review added appears in its vector (spec v1.6 §2.5, §2.6)."""
    stop = ROOT / "stop"
    assert _load(stop / "pause_within_budget.json")["expect"]["reconciliation"]["pauses"] == {
        "count": 1,
        "seconds": 1080,
    }
    assert _load(stop / "fidelity_checked.json")["expect"]["reconciliation"]["fidelity_checked"] == 2
    assert _load(stop / "rescored_untested_counted.json")["expect"]["reconciliation"]["rescored_untested"] == 1
    units = _load(ROOT / "units" / "unsealed_draws.json")["expect"]["units"]
    assert [(u["first"], u["tested"], u["resolution"], u["unclassifiable"]) for u in units] == [
        (None, True, "not_executed", False),
        (None, True, "not_executed", True),
    ]
    dup = _load(ROOT / "units" / "duplicate_case_collapses.json")["expect"]["units"]
    assert len(dup) == 1 and len(dup[0]["duplicates"]) == 1 and not dup[0]["selected"]
    m = _load(ROOT / "units" / "mature_at_cutoff.json")["expect"]["units"]
    assert [u["mature"] for u in m] == [True, False]


def test_business_event_unit_digest_by_hand() -> None:
    """The business-event unit digest of spec v1.6 §1.1, recomputed here from its byte layout."""
    import hashlib
    import hmac

    key = hashlib.sha256(b"decision-cert v1.6 counting vector unit key").digest()
    records = _load(ROOT / "units" / "business_event_retry.json")["records"]
    digests = {r["unit_digest"] for r in records}
    assert len(digests) == 1
    ids = [f"PAY-{n}" for n in range(77410, 77510)]
    want = {hmac.new(key, b"decision-cert.unit.v1\nbank-a\n" + i.encode(), hashlib.sha256).hexdigest() for i in ids}
    assert digests <= want
