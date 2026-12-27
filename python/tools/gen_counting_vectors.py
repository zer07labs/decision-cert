"""Write `fixtures/v1.6-counting/`: the counting vectors of spec v1.6 §7, from the reference counter
(`decision_cert.issue.sequential`). Never hand-edit the output; `--check` compares instead of writing.

- `explore_draws.json`: salt commitments and bp2 buckets (spec v1.6 §1.7), including the inputs and outputs of the
  bucket golden vectors the draw shares with the sealing system's experiments.
- `units/<name>.json`: one attempt's records and each unit's expected draw, test and resolution (§1.1), or the
  refusal the counter must give.
- `stop/<name>.json`: an attempt counted to its stop (§1.6): the expected per-class counts, labels,
  reconciliation, tail, record range and `data_hash`, or the refusal.
- `COUNTING.sha256`: the manifest.

    uv run python tools/gen_counting_vectors.py [--check]
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import hmac
import itertools
import json
import sys
from pathlib import Path
from typing import Any

from decision_cert import explore_bucket, salt_commitment
from decision_cert.issue import sequential as sq

ROOT = Path(__file__).resolve().parents[2] / "fixtures" / "v1.6-counting"
SALT = hashlib.sha256(b"decision-cert v1.6 counting vector salt").hexdigest()  # a TEST salt
EXPERIMENT = "exp-01JD7Q2M8V00000000000000C1"
T0 = dt.datetime(2026, 9, 1, tzinfo=dt.UTC)
OPTIONS = ["approve", "decline"]
GOOD = [0.97, 0.03]  # the model answers approve, confidently
LOW = [0.6, 0.4]  # below abstain_below: not automated
UNIT_KEY = hashlib.sha256(b"decision-cert v1.6 counting vector unit key").digest()  # a TEST tenant unit key
UNIT_KEY_ID = "unit-key-test-1"
TENANT = "bank-a"


def unit_digest(event_id: str, key: bytes = UNIT_KEY) -> str:
    """The business-event unit digest of spec v1.6 §1.1, under the TEST tenant unit key."""
    msg = b"decision-cert.unit.v1\n" + TENANT.encode() + b"\n" + event_id.encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


RELEASE = "sha256:" + hashlib.sha256(b"decision-cert v1.6 counting vector release").hexdigest()

# The bp2 bucket golden vectors' inputs and outputs (an independent implementation of the same formula): the salt
# (hex), the experiment id, and each unit with its bucket.
GOLDEN_SALT = "4dea7cc2f92db912951a9b38c1453cd31a9c016f357c15c987961849597f1429"
GOLDEN_EXPERIMENT = "01JBP9000000000000000000AB"
GOLDEN_UNITS = {
    "subj-a": 6314,
    "subj-b": 9126,
    "dec:t-golden:s1": 4309,
    "edge-1870": 0,
    "edge-1081": 9999,
    "subj-\xe9": 9729,
    "subj-e\u0301": 233,
    "\u7528\u6237-42": 4771,
    "subj-\U0001f642": 9694,
}


def ts(hours: float) -> str:
    return (T0 + dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ref(tag: str) -> str:
    return "decision-api:sha256:" + hashlib.sha256(tag.encode()).hexdigest()


def attempt(**over: Any) -> dict[str, Any]:
    a: dict[str, Any] = {
        "basis": "exploration",
        "experiment_id": EXPERIMENT,
        "salt": SALT,
        "salt_commitment": salt_commitment(SALT),
        "rate_bp": 2000,
        "unit_source": "decision_id",
        "resolution_window_hours": 24,
        "sealed_at": ts(-24),
        "label_horizon_days": 30,
        "adjudication_days": 0,
        "no_news_rule": None,
        "model_verification": "recompute",
        "release": RELEASE,
        "options": OPTIONS,
        "automate_options": ["approve"],
        "abstain_below": 0.9,
        "classes": {"by": "none", "field": None, "values": []},
        "eligibility": {"max_amount": 5000},
        "limits": {"unclassifiable": 3, "lost_draws": 0, "duplicates": 3, "pre_known": 3, "erased": 3},
        "alpha": 0.05,
        "delta": 0.05,
        "min_weekly_cycles": 1,
        "max_window_days": 3650,
        "tail_level": 0.01,
        "pause_budget": {"count": 2, "seconds": 86400},
        "pauses": [],
        "fidelity_sample": 0,
        "fidelity": [],
        "excluded_units": [],
        "unit_key_id": None,
        "ledger_key_id": None,
        "cutoff": ts(24 * 400),
        "enrollment_close": ts(24 * 60),
        "draw_records": [],
        "lost_draws": 0,
    }
    a.update(over)
    return a


_found: dict[tuple[bool, str], list[str]] = {}


def unit_ids(selected: bool, how_many: int, prefix: str = "dec:bank-a:loan-intake:") -> list[str]:
    """Decision ids whose bp2 draw under SALT at 2000 bp is (or is not) selected, deterministically."""
    key = (selected, prefix)
    got = _found.setdefault(key, [])
    i = len(got) and int(got[-1].rsplit(":", 1)[1]) + 1
    while len(got) < how_many:
        d = f"{prefix}{i:06d}"
        if (explore_bucket(SALT, EXPERIMENT, d) < 2000) == selected:
            got.append(d)
        i += 1
    return got[:how_many]


def rec(
    unit: str,
    tag: str,
    hours: float,
    status: str = "answered",
    *,
    first: bool = True,
    explore: bool | None = True,
    action: str | None = "approve",
    scores: list[float] | None = GOOD,
    confirmed: float | None = 1.0,
    label: str | None = "approve",
    label_after: float = 24 * 5,
    basis: str = "action_conditional",
    **extra: Any,
) -> dict[str, Any]:
    """A record of `unit` decided `hours` after T0. `confirmed` and `label_after` are hours after its decision."""
    r: dict[str, Any] = {
        "record": ref(tag),
        "decision_id": unit if first else f"{unit}:{tag}",
        "decided_at": ts(hours),
        "unit_digest": None,
        "unit_ref": None if first else unit,
        "status": status,
        "explore": explore,
        "action": action,
        "scores": scores,
        "rescore": None,
        "confirmed_at": ts(hours + confirmed) if confirmed is not None else None,
        "outcomes": [outcome(label, hours + label_after, basis)] if label is not None else [],
        "adjudication": None,
        "case_digest": "sha256:" + hashlib.sha256(unit.encode()).hexdigest(),
        "amount": 1200,
    }
    r.update(extra)
    if isinstance(r["rescore"], list):  # bound to the record's case and the pre-registered release
        r["rescore"] = {"scores": r["rescore"], "case_digest": r["case_digest"], "release": RELEASE}
    return r


def outcome(
    label: str, hours: float, basis: str = "action_conditional", source: str = "feed", settled: bool = True
) -> dict[str, Any]:
    """An outcome received `hours` after T0."""
    return {"label": label, "at": ts(hours), "source": source, "settled": settled, "basis": basis}


def draw(r: dict[str, Any]) -> dict[str, Any]:
    """The decision service's draw record of a record's answer."""
    return {
        "unit": r["unit_ref"] or r["decision_id"],
        "at": r["decided_at"],
        "scores": r["scores"],
        "case_digest": r["case_digest"],
        "amount": r.get("amount"),
        **({"segment": r["segment"]} if "segment" in r else {}),
    }


def units_vectors() -> dict[str, dict[str, Any]]:
    """One vector per counting rule of spec v1.6 §1.1 and §1.6, resolved per unit."""
    out: dict[str, dict[str, Any]] = {}
    sel = iter(unit_ids(True, 40))
    unsel = iter(unit_ids(False, 5))

    def vec(name: str, why: str, records: list[dict[str, Any]], a: dict[str, Any] | None = None) -> None:
        a = a or attempt()
        try:
            units, post = sq.resolve(a, records)
            expect: dict[str, Any] = {"units": sq.unit_summary(units), "post_close": post}
        except sq.Refused as e:
            expect = {"refused": e.code}
        out[name] = {"name": name, "rule": why, "attempt": a, "records": records, "expect": expect}

    u = next(sel)
    vec(
        "compliant_executed",
        "a selected unit that sealed the model's option, confirmed: tested, not an error",
        [rec(u, "c1", 1)],
    )
    u = next(unsel)
    vec("not_selected", "a unit the draw did not select is not tested", [rec(u, "n1", 1, explore=False)])
    u = next(sel)
    vec(
        "refused_then_compliant",
        "refused, then compliant within W and confirmed: one tested unit, not an error",
        [rec(u, "r1", 1, "explore_refused", action=None, confirmed=None, label=None), rec(u, "r2", 3, first=False)],
    )
    u = next(sel)
    vec(
        "refused_no_recommit",
        "refused with no re-commit (a re-commit with another case is refused and seals nothing, so it looks the same): "
        "not_executed, an error",
        [rec(u, "r1", 1, "explore_refused", action=None, confirmed=None, label=None)],
    )
    u = next(sel)
    vec(
        "recommit_after_window",
        "compliant re-commit after W: an error; the late record is reported in the unit",
        [rec(u, "r1", 1, "explore_refused", action=None, confirmed=None, label=None), rec(u, "r2", 30, first=False)],
    )
    u = next(sel)
    vec(
        "compliant_unconfirmed",
        "compliant but no execution confirmation by the horizon: an error",
        [rec(u, "c1", 1, confirmed=None)],
    )
    u = next(sel)
    vec(
        "compliant_confirmed_late",
        "the execution confirmation arrived after the horizon: an error",
        [rec(u, "c1", 1, confirmed=24 * 31)],
    )
    u = next(sel)
    vec(
        "two_refusals_then_compliance",
        "two refusals then compliance: one unit, counted once, not an error",
        [
            rec(u, "r1", 1, "explore_refused", action=None, confirmed=None, label=None),
            rec(u, "r2", 2, "explore_refused", action=None, confirmed=None, label=None, first=False),
            rec(u, "r3", 4, first=False),
        ],
    )
    u = next(sel)
    other = rec(u, "r2", 3, first=False)
    other["case_digest"] = "sha256:" + "0" * 64
    vec(
        "sealed_record_of_another_case",
        "a sealed record whose case differs from its unit's: the attempt is refused",
        [rec(u, "r1", 1, "explore_refused", action=None, confirmed=None, label=None), other],
    )
    event = 77410
    while explore_bucket(SALT, EXPERIMENT, unit_digest(f"PAY-{event}")) >= 2000:
        event += 1
    be = unit_digest(f"PAY-{event}")
    be_units = attempt(unit_source="business_event_id", unit_key_id=UNIT_KEY_ID)
    be_case = "sha256:" + hashlib.sha256(b"PAY-77410 case").hexdigest()
    retry = [
        rec(
            "dec:bank-a:loan-intake:be-1",
            "b1",
            1,
            "explore_refused",
            action=None,
            confirmed=None,
            label=None,
            unit_digest=be,
            case_digest=be_case,
        ),
        rec("dec:bank-a:loan-intake:be-2", "b2", 2, unit_digest=be, case_digest=be_case),
    ]
    vec("business_event_retry", "a business event retried across decision ids: one unit, tested once", retry, be_units)
    vec(
        "business_event_ledger_same_key",
        "a business event in an exclusion ledger keyed under the attempt's unit key: a pre-known error",
        retry,
        attempt(
            unit_source="business_event_id", unit_key_id=UNIT_KEY_ID, ledger_key_id=UNIT_KEY_ID, excluded_units=[be]
        ),
    )
    vec(
        "business_event_ledger_other_key",
        "an exclusion ledger keyed under another unit key cannot match the attempt's units: refused",
        retry,
        attempt(
            unit_source="business_event_id",
            unit_key_id=UNIT_KEY_ID,
            ledger_key_id="unit-key-test-0",
            excluded_units=[unit_digest(f"PAY-{event}", hashlib.sha256(b"an older unit key").digest())],
        ),
    )
    vec(
        "business_event_no_unit_key_id",
        "business_event_id units with no unit key id: refused",
        retry,
        attempt(unit_source="business_event_id"),
    )
    u = next(sel)
    vec(
        "interim_executed_then_model",
        "the interim answer executed, then a model-option record: an error",
        [
            rec(u, "i1", 1, "explore_skipped", action="decline", confirmed=None, label=None),
            rec(u, "i2", 2, first=False),
        ],
    )
    u = next(sel)
    vec(
        "explore_skipped",
        "explore_skipped (the interim answer executed): a non-executed error",
        [rec(u, "s1", 1, "explore_skipped", action="decline", label="decline")],
    )
    u = next(sel)
    vec(
        "cap_exhausted",
        "daily_cap exhaustion: a non-executed error, not an eligibility rule",
        [rec(u, "x1", 1, "cap_exhausted", action="decline", label="decline")],
    )
    u = next(sel)
    vec(
        "explore_prepared_then_commit",
        "explore_prepared, then a compliant commit within act-by: not an error",
        [rec(u, "p1", 1, "explore_prepared", action=None, confirmed=None, label=None), rec(u, "p2", 1.5, first=False)],
    )
    u = next(sel)
    vec(
        "answer_expired_then_reasked",
        "a commit refused for an expired answer seals nothing (no record); the agent re-asks, prepares again and "
        "commits within W: not an error",
        [
            rec(u, "p1", 1, "explore_prepared", action=None, confirmed=None, label=None),
            rec(u, "p2", 5, "explore_prepared", action=None, confirmed=None, label=None, first=False),
            rec(u, "p3", 6, first=False),
        ],
    )
    u = next(sel)
    vec(
        "prepared_no_commit",
        "explore_prepared and no commit within W: not_executed, an error",
        [rec(u, "p1", 1, "explore_prepared", action=None, confirmed=None, label=None)],
    )
    u = next(sel)
    vec(
        "gate_unavailable_only",
        "a unit whose only records are gate_unavailable: unclassifiable, an error",
        [rec(u, "g1", 1, "gate_unavailable", explore=None, action="decline", scores=None, label="approve")],
    )
    u = next(sel)
    vec(
        "gate_unavailable_then_compliant",
        "gate_unavailable with a refusing fallback, then a compliant record: classed from the answer, not an error",
        [
            rec(u, "g1", 1, "gate_unavailable", explore=None, action=None, scores=None, confirmed=None, label=None),
            rec(u, "g2", 2, first=False),
        ],
    )
    u = next(sel)
    vec(
        "rescored_in_region",
        "score_unavailable, re-scored into the automated region: tested (the interim answer executed, so an error)",
        [rec(u, "s1", 1, "score_unavailable", action="decline", scores=None, rescore=GOOD, label="approve")],
    )
    u = next(sel)
    vec(
        "rescored_out_of_region",
        "score_unavailable, re-scored outside the automated region: not tested",
        [rec(u, "s1", 1, "score_unavailable", action="decline", scores=None, rescore=LOW)],
    )
    u = next(sel)
    vec(
        "no_retained_case",
        "a draw that must be re-scored with no retained case: the attempt is refused",
        [rec(u, "s1", 1, "score_unavailable", action="decline", scores=None, case_retained=False)],
    )
    u = next(sel)
    vec(
        "unscored_receipt_release",
        "an unscored draw on a receipt release: unclassifiable, an error",
        [rec(u, "s1", 1, "score_unavailable", action="decline", scores=None, rescore=GOOD)],
        attempt(model_verification="receipt"),
    )
    u = next(sel)
    vec(
        "release_not_runnable",
        "an unscored draw whose release can no longer be run: unclassifiable, an error",
        [rec(u, "s1", 1, "score_unavailable", action="decline", scores=None, release_runnable=False)],
    )
    u = next(sel)
    vec(
        "unlisted_segment",
        "a case whose segment value is not a listed class is never automated: not tested",
        [rec(u, "z1", 1, segment="north")],
        attempt(classes={"by": "segment", "field": "segment", "values": ["east", "west"]}),
    )
    u = next(sel)
    vec(
        "above_max_amount",
        "a case above max_amount is ineligible: neither automated nor tested",
        [rec(u, "m1", 1, amount=9000)],
    )
    u = next(sel)
    vec(
        "below_threshold",
        "a selected case the model does not answer at abstain_below: not tested",
        [rec(u, "l1", 1, scores=LOW, action="decline")],
    )
    u = next(sel)
    vec(
        "wrong_label",
        "executed and confirmed, but the outcome is not the model's option: an error",
        [rec(u, "w1", 1, label="decline")],
    )
    u = next(sel)
    vec(
        "no_news_feed_complete",
        "no outcome by the horizon under a no-news rule, feed complete: no_news",
        [rec(u, "q1", 1, label=None)],
        attempt(no_news_rule={"label": "approve", "observable_options": ["approve"]}),
    )
    u = next(sel)
    vec(
        "no_news_feed_outage",
        "no outcome by the horizon, the feed's watermark short of it: missing_as_error",
        [rec(u, "q1", 1, label=None, feed_complete=False)],
        attempt(no_news_rule={"label": "approve", "observable_options": ["approve"]}),
    )
    u = next(sel)
    vec(
        "outcome_after_horizon",
        "an outcome after the horizon is ignored: missing_as_error without a no-news rule",
        [rec(u, "o1", 1, label_after=24 * 31)],
    )
    u = next(sel)
    vec(
        "decider_choice_label",
        "a label that is the decider's own choice: the attempt is refused",
        [rec(u, "d1", 1, basis="decider_choice")],
    )
    u = next(sel)
    vec(
        "draw_mismatch",
        "an answer whose exploration mark disagrees with the revealed draw: refused",
        [rec(u, "x1", 1), rec(next(unsel), "x2", 2)],
    )
    u = next(sel)
    vec(
        "open_across_enrollment_close",
        "a unit first decided before enrollment close, compliant after it within W: in the attempt, not an error",
        [
            rec(u, "e1", 24 * 60 - 2, "explore_refused", action=None, confirmed=None, label=None),
            rec(u, "e2", 24 * 60 + 3, first=False),
        ],
    )
    u = next(sel)
    vec(
        "first_decided_after_close",
        "a unit first decided after enrollment close is outside the attempt",
        [rec(u, "a1", 24 * 60 + 1)],
    )
    gt = attempt(
        basis="ground_truth",
        experiment_id=None,
        salt=None,
        salt_commitment=None,
        rate_bp=None,
        unit_source=None,
        resolution_window_hours=None,
        eligibility={},
    )
    vec(
        "ground_truth_record",
        "under ground_truth every automated record is its own tested unit",
        [
            rec("dec:bank-a:loan-intake:g1", "t1", 1, explore=None, basis="ground_truth"),
            rec("dec:bank-a:loan-intake:g2", "t2", 2, explore=None, basis="ground_truth", label="decline"),
        ],
        gt,
    )
    vec(
        "ground_truth_action_conditional",
        "an action_conditional label under ground_truth: refused",
        [rec("dec:bank-a:loan-intake:g3", "t3", 1, explore=None)],
        gt,
    )
    # the statistics review's rules (spec v1.6 §1.1), and the boundaries of each time rule (S1)
    more = iter(unit_ids(True, 40, "dec:bank-a:loan-intake:r"))
    u = next(more)
    vec(
        "outcome_at_decision_time",
        "an outcome received at the executing record's decided_at (not after it) is ignored: missing_as_error",
        [rec(u, "o1", 1, label_after=0)],
    )
    u = next(more)
    vec(
        "outcome_at_horizon",
        "an outcome received exactly at the horizon counts: observed",
        [rec(u, "o1", 1, label_after=24 * 30)],
    )
    u = next(more)
    vec(
        "confirmed_at_horizon",
        "an execution confirmation received exactly at the horizon counts: executed",
        [rec(u, "c1", 1, confirmed=24 * 30)],
    )
    u = next(more)
    vec(
        "recommit_at_window_edge",
        "a compliant re-commit exactly W after the first record is inside the window: not an error",
        [rec(u, "r1", 1, "explore_refused", action=None, confirmed=None, label=None), rec(u, "r2", 25, first=False)],
    )
    u = next(more)
    edge = attempt(cutoff=ts(1 + 24 + 24 * 30))
    vec(
        "mature_at_cutoff",
        "first time + W + horizon equal to the cutoff: mature; one second later is not",
        [rec(u, "m1", 1), rec(next(more), "m2", 1 + 1 / 3600)],
        edge,
    )
    u = next(more)
    vec(
        "provisional_outcome_ignored",
        "only a provisional outcome by the horizon: it never counts, missing_as_error",
        [rec(u, "p1", 1, label=None, outcomes=[outcome("approve", 30, settled=False)])],
    )
    u = next(more)
    vec(
        "correction_replaces_label",
        "a later settled outcome of the same source event replaces the earlier one: observed with the later label",
        [rec(u, "k1", 1, label=None, outcomes=[outcome("approve", 30), outcome("decline", 60)])],
    )
    u = next(more)
    vec(
        "contested_unadjudicated",
        "two sources' latest settled labels disagree and no adjudication came by the period: contested, "
        "missing_as_error",
        [rec(u, "k1", 1, label=None, outcomes=[outcome("approve", 30), outcome("decline", 40, source="bureau")])],
    )
    u = next(more)
    vec(
        "contested_adjudicated",
        "a contested unit adjudicated within the adjudication period: observed with the adjudicated label",
        [
            rec(
                u,
                "k1",
                1,
                label=None,
                outcomes=[outcome("approve", 30), outcome("decline", 40, source="bureau")],
                adjudication={"label": "approve", "at": ts(1 + 24 * 32)},
            )
        ],
        attempt(adjudication_days=5),
    )
    u = next(more)
    vec(
        "contested_adjudicated_late",
        "an adjudication after the horizon + adjudication period is ignored: missing_as_error",
        [
            rec(
                u,
                "k1",
                1,
                label=None,
                outcomes=[outcome("approve", 30), outcome("decline", 40, source="bureau")],
                adjudication={"label": "approve", "at": ts(1 + 24 * 36)},
            )
        ],
        attempt(adjudication_days=5),
    )
    u = next(more)
    vec(
        "no_news_unobservable_action",
        "no outcome under a no-news rule, but the executed action is not an observable option: missing_as_error",
        [rec(u, "q1", 1, label=None)],
        attempt(no_news_rule={"label": "approve", "observable_options": ["decline"]}),
    )
    gt_news = attempt(
        basis="ground_truth",
        experiment_id=None,
        salt=None,
        salt_commitment=None,
        rate_bp=None,
        unit_source=None,
        resolution_window_hours=None,
        eligibility={},
        no_news_rule={"label": "approve", "observable_options": ["approve"]},
    )
    vec(
        "ground_truth_no_news",
        "ground_truth, no outcome, the executed action observable, feed complete: no_news; an unobservable action: "
        "missing_as_error",
        [
            rec("dec:bank-a:loan-intake:gn1", "gn1", 1, explore=None, label=None),
            rec(
                "dec:bank-a:loan-intake:gn2", "gn2", 2, explore=None, label=None, action="decline", scores=[0.05, 0.95]
            ),
        ],
        {**gt_news, "automate_options": ["approve", "decline"]},
    )
    u = next(more)
    vec(
        "missing_amount_ineligible",
        "a case with no amount under max_amount is ineligible: not tested",
        [rec(u, "a1", 1, amount=None)],
    )
    u, dup = next(sel), next(unsel)
    case = "sha256:" + hashlib.sha256(b"one case, two decision ids").hexdigest()
    vec(
        "duplicate_case_collapses",
        "an unselected unit's case resubmitted under a new decision id that the draw would select: the duplicate "
        "collapses into the earliest unit, whose draw stands; not tested",
        [rec(dup, "d1", 1, explore=False, case_digest=case), rec(u, "d2", 2, case_digest=case)],
    )
    u, dup = next(more), next(unsel)
    vec(
        "duplicate_executes_other_action",
        "a selected unit refused; its case resubmitted under another decision id executes another action first: an "
        "error of the earliest unit",
        [
            rec(u, "d1", 1, "explore_refused", action=None, confirmed=None, label=None, case_digest=case),
            rec(dup, "d2", 2, explore=False, action="decline", case_digest=case),
            rec(u, "d3", 3, first=False, case_digest=case),
        ],
    )
    u = next(more)
    vec(
        "pre_known_in_ledger",
        "a tested unit in the exclusion ledger: a pre-known error, never dropped",
        [rec(u, "x1", 1)],
        attempt(excluded_units=[u]),
    )
    u = next(more)
    vec(
        "pre_known_record_before_seal",
        "a unit with a record before the pre-registration was sealed: the earlier record is not the attempt's, and "
        "the unit is a pre-known error",
        [
            rec(u, "y0", -30, "explore_refused", action=None, confirmed=None, label=None),
            rec(u, "y1", 1, first=False),
        ],
    )
    u = next(more)
    vec(
        "pre_known_outcome_before_seal",
        "an outcome received before the pre-registration was sealed: a pre-known error",
        [rec(u, "y1", 1, outcomes=[outcome("approve", -30), outcome("approve", 30)])],
    )
    u = next(more)
    vec(
        "erased_before_maturity",
        "a tested unit erased before it matured: an erased error",
        [rec(u, "e1", 1, erased_at=ts(24 * 10))],
    )
    u = next(more)
    vec(
        "erased_after_maturity",
        "a tested unit erased after it matured keeps its resolution",
        [rec(u, "e1", 1, erased_at=ts(24 * 40))],
    )
    u = next(more)
    vec(
        "erased_before_rescore",
        "a unit that must be re-scored whose case was erased: unclassifiable, an erased error",
        [rec(u, "e1", 1, "score_unavailable", action="decline", scores=None, case_retained=False, erased_at=ts(5))],
    )
    u = next(more)
    vec(
        "rescore_unbound",
        "a re-score not bound to the record's case: refused",
        [
            rec(
                u,
                "s1",
                1,
                "score_unavailable",
                action="decline",
                scores=None,
                rescore={"scores": GOOD, "case_digest": "sha256:" + "1" * 64, "release": RELEASE},
            )
        ],
    )
    u, v = next(more), next(more)
    vec(
        "unsealed_draws",
        "two answered selected draws with no sealed record: tested not_executed errors, one in its class, one "
        "unclassifiable (no score)",
        [],
        attempt(
            draw_records=[
                draw(rec(u, "w1", 1)),
                {**draw(rec(v, "w2", 2)), "scores": None},
            ]
        ),
    )
    vec(
        "unsealed_draw_not_selected",
        "a draw record whose unit the draw does not select: refused",
        [],
        attempt(draw_records=[draw(rec(next(unsel), "w3", 1))]),
    )
    u = next(more)
    vec(
        "compliant_unconfirmed_then_confirmed",
        "a compliant commit never confirmed, then a compliant re-commit within W confirmed: the second record "
        "executes the unit, not an error",
        [rec(u, "c1", 1, confirmed=None, label=None), rec(u, "c2", 3, first=False)],
    )
    u = next(more)
    vec(
        "adjudicated_label_basis",
        "a contested unit with a ground-truth source and an action-conditional one, adjudicated: observed, with the "
        "attempt's basis",
        [
            rec(
                u,
                "k1",
                1,
                label=None,
                outcomes=[outcome("approve", 30, basis="ground_truth"), outcome("decline", 40, source="bureau")],
                adjudication={"label": "approve", "at": ts(1 + 24 * 31)},
            )
        ],
        attempt(adjudication_days=5),
    )
    u = next(more)
    vec(
        "decided_while_paused",
        "a record decided while the domain was paused: refused",
        [rec(u, "z1", 5)],
        attempt(pauses=[{"start": ts(4), "end": ts(6)}]),
    )
    return out


def stop_vectors() -> dict[str, dict[str, Any]]:
    """Attempts counted to their stop (spec v1.6 §1.6): the day-134 scenario and the refusals at issuance."""
    out: dict[str, dict[str, Any]] = {}
    horizon = 120
    a = attempt(
        rate_bp=2000,
        label_horizon_days=horizon,
        min_weekly_cycles=1,
        cutoff=ts(24 * 135),
        enrollment_close=ts(24 * 134),
        limits={"unclassifiable": 3, "lost_draws": 2, "duplicates": 3, "pre_known": 3, "erased": 3},
    )
    sel = unit_ids(True, 420, "dec:bank-a:loan-intake:s")
    unsel = unit_ids(False, 300, "dec:bank-a:loan-intake:u")
    records: list[dict[str, Any]] = []
    # days 0 to 14: 16 selected units a day, no errors; one unselected record between each
    hour = 0.0
    si = ui = 0
    while hour < 24 * 14:
        records.append(rec(sel[si], f"s{si}", hour))
        records.append(rec(unsel[ui], f"u{ui}", hour + 1, explore=False, action="decline", label="decline"))
        si, ui, hour = si + 1, ui + 1, hour + 1.5
    # days 14 to 134: the tail, one selected unit a day, most of them errors
    day = 14.5
    while day < 134:
        records.append(rec(sel[si], f"s{si}", 24 * day, label="decline" if si % 4 else "approve"))
        si, day = si + 1, day + 1
    unsealed = unit_ids(True, 1, "dec:bank-a:loan-intake:w")[0]
    a["draw_records"] = [draw(r) for r in records if r["explore"]] + [
        draw(rec(unsealed, "w0", 10))  # answered in the automated region and never sealed: a tested error
    ]
    a["lost_draws"] = 1

    def vec(name: str, why: str, at: dict[str, Any], rs: list[dict[str, Any]]) -> None:
        try:
            expect: dict[str, Any] = sq.summary(sq.count(at, rs))
        except sq.Refused as e:
            expect = {"refused": e.code}
        out[name] = {"name": name, "rule": why, "attempt": at, "records": rs, "expect": expect}

    vec(
        "day_134",
        "a 120-day horizon: the stop is a mature prefix through about day 14; the 120-day tail with many "
        "errors is reported by count and status and does not change the certificate",
        a,
        records,
    )
    late = copy.deepcopy(a)
    late["cutoff"] = ts(24 * 125)
    vec(
        "not_mature_yet", "before any unit's horizon and window have passed no prefix is mature: no stop", late, records
    )
    lost = copy.deepcopy(a)
    lost["lost_draws"] = 3
    vec("too_many_lost_draws", "unreconciled lost draws above the pre-registered limit: refused", lost, records)
    dark = copy.deepcopy(records)
    for i in (2, 6):  # two selected units early on whose only records are gate_unavailable
        dark[i].update(status="gate_unavailable", explore=None, scores=None, action="decline")
    dark_a = copy.deepcopy(a)
    unseen = {dark[i]["decision_id"] for i in (2, 6)}  # the decision service never answered these draws
    # only the unclassifiable units: no lost or unsealed draws in these two vectors
    dark_a["draw_records"] = [d for d in a["draw_records"] if d["unit"] not in unseen and d["unit"] != unsealed]
    dark_a["lost_draws"] = 0
    vec("unclassifiable_within_limit", "two unclassifiable units within the limit: errors in every class", dark_a, dark)
    strict = copy.deepcopy(a)
    strict["limits"] = {**a["limits"], "unclassifiable": 1}
    strict["draw_records"] = dark_a["draw_records"]
    strict["lost_draws"] = 0
    vec("too_many_unclassifiable", "unclassifiable units above the pre-registered limit: refused", strict, dark)
    # two segment classes (K = 2): an unclassifiable unit counts in both, so the results' n sum to tested + 1
    seg = attempt(
        label_horizon_days=horizon,
        cutoff=ts(24 * 135),
        enrollment_close=ts(24 * 134),
        classes={"by": "segment", "field": "segment", "values": ["east", "west"]},
    )
    seg_sel = unit_ids(True, 340, "dec:bank-a:loan-intake:k")
    seg_records = []
    for i, d in enumerate(seg_sel[:336]):  # one selected unit an hour for 14 days, east and west in turn
        seg_records.append(rec(d, f"k{i}", float(i), segment="east" if i % 2 else "west"))
    seg_records.append(rec(seg_sel[336], "k-late", 24 * 30, segment="east"))  # in the tail
    seg_records[3].update(status="gate_unavailable", explore=None, scores=None, action="decline")
    seg["draw_records"] = [draw(r) for r in seg_records if r["status"] != "gate_unavailable"]
    vec(
        "segment_classes_with_unclassifiable",
        "two segment classes: the unclassifiable unit is an error in each, so the results' n sum to tested + (K - 1)",
        seg,
        seg_records,
    )
    # the tail monitor (spec v1.6 §1.3, §1.6): issued later, the 120-day tail has matured
    matured = copy.deepcopy(a)
    matured["cutoff"] = ts(24 * 300)
    vec(
        "tail_monitor_tripped",
        "the day-134 attempt issued once its tail matured: three in four tail units are errors, the tail monitor "
        "trips and issuance is refused",
        matured,
        records,
    )
    quiet = copy.deepcopy(records)
    for r in quiet:
        if r["outcomes"] and r["outcomes"][0]["label"] == "decline" and r["explore"]:
            r["outcomes"][0]["label"] = "approve"
    quiet[-1]["outcomes"][0]["label"] = "decline"  # one tail error
    vec(
        "tail_monitor_quiet",
        "the same attempt with one tail error: the monitor does not trip, the tail's resolved units are stated",
        matured,
        quiet,
    )
    capped = copy.deepcopy(a)
    capped["max_window_days"] = 6
    vec("max_window_exceeded", "no crossing within the maximum window: the attempt closes unissued", capped, records)
    paused = copy.deepcopy(a)
    paused["pauses"] = [{"start": ts(73.1), "end": ts(73.4)}, {"start": ts(-5), "end": ts(-4)}]  # between records
    vec(
        "pause_within_budget",
        "a pause inside the window is counted and its seconds stated; one before the window is not",
        paused,
        records,
    )
    over = copy.deepcopy(paused)
    over["pause_budget"] = {"count": 2, "seconds": 1079}
    vec("pause_budget_exceeded", "paused seconds above the budget: refused", over, records)
    fid = copy.deepcopy(a)
    fid["fidelity_sample"] = 2
    fid["fidelity"] = [
        {"record": records[0]["record"], "scores": GOOD},
        {"record": records[2]["record"], "scores": GOOD},
    ]
    vec("fidelity_checked", "a recompute release with its fidelity sample bit-identical", fid, records)
    bad_fid = copy.deepcopy(fid)
    bad_fid["fidelity"][1] = {"record": records[2]["record"], "scores": [0.97, 0.030000000000000002]}
    vec("fidelity_mismatch", "a fidelity re-score one bit off the sealed score: refused", bad_fid, records)
    dups = copy.deepcopy(records)
    shared = dups[0]["case_digest"]
    for i in (4, 8, 12, 16):  # four later units resubmit the first unit's case
        dups[i]["case_digest"] = shared
    vec("too_many_duplicates", "duplicate units above the pre-registered limit: refused", a, dups)
    known = copy.deepcopy(a)
    known["lost_draws"] = 0  # only the pre-known errors, so the attempt still crosses
    known["draw_records"] = [d for d in a["draw_records"] if d["unit"] != unsealed]
    known["limits"] = {**a["limits"], "pre_known": 1}
    known["excluded_units"] = [records[i]["decision_id"] for i in (0, 2)]
    vec("too_many_pre_known", "tested pre-known units above the pre-registered limit: refused", known, records)
    rescored = copy.deepcopy(records)
    rescored[2].update(status="score_unavailable", scores=None, action="decline", label=None)
    rescored[2]["rescore"] = {"scores": LOW, "case_digest": rescored[2]["case_digest"], "release": RELEASE}
    rescored[2]["outcomes"] = []
    vec(
        "rescored_untested_counted",
        "a selected unit re-scored out of the automated region is untested by rule and counted",
        a,
        rescored,
    )
    # the stop at the seven-day span, derived by hand: one zero-error selected unit an hour crosses at alpha 0.05,
    # delta 0.05 after 90 units (format choice V16-3), long before the window spans seven days; so the stop is the unit at
    # exactly 168 hours, the first whose span is at least seven days
    span = attempt(cutoff=ts(24 * 60), enrollment_close=ts(24 * 30))
    hourly = [rec(d, f"h{i}", float(i)) for i, d in enumerate(unit_ids(True, 200, "dec:bank-a:loan-intake:h"))]
    span["draw_records"] = [draw(r) for r in hourly]
    vec("stop_at_seven_day_span", "the stop is the unit at exactly seven days (hand-derived)", span, hourly)
    gap = copy.deepcopy(hourly)
    other = unit_ids(False, 1, "dec:bank-a:loan-intake:hu")[0]
    gap[168] = rec(other, "h168u", 168.0, explore=False, action="decline", label="decline")
    gap_a = copy.deepcopy(span)
    gap_a["draw_records"] = [draw(r) for r in gap if r["explore"]]
    vec(
        "stop_after_span_at_untested_unit",
        "the unit at exactly seven days is not tested, so the stop is the next tested unit, at 169 hours "
        "(hand-derived)",
        gap_a,
        gap,
    )
    return out


def draws_vector() -> dict[str, Any]:
    golden = []
    for u, want in GOLDEN_UNITS.items():
        got = explore_bucket(GOLDEN_SALT, GOLDEN_EXPERIMENT, u)
        assert got == want, f"explore_bucket left the bp2 golden at {u!r}"
        golden.append({"unit": u, "bucket": got})
    salts = [SALT, "00" * 32, "ff" * 32, GOLDEN_SALT]
    units = ["dec:bank-a:loan-intake:000001", hashlib.sha256(b"bank-a:payment:PAY-1").hexdigest(), "é-unit", "a"]
    return {
        "commit_prefix": "seam.gate.explore.v1\n",
        "bucket_msg_prefix": "bp2\n",
        "buckets": 10000,
        "commitments": [{"salt": s, "salt_commitment": salt_commitment(s)} for s in salts],
        "draws": [
            {"salt": s, "experiment_id": e, "unit": u, "bucket": explore_bucket(s, e, u)}
            for s in salts[:2]
            for e in (EXPERIMENT, GOLDEN_EXPERIMENT)
            for u in units
        ],
        "golden": {"salt": GOLDEN_SALT, "experiment_id": GOLDEN_EXPERIMENT, "units": golden},
        "selection": selection_vector(),
        "unit_digests": unit_digest_vector(),
    }


# A rate whose binary64 product exploration_rate * 10000 exceeds its basis points (spec v1.6 §1.7): r = 51.
BOUNDARY_RATE_BP = 51


def selection_vector() -> dict[str, Any]:
    """The draw's comparison at a rate where the floating-point product misleads: a unit with bucket = r is out of the
    slice and one with bucket = r - 1 is in, compared as integers (spec v1.6 §1.7)."""
    r = BOUNDARY_RATE_BP
    rate = r / 10000
    assert rate * 10000 > r, "the boundary rate must be one whose binary64 product exceeds r"
    cases = []
    for want in (r - 1, r):
        unit = next(
            u for u in (f"boundary-{i}" for i in itertools.count()) if explore_bucket(SALT, EXPERIMENT, u) == want
        )
        cases.append({"unit": unit, "bucket": want, "selected": want < r})
    return {"salt": SALT, "experiment_id": EXPERIMENT, "exploration_rate": rate, "rate_bp": r, "cases": cases}


def unit_digest_vector() -> dict[str, Any]:
    """The business-event unit digest (spec v1.6 §1.1) under the TEST tenant unit key, and each digest's bucket."""
    events = ["PAY-1", "loan/2026/000417", "évènement-1"]
    return {
        "key": UNIT_KEY.hex(),
        "tenant": TENANT,
        "message_prefix": "decision-cert.unit.v1\n",
        "salt": SALT,
        "experiment_id": EXPERIMENT,
        "cases": [
            {
                "business_event_id": e,
                "unit_digest": (d := unit_digest(e)),
                "bucket": explore_bucket(SALT, EXPERIMENT, d),
            }
            for e in events
        ],
    }


def files() -> dict[Path, str]:
    def dump(v: Any) -> str:
        return json.dumps(v, indent=1, ensure_ascii=False) + "\n"

    out = {ROOT / "explore_draws.json": dump(draws_vector())}
    for name, v in units_vectors().items():
        out[ROOT / "units" / f"{name}.json"] = dump(v)
    for name, v in stop_vectors().items():
        out[ROOT / "stop" / f"{name}.json"] = dump(v)
    lines = [f"{hashlib.sha256(t.encode()).hexdigest()}  {p.relative_to(ROOT).as_posix()}" for p, t in out.items()]
    out[ROOT / "COUNTING.sha256"] = "\n".join(sorted(lines, key=lambda x: x.split("  ")[1])) + "\n"
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare with the committed files instead of writing")
    args = ap.parse_args(argv)
    want = files()
    if args.check:
        have = {p for p in ROOT.rglob("*") if p.is_file()}
        stale = [p for p, t in want.items() if not p.exists() or p.read_text(encoding="utf-8") != t]
        extra = sorted(have - set(want))
        for p in stale + extra:
            print(f"stale: {p.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale or extra else 0
    for p in ROOT.rglob("*.json"):
        if p not in want:
            p.unlink()
    for p, t in want.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t, encoding="utf-8")
    print(f"wrote {len(want)} files under {ROOT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
