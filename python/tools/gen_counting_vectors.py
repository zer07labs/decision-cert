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
        "label_horizon_days": 30,
        "no_news_label": None,
        "model_verification": "recompute",
        "options": OPTIONS,
        "automate_options": ["approve"],
        "abstain_below": 0.9,
        "classes": {"by": "none", "field": None, "values": []},
        "eligibility": {"max_amount": 5000},
        "limits": {"unclassifiable": 3, "lost_draws": 0},
        "alpha": 0.05,
        "delta": 0.05,
        "min_weekly_cycles": 1,
        "cutoff": ts(24 * 400),
        "enrollment_close": ts(24 * 60),
        "draws": [],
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
        "outcome": {"label": label, "at": ts(hours + label_after), "basis": basis} if label is not None else None,
        "case_digest": "sha256:" + hashlib.sha256(unit.encode()).hexdigest(),
        "amount": 1200,
    }
    r.update(extra)
    return r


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
    be = hashlib.sha256(b"bank-a:payment:PAY-77410").hexdigest()
    be_units = attempt(unit_source="business_event_id")
    be_case = "sha256:" + hashlib.sha256(b"PAY-77410 case").hexdigest()
    while explore_bucket(SALT, EXPERIMENT, be) >= 2000:
        be = hashlib.sha256(be.encode()).hexdigest()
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
        attempt(no_news_label="approve"),
    )
    u = next(sel)
    vec(
        "no_news_feed_outage",
        "no outcome by the horizon, the feed's watermark short of it: missing_as_error",
        [rec(u, "q1", 1, label=None, feed_complete=False)],
        attempt(no_news_label="approve"),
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
        limits={"unclassifiable": 3, "lost_draws": 2},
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
    a["draws"] = [r["decision_id"] for r in records if r["explore"]] + ["dec:bank-a:loan-intake:unsealed-1"]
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
    dark_a["draws"] = [d for d in a["draws"] if d not in unseen]
    vec("unclassifiable_within_limit", "two unclassifiable units within the limit: errors in every class", dark_a, dark)
    strict = copy.deepcopy(a)
    strict["limits"] = {"unclassifiable": 1, "lost_draws": 2}
    strict["draws"] = dark_a["draws"]
    vec("too_many_unclassifiable", "unclassifiable units above the pre-registered limit: refused", strict, dark)
    # two segment classes (K = 2): an unclassifiable unit counts in both, so the results' n sum to tested + 1
    seg = attempt(
        label_horizon_days=horizon,
        cutoff=ts(24 * 135),
        enrollment_close=ts(24 * 134),
        limits={"unclassifiable": 3, "lost_draws": 0},
        classes={"by": "segment", "field": "segment", "values": ["east", "west"]},
    )
    seg_sel = unit_ids(True, 340, "dec:bank-a:loan-intake:k")
    seg_records = []
    for i, d in enumerate(seg_sel[:336]):  # one selected unit an hour for 14 days, east and west in turn
        seg_records.append(rec(d, f"k{i}", float(i), segment="east" if i % 2 else "west"))
    seg_records.append(rec(seg_sel[336], "k-late", 24 * 30, segment="east"))  # in the tail
    seg_records[3].update(status="gate_unavailable", explore=None, scores=None, action="decline")
    seg["draws"] = [r["decision_id"] for r in seg_records if r["status"] != "gate_unavailable"]
    vec(
        "segment_classes_with_unclassifiable",
        "two segment classes: the unclassifiable unit is an error in each, so the results' n sum to tested + (K - 1)",
        seg,
        seg_records,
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
