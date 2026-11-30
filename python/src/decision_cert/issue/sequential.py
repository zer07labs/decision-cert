"""The reference counter of spec v1.6 §1.1 and §1.6: from an attempt's sealed records to its tested units, their
resolution, the per-class counts at the stop, the tail and the reconciliation, or the reason the attempt is refused.

The counter consumes supplied predictions and outcomes, as the issuer does; it calls no service. It is the source of
the counting vectors (`fixtures/v1.6-counting/`), which an issuer elsewhere must reproduce. The rules marked (review)
in the spec are drafts pending the independent statistics review; this module follows the draft.

An attempt is a mapping (all times `YYYY-MM-DDTHH:MM:SSZ`):

    basis              "exploration" | "ground_truth"
    experiment_id, salt, rate_bp, unit_source        (exploration only; §1.7)
    resolution_window_hours                          (exploration only)
    label_horizon_days, no_news_label (or null), model_verification ("recompute" | "receipt")
    options, automate_options, abstain_below, classes {by, field, values}
    eligibility        {name: parameter}; known: max_amount (a case's `amount` at most the parameter)
    limits             {unclassifiable, lost_draws}
    alpha, delta, min_weekly_cycles
    cutoff             outcomes are read up to this time
    enrollment_close   the decisions revision without the exploration block took effect
    draws              the units of the selected draws the decision service answered (its draw records)
    lost_draws         unreconciled lost draws after the gap reconciliation

A record is a mapping:

    record             record reference; decision_id; decided_at
    unit_digest        lowercase hex digest of the business event id (business_event_id units), or null
    unit_ref           the decision id of the unit's first record (decision_id units, later records), or null
    status             one of STATUSES (spec v1.6 §1.1)
    explore            whether its answer marked the draw selected (null: no answer)
    action             the action committed and executed: an option, another action's name, or null (none)
    scores             the probabilities over `options` in its answer, or null (no score, or no answer)
    rescore            the probabilities the decision service's re-score supplied, or null
    case_retained      whether the case was retained for re-scoring (default true)
    release_runnable   whether the pre-registered release can still be run (default true)
    confirmed_at       when an execution confirmation arrived, or null
    outcome            {label, at, basis} or null; basis "ground_truth" | "action_conditional" | "decider_choice"
    feed_complete      whether the outcome feed's completeness watermark covers its horizon (default true)
    case_digest        the case's digest; every record of a unit has its first record's
    amount, segment    the case's fields the eligibility rules and segment classes read (or absent)

A prediction is the identity map over `scores`: confidence = the largest probability, top option = the first option
with it.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import rfc8785

from .._sequential import crossed, explore_bucket
from .._verify import STATUSES

ERROR_RESOLUTIONS = ("missing_as_error", "not_executed")


class Refused(ValueError):
    """The attempt cannot be issued: `code` names the rule (a counting vector's `refused`)."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


def _t(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)


def _predict(scores: Sequence[float], options: Sequence[str]) -> tuple[float, str]:
    best = max(scores)
    return best, options[list(scores).index(best)]


@dataclass
class Unit:
    """One unit (spec v1.6 §1.1) and how it was counted."""

    key: str
    records: list[Mapping[str, Any]]
    selected: bool = False
    tested: bool = False
    unclassifiable: bool = False
    rescored: bool = False
    cls: str | None = None
    top: str | None = None
    scores: Sequence[float] | None = None
    eligible: bool = True
    automated: bool = False
    executing: Mapping[str, Any] | None = None
    resolution: str | None = None
    label: str | None = None
    label_basis: str | None = None
    error: bool = False
    mature: bool = False

    @property
    def first(self) -> Mapping[str, Any]:
        return self.records[0]

    @property
    def order(self) -> tuple[str, str]:
        return (self.first["decided_at"], self.key)


@dataclass
class Count:
    """The counter's output: the units, and the counts the certificate states (spec v1.6 §2)."""

    units: list[Unit]
    stop: Unit | None
    decided: list[Mapping[str, Any]]
    tail: list[Unit]
    tail_records: int
    post_close: int
    results: list[dict[str, Any]]
    labels: dict[str, dict[str, int]]
    draws: dict[str, int]
    unclassifiable: int
    window: dict[str, str] | None
    record_range: dict[str, Any] | None
    data_hash: str | None
    notes: list[str] = field(default_factory=list)


def unit_key(attempt: Mapping[str, Any], r: Mapping[str, Any]) -> str:
    """The unit a record belongs to (spec v1.6 §1.1): under exploration, the unit digest or the first record's
    decision id; under ground_truth, the record itself."""
    if attempt["basis"] != "exploration":
        return str(r["record"])
    if attempt["unit_source"] == "business_event_id":
        if not r.get("unit_digest"):
            raise Refused("unit_missing", f"{r['record']} has no unit digest under business_event_id units")
        return str(r["unit_digest"])
    return str(r.get("unit_ref") or r["decision_id"])


def _class_of(attempt: Mapping[str, Any], top: str, r: Mapping[str, Any]) -> str | None:
    cl = attempt["classes"]
    if cl["by"] == "none":
        return None
    if cl["by"] == "option":
        return top
    return r.get(cl["field"])


def _listed(attempt: Mapping[str, Any], cls: str | None) -> bool:
    cl = attempt["classes"]
    return cl["by"] == "none" or cls in cl["values"]


def _eligible(attempt: Mapping[str, Any], r: Mapping[str, Any]) -> bool:
    for name, param in (attempt.get("eligibility") or {}).items():
        if name == "max_amount":
            if r.get("amount") is None or r["amount"] > param:
                return False
        else:
            raise Refused("eligibility_unknown", f"eligibility rule {name!r} is not one the counter knows")
    return True


def _classify(attempt: Mapping[str, Any], u: Unit, counted: bool) -> None:
    """Fix the unit's scores, top option, class and whether it is automated, from its first answer, or its re-score,
    or mark it unclassifiable (spec v1.6 §1.1). Only a `counted` unit (selected, or any unit under ground_truth) is
    re-scored or can be unclassifiable; another unit with no score is simply not automated."""
    answered = [r for r in u.records if r["status"] != "gate_unavailable"]
    scored = [r for r in answered if r.get("scores") is not None]
    if scored:
        u.scores = scored[0]["scores"]
    elif not counted:
        u.eligible = _eligible(attempt, u.first)
        return
    elif not answered or not all(r.get("release_runnable", True) for r in answered):
        u.unclassifiable = True  # the decision service never saw the case, or its release cannot be run
    elif attempt["model_verification"] == "receipt":
        u.unclassifiable = True  # a re-score under a receipt release is not the score the model would have given
    elif not answered[0].get("case_retained", True):
        raise Refused("case_not_retained", f"unit {u.key} has no score and its case was not retained")
    elif answered[0].get("rescore") is None:
        raise Refused("rescore_missing", f"unit {u.key} must be re-scored and no re-score was supplied")
    else:
        u.scores, u.rescored = answered[0]["rescore"], True
    u.eligible = _eligible(attempt, u.first)
    if u.unclassifiable:
        return
    assert u.scores is not None
    conf, u.top = _predict(u.scores, attempt["options"])
    u.cls = _class_of(attempt, u.top, u.first)
    u.automated = (
        u.eligible
        and conf >= attempt["abstain_below"]
        and u.top in attempt["automate_options"]
        and _listed(attempt, u.cls)
    )


def _resolve(attempt: Mapping[str, Any], u: Unit) -> None:
    """Resolve a tested unit at its horizon (spec v1.6 §1.1)."""
    exploring = attempt["basis"] == "exploration"
    horizon = dt.timedelta(days=attempt["label_horizon_days"])
    if exploring:
        window_end = _t(u.first["decided_at"]) + dt.timedelta(hours=attempt["resolution_window_hours"])
        for r in u.records:
            if _t(r["decided_at"]) > window_end or r.get("action") is None:
                continue
            model_option = (
                not u.unclassifiable and r["status"] == "answered" and r.get("explore") and r["action"] == u.top
            )
            if model_option:
                confirmed = r.get("confirmed_at")
                if confirmed is not None and _t(confirmed) <= _t(r["decided_at"]) + horizon:
                    u.executing = r
            break  # the first record that executed an action decides; a later record cannot cure another action
        if u.executing is None:
            u.resolution, u.label_basis, u.error = "not_executed", "action_conditional", True
            return
        on = u.executing
    else:
        on = u.first
    at = _t(on["decided_at"]) + horizon
    out = on.get("outcome")
    if out is not None and _t(out["at"]) <= at:
        if out["label"] not in attempt["options"]:
            raise Refused("label_not_an_option", f"unit {u.key} has the label {out['label']!r}")
        if out["basis"] == "decider_choice":
            raise Refused("decider_choice_label", f"unit {u.key} has a label that is the decider's own choice")
        if not exploring and out["basis"] != "ground_truth":
            raise Refused("label_basis", f"unit {u.key} has an {out['basis']} label under ground_truth")
        u.resolution, u.label, u.label_basis = "observed", out["label"], out["basis"]
    elif attempt.get("no_news_label") is not None and on.get("feed_complete", True):
        u.resolution, u.label = "no_news", attempt["no_news_label"]
        u.label_basis = "action_conditional" if exploring else "ground_truth"
    else:
        u.resolution = "missing_as_error"
        u.label_basis = "action_conditional" if exploring else "ground_truth"
    u.error = u.unclassifiable or u.resolution in ERROR_RESOLUTIONS or u.label != u.top


def _status_count(units: Sequence[Unit]) -> dict[str, int]:
    out = dict.fromkeys(STATUSES, 0)
    for u in units:
        out[u.first["status"]] += 1
    return out


def resolve(attempt: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> tuple[list[Unit], int]:
    """Group an attempt's records into units, draw, class, test and resolve each one (spec v1.6 §1.1), in unit
    order; and the number of records first decided after enrollment close. Raises `Refused`."""
    exploring = attempt["basis"] == "exploration"
    close = _t(attempt["enrollment_close"])
    cutoff = _t(attempt["cutoff"])
    for r in records:
        if r["status"] not in STATUSES:
            raise Refused("status_unknown", f"{r['record']} has status {r['status']!r}")
        if not exploring and r["status"] in ("explore_refused", "explore_prepared"):
            raise Refused("explore_status_under_ground_truth", f"{r['record']} is {r['status']}")
    ordered = sorted(records, key=lambda r: (r["decided_at"], r["record"]))
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for r in ordered:
        groups.setdefault(unit_key(attempt, r), []).append(r)
    units: list[Unit] = []
    post_close = 0
    for key, rs in groups.items():
        if _t(rs[0]["decided_at"]) > close:
            post_close += len(rs)  # a unit first decided after enrollment close is outside the attempt
            continue
        if attempt["basis"] == "exploration" and attempt["unit_source"] == "decision_id":
            if rs[0].get("unit_ref"):
                raise Refused("unit_ref_without_first", f"unit {key} has no first record in the attempt")
        if any(r.get("case_digest") != rs[0].get("case_digest") for r in rs):
            raise Refused("unit_case_mismatch", f"unit {key} has records of different cases")
        units.append(Unit(key, rs))
    units.sort(key=lambda u: u.order)
    horizon = dt.timedelta(days=attempt["label_horizon_days"])
    wait = horizon + dt.timedelta(hours=attempt.get("resolution_window_hours") or 0)
    for u in units:
        if exploring:
            u.selected = explore_bucket(attempt["salt"], attempt["experiment_id"], u.key) < attempt["rate_bp"]
            for r in u.records:
                if r.get("explore") is not None and bool(r["explore"]) != u.selected:
                    raise Refused("draw_mismatch", f"{r['record']}'s answer disagrees with the revealed draw")
        _classify(attempt, u, u.selected or not exploring)
        u.tested = (u.selected or not exploring) and u.eligible and (u.automated or u.unclassifiable)
        u.mature = _t(u.first["decided_at"]) + wait <= cutoff
        if u.tested:
            _resolve(attempt, u)
    return units, post_close


def count(attempt: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> Count:
    """Count an attempt (spec v1.6 §1.1, §1.6): its units, the stop, the per-class counts, the tail and the
    reconciliation. Raises `Refused` when the attempt cannot be issued."""
    exploring = attempt["basis"] == "exploration"
    close = _t(attempt["enrollment_close"])
    units, post_close = resolve(attempt, records)
    # the stop: the first mature tested unit at which every class has crossed, once the window spans the cycles
    values: list[str | None] = list(attempt["classes"]["values"]) if attempt["classes"]["by"] != "none" else [None]
    k = len(values)
    delta_c = attempt["delta"] / float(k)
    start = _t(units[0].first["decided_at"]) if units else None
    tally = {v: [0, 0] for v in values}
    stop: Unit | None = None
    for u in units:
        if not u.tested or not u.mature:
            continue
        for v in values if u.unclassifiable else [u.cls]:
            tally[v][0] += 1
            tally[v][1] += int(u.error)
        spans = start is not None and _t(u.first["decided_at"]) - start >= dt.timedelta(
            days=7 * attempt["min_weekly_cycles"]
        )
        if spans and all(crossed(n, e, attempt["alpha"], delta_c) for n, e in tally.values()):
            stop = u
            break
    if stop is None:
        raise Refused("not_crossed", "no mature prefix of the tested units crosses in every class")
    inside = [u for u in units if u.order <= stop.order]
    tail = [u for u in units if u.order > stop.order]
    tested = [u for u in inside if u.tested]
    unclass = [u for u in tested if u.unclassifiable]
    if len(unclass) > attempt["limits"]["unclassifiable"]:
        raise Refused("too_many_unclassifiable", f"{len(unclass)} unclassifiable units")
    if attempt.get("lost_draws", 0) > attempt["limits"]["lost_draws"]:
        raise Refused("too_many_lost_draws", f"{attempt['lost_draws']} unreconciled lost draws")
    results = []
    for v in values:
        mine = [u for u in tested if u.unclassifiable or u.cls == v]
        results.append(
            {
                "value": v,
                "n": len(mine),
                "errors": sum(u.error for u in mine),
                "delta": delta_c,
                "status": _status_count(mine),
                "rescored": sum(u.rescored for u in mine),
            }
        )
    lb = {"ground_truth": 0, "action_conditional": 0, "decider_choice": 0}
    lr = {"observed": 0, "no_news": 0, "missing_as_error": 0, "not_executed": 0}
    for u in tested:
        assert u.label_basis is not None and u.resolution is not None
        lb[u.label_basis] += 1
        lr[u.resolution] += 1
    sealed_units = {u.key for u in units}
    answered = list(attempt.get("draws") or []) if exploring else []
    sealed = sum(1 for d in answered if d in sealed_units)
    draws = {
        "answered": len(answered),
        "sealed": sealed,
        "unsealed": len(answered) - sealed,
        "lost": int(attempt.get("lost_draws", 0)),
    }
    decided = sorted((r for u in inside for r in u.records), key=lambda r: r["record"])
    tail_records = sum(1 for u in tail for r in u.records if _t(r["decided_at"]) <= close)
    window = {"start": inside[0].first["decided_at"], "end": stop.first["decided_at"]}
    first = min(decided, key=lambda r: (r["decided_at"], r["record"]))
    record_range = {
        "first": first["record"],
        "last": stop.first["record"],
        "decided": len(decided),
        "tested": len(tested),
    }
    return Count(
        units=units,
        stop=stop,
        decided=decided,
        tail=tail,
        tail_records=tail_records,
        post_close=post_close,
        results=results,
        labels={"basis": lb, "resolution": lr},
        draws=draws,
        unclassifiable=len(unclass),
        window=window,
        record_range=record_range,
        data_hash=data_hash(attempt, inside),
    )


def data_hash(attempt: Mapping[str, Any], units: Sequence[Unit]) -> str:
    """`sha256:` of the JCS bytes of the decided records' rows (spec v1.6 §2.1)."""
    exploring = attempt["basis"] == "exploration"
    options = list(attempt["options"])
    rows = []
    for u in units:
        for r in u.records:
            carries = u.tested and r is u.first
            scores = u.scores if (r is u.first and u.rescored) else r.get("scores")
            label_index = options.index(u.label) if carries and u.label is not None else None
            rows.append(
                [
                    r["record"],
                    list(scores) if scores is not None else None,
                    r["decided_at"],
                    u.cls if not u.unclassifiable else None,
                    carries,
                    u.selected,
                    label_index,
                    u.label_basis if carries else None,
                    u.resolution if carries else None,
                    r["status"],
                    u.rescored and r is u.first,
                    u.key if exploring else None,
                ]
            )
    rows.sort(key=lambda row: row[0].encode())
    return "sha256:" + hashlib.sha256(rfc8785.dumps(rows)).hexdigest()


def unit_summary(units: Sequence[Unit], tail: Sequence[Unit] = ()) -> list[dict[str, Any]]:
    """Each unit as a counting vector states it."""
    return [
        {
            "unit": u.key,
            "first": u.first["record"],
            "selected": u.selected,
            "tested": u.tested,
            "class": u.cls,
            "unclassifiable": u.unclassifiable,
            "rescored": u.rescored,
            "resolution": u.resolution,
            "error": u.error if u.tested else None,
            "executing": u.executing["record"] if u.executing is not None else None,
            "in_tail": u in tail,
        }
        for u in units
    ]


def summary(c: Count) -> dict[str, Any]:
    """The counts a counting vector expects: per unit, per class, the labels, the reconciliation and the range."""
    return {
        "units": unit_summary(c.units, c.tail),
        "results": c.results,
        "labels": c.labels,
        "reconciliation": {
            "draws": c.draws,
            "unclassifiable": c.unclassifiable,
            "tail": {
                "decided": c.tail_records,
                "selected": sum(u.selected for u in c.tail),
                "status": _status_count([u for u in c.tail if u.selected]),
            },
        },
        "post_close": c.post_close,
        "window": c.window,
        "record_range": c.record_range,
        "data_hash": c.data_hash,
    }
