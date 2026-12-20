"""The reference counter of spec v1.6 §1.1 and §1.6: from an attempt's sealed records to its tested units, their
resolution, the per-class counts at the stop, the tail and the reconciliation, or the reason the attempt is refused.

The counter consumes supplied predictions and outcomes, as the issuer does; it calls no service. It is the source of
the counting vectors (`fixtures/v1.6-counting/`), which an issuer elsewhere must reproduce. A second implementation
written from the spec text alone (`python/tests/independent_counter.py`) reproduces every vector.

An attempt is a mapping (all times `YYYY-MM-DDTHH:MM:SSZ`):

    basis              "exploration" | "ground_truth"
    experiment_id, salt, rate_bp, unit_source        (exploration only; §1.7)
    resolution_window_hours                          (exploration only)
    sealed_at          when the pre-registration was sealed
    label_horizon_days, adjudication_days
    no_news_rule       {label, observable_options} or null
    model_verification "recompute" | "receipt"; release: the pre-registered release digest a re-score is bound to
    options, automate_options, abstain_below, classes {by, field, values}
    eligibility        {name: parameter}; known: max_amount (a case's `amount` at most the parameter)
    limits             {unclassifiable, lost_draws, duplicates, pre_known, erased}
    alpha, delta, min_weekly_cycles, max_window_days, tail_level
    pause_budget       {count, seconds}; pauses: [{start, end}] the paused intervals
    fidelity_sample    the scored records re-scored for the fidelity check; fidelity: [{record, scores}] the re-scores
    excluded_units     the exclusion ledger: unit keys (or, under ground_truth, decision ids) known before the attempt
    unit_key_id        the key id of the tenant's unit key (business_event_id units only; §1.1), else null
    ledger_key_id      the key id the ledger's business-event units are keyed under (business_event_id units only)
    cutoff             outcomes are read up to this time
    enrollment_close   the decisions revision without the exploration block took effect
    draw_records       the decision service's records of the selected draws it answered: [{unit, at, scores,
                       case_digest, amount, segment...}]
    lost_draws         unreconciled lost draws after the gap reconciliation

A record is a mapping:

    record             record reference; decision_id; decided_at
    unit_digest        lowercase hex digest of the business event id (business_event_id units), or null
    unit_ref           the decision id of the unit's first record (decision_id units, later records), or null
    status             one of STATUSES (spec v1.6 §1.1)
    explore            whether its answer marked the draw selected (null: no answer)
    action             the action committed and executed: an option, another action's name, or null (none)
    scores             the probabilities over `options` in its answer, or null (no score, or no answer)
    rescore            {scores, case_digest, release}: the decision service's bound re-score, or null
    case_retained      whether the case was retained for re-scoring (default true)
    release_runnable   whether the pre-registered release can still be run (default true)
    confirmed_at       when an execution confirmation was received, or null
    outcomes           [{label, at, source, settled, basis}]: `at` the receipt time; basis "ground_truth" |
                       "action_conditional" | "decider_choice"; `source` the source event (the reporter's id for the
                       observation, spec v1.6 §1.1), not the reporter: a later one under the same id is a correction
    adjudication       {label, at} for a contested unit, or null
    feed_complete      whether the outcome feed's completeness watermark covers its horizon (default true)
    erased_at          when the record's case was erased (a data subject's erasure), or null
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

from .._sequential import crossed, explore_bucket, tail_trips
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
    """One unit (spec v1.6 §1.1) and how it was counted. `own` are its own records; `records` adds those of the
    duplicates collapsed into it. An unsealed draw has no own record and carries its `draw` record."""

    key: str
    own: list[Mapping[str, Any]]
    draw: Mapping[str, Any] | None = None
    records: list[Mapping[str, Any]] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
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
    contested: bool = False
    adjudicated: bool = False
    pre_known: bool = False
    erased: bool = False
    error: bool = False
    mature: bool = False

    def __post_init__(self) -> None:
        if not self.records:
            self.records = list(self.own)

    @property
    def first(self) -> Mapping[str, Any] | None:
        return self.own[0] if self.own else None

    @property
    def case(self) -> Mapping[str, Any]:
        """Where the unit's case fields are read: its first record, or its draw record."""
        if self.own:
            return self.own[0]
        assert self.draw is not None
        return self.draw

    @property
    def time(self) -> str:
        """The unit's first time (spec v1.6 §1.1)."""
        return str(self.own[0]["decided_at"] if self.own else self.case["at"])

    @property
    def order(self) -> tuple[str, str]:
        return (self.time, self.key)


@dataclass
class Count:
    """The counter's output: the units, and the counts the certificate states (spec v1.6 §2)."""

    units: list[Unit]
    stop: Unit
    decided: list[Mapping[str, Any]]
    tail: list[Unit]
    tail_records: int
    post_close: int
    results: list[dict[str, Any]]
    labels: dict[str, Any]
    reconciliation: dict[str, Any]
    window: dict[str, str]
    record_range: dict[str, Any]
    data_hash: str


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
                return False  # a case with no amount is ineligible (spec v1.6 §1.1)
        else:
            raise Refused("eligibility_unknown", f"eligibility rule {name!r} is not one the counter knows")
    return True


def _erased(r: Mapping[str, Any], by: dt.datetime) -> bool:
    return r.get("erased_at") is not None and _t(r["erased_at"]) <= by


def _classify(attempt: Mapping[str, Any], u: Unit, counted: bool) -> None:
    """Fix the unit's scores, top option, class and whether it is automated, from its first answer, or its bound
    re-score, or its draw record, or mark it unclassifiable (spec v1.6 §1.1). Only a `counted` unit (selected, or any
    unit under ground_truth) is re-scored or can be unclassifiable; another unit with no score is not automated."""
    u.eligible = _eligible(attempt, u.case)
    if u.draw is not None and not u.own:
        u.scores = u.draw.get("scores")
        u.unclassifiable = u.scores is None
    else:
        answered = [r for r in u.own if r["status"] != "gate_unavailable"]
        scored = [r for r in answered if r.get("scores") is not None]
        if scored:
            u.scores = scored[0]["scores"]
        elif not counted:
            return
        elif not answered or not all(r.get("release_runnable", True) for r in answered):
            u.unclassifiable = True  # the decision service never saw the case, or its release cannot be run
        elif attempt["model_verification"] == "receipt":
            u.unclassifiable = True  # a re-score under a receipt release is not the score the model would have given
        elif _erased(answered[0], _t(attempt["cutoff"])):
            u.unclassifiable = u.erased = True  # its case was erased before it could be re-scored
        elif not answered[0].get("case_retained", True):
            raise Refused("case_not_retained", f"unit {u.key} has no score and its case was not retained")
        elif answered[0].get("rescore") is None:
            raise Refused("rescore_missing", f"unit {u.key} must be re-scored and no re-score was supplied")
        else:
            rs = answered[0]["rescore"]
            if rs.get("case_digest") != answered[0].get("case_digest") or rs.get("release") != attempt["release"]:
                raise Refused("rescore_unbound", f"unit {u.key}'s re-score is not bound to its case and release")
            u.scores, u.rescored = rs["scores"], True
    if u.unclassifiable:
        return
    assert u.scores is not None
    conf, u.top = _predict(u.scores, attempt["options"])
    u.cls = _class_of(attempt, u.top, u.case)
    u.automated = (
        u.eligible
        and conf >= attempt["abstain_below"]
        and u.top in attempt["automate_options"]
        and _listed(attempt, u.cls)
    )


def _label(attempt: Mapping[str, Any], u: Unit, on: Mapping[str, Any], horizon: dt.datetime) -> None:
    """The label-resolution contract (spec v1.6 §1.1): settled outcomes received after the decision and by the
    horizon; the latest per source event; contested when source events disagree, then adjudicated or missing. Two
    labels of one source event at its latest receipt second both stand, so they contest the unit (ERRATA, 2026-12-20):
    nothing here depends on the order of the outcomes."""
    exploring = attempt["basis"] == "exploration"
    decided = _t(on["decided_at"])
    cutoff = _t(attempt["cutoff"])
    latest: dict[str, tuple[dt.datetime, list[Mapping[str, Any]]]] = {}
    for o in on.get("outcomes") or []:
        at = _t(o["at"])
        if not o.get("settled", True) or at <= decided or at > horizon or at > cutoff:
            continue
        if o["label"] not in attempt["options"]:
            raise Refused("label_not_an_option", f"unit {u.key} has the label {o['label']!r}")
        if o["basis"] == "decider_choice":
            raise Refused("decider_choice_label", f"unit {u.key} has a label that is the decider's own choice")
        if not exploring and o["basis"] != "ground_truth":
            raise Refused("label_basis", f"unit {u.key} has an {o['basis']} label under ground_truth")
        src = str(o.get("source", ""))
        if src not in latest or at > latest[src][0]:
            latest[src] = (at, [o])
        elif at == latest[src][0]:
            latest[src][1].append(o)
    default_basis = "action_conditional" if exploring else "ground_truth"
    labels = {o["label"] for _, os in latest.values() for o in os}
    if len(labels) == 1:
        newest = max(at for at, _ in latest.values())
        bases = {o["basis"] for at, os in latest.values() if at == newest for o in os}
        u.resolution, u.label = "observed", labels.pop()
        u.label_basis = "action_conditional" if "action_conditional" in bases else "ground_truth"
        return
    u.label_basis = default_basis
    if len(labels) > 1:
        u.contested = True
        adj = on.get("adjudication")
        by = horizon + dt.timedelta(days=attempt.get("adjudication_days", 0))
        if adj is not None and _t(adj["at"]) <= min(by, cutoff):
            if adj["label"] not in attempt["options"]:
                raise Refused("label_not_an_option", f"unit {u.key} was adjudicated {adj['label']!r}")
            u.adjudicated = True
            u.resolution, u.label = "observed", adj["label"]
        else:
            u.resolution = "missing_as_error"
        return
    rule = attempt.get("no_news_rule")
    action = on.get("action") if exploring else (on.get("action") or u.top)
    if rule is not None and on.get("feed_complete", True) and action in rule["observable_options"]:
        u.resolution, u.label = "no_news", rule["label"]
    else:
        u.resolution = "missing_as_error"


def _resolve(attempt: Mapping[str, Any], u: Unit) -> None:
    """Resolve a tested unit at its horizon (spec v1.6 §1.1)."""
    exploring = attempt["basis"] == "exploration"
    horizon = dt.timedelta(days=attempt["label_horizon_days"])
    cutoff = _t(attempt["cutoff"])
    if exploring:
        window_end = _t(u.time) + dt.timedelta(hours=attempt["resolution_window_hours"])
        for r in u.records:
            if _t(r["decided_at"]) > window_end or r.get("action") is None:
                continue
            model_option = (
                not u.unclassifiable and r["status"] == "answered" and r.get("explore") and r["action"] == u.top
            )
            if not model_option:
                break  # another action was executed first: no later record can cure it
            confirmed = r.get("confirmed_at")
            if confirmed is not None and _t(confirmed) <= min(_t(r["decided_at"]) + horizon, cutoff):
                u.executing = r  # the first compliant record confirmed by its horizon executes the unit
                break
        if u.executing is None:
            u.resolution, u.label_basis = "not_executed", "action_conditional"
        else:
            _label(attempt, u, u.executing, _t(u.executing["decided_at"]) + horizon)
    else:
        assert u.first is not None
        _label(attempt, u, u.first, _t(u.first["decided_at"]) + horizon)
    u.error = u.unclassifiable or u.resolution in ERROR_RESOLUTIONS or u.label != u.top


def _status_count(units: Sequence[Unit]) -> dict[str, int]:
    out = dict.fromkeys(STATUSES, 0)
    for u in units:
        if u.first is not None:
            out[u.first["status"]] += 1
    return out


def _paused(attempt: Mapping[str, Any], at: str) -> bool:
    t = _t(at)
    return any(_t(p["start"]) <= t < _t(p["end"]) for p in attempt.get("pauses") or [])


def resolve(attempt: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> tuple[list[Unit], int]:
    """Group an attempt's records and unsealed draws into units, collapse duplicate cases, then draw, class, test and
    resolve each unit (spec v1.6 §1.1), in unit order; and the number of records first decided after enrollment
    close. Raises `Refused`."""
    exploring = attempt["basis"] == "exploration"
    close = _t(attempt["enrollment_close"])
    cutoff = _t(attempt["cutoff"])
    sealed_at = _t(attempt["sealed_at"])
    if exploring and attempt["unit_source"] == "business_event_id":
        key_id = attempt.get("unit_key_id")
        if not key_id:
            raise Refused("unit_key_missing", "business_event_id units name no unit key id (spec v1.6 §1.1)")
        if attempt.get("excluded_units") and attempt.get("ledger_key_id") != key_id:
            raise Refused(
                "ledger_key_mismatch", "the exclusion ledger is keyed under another unit key (spec v1.6 §1.1)"
            )
    for r in records:
        if r["status"] not in STATUSES:
            raise Refused("status_unknown", f"{r['record']} has status {r['status']!r}")
        if not exploring and r["status"] in ("explore_refused", "explore_prepared"):
            raise Refused("explore_status_under_ground_truth", f"{r['record']} is {r['status']}")
    # records before the pre-registration was sealed are not the attempt's; their units are pre-known
    prior = {
        unit_key(attempt, r) if exploring else str(r["decision_id"]) for r in records if _t(r["decided_at"]) < sealed_at
    }
    excluded = set(attempt.get("excluded_units") or []) | prior
    ordered = sorted(
        (r for r in records if _t(r["decided_at"]) >= sealed_at), key=lambda r: (r["decided_at"], r["record"])
    )
    for r in ordered:
        if _paused(attempt, r["decided_at"]):
            raise Refused("decided_while_paused", f"{r['record']} was decided while the domain was paused")
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for r in ordered:
        groups.setdefault(unit_key(attempt, r), []).append(r)
    units: list[Unit] = []
    post_close = 0
    for key, rs in groups.items():
        if _t(rs[0]["decided_at"]) > close:
            post_close += len(rs)  # a unit first decided after enrollment close is outside the attempt
            continue
        if exploring and attempt["unit_source"] == "decision_id" and rs[0].get("unit_ref") and key not in prior:
            raise Refused("unit_ref_without_first", f"unit {key} has no first record in the attempt")
        if any(r.get("case_digest") != rs[0].get("case_digest") for r in rs):
            raise Refused("unit_case_mismatch", f"unit {key} has records of different cases")
        units.append(Unit(key, rs))
    # unsealed draws: answered selected draws whose unit has no sealed record (spec v1.6 §1.1)
    if exploring:
        unsealed: dict[str, Mapping[str, Any]] = {}
        for d in attempt.get("draw_records") or []:
            if d["unit"] in groups:
                continue
            if explore_bucket(attempt["salt"], attempt["experiment_id"], d["unit"]) >= attempt["rate_bp"]:
                raise Refused("draw_mismatch", f"draw record of {d['unit']} is not a selected draw")
            if _t(d["at"]) > close:
                continue
            if _paused(attempt, d["at"]):
                raise Refused("decided_while_paused", f"the draw of {d['unit']} was answered while paused")
            if d["unit"] not in unsealed or d["at"] < unsealed[d["unit"]]["at"]:
                unsealed[d["unit"]] = d
        units += [Unit(k, [], draw=d) for k, d in unsealed.items()]
    units.sort(key=lambda u: u.order)
    for u in units:
        if exploring:
            u.selected = explore_bucket(attempt["salt"], attempt["experiment_id"], u.key) < attempt["rate_bp"]
            for r in u.own:
                if r.get("explore") is not None and bool(r["explore"]) != u.selected:
                    raise Refused("draw_mismatch", f"{r['record']}'s answer disagrees with the revealed draw")
    # one case, one unit: a later unit of the same case collapses into the earliest (spec v1.6 §1.1)
    by_case: dict[str, Unit] = {}
    kept: list[Unit] = []
    for u in units:
        digest = u.case.get("case_digest")
        if digest is not None and digest in by_case:
            first = by_case[digest]
            first.duplicates.append(u.key)
            first.records = sorted([*first.records, *u.own], key=lambda r: (r["decided_at"], r["record"]))
            continue
        if digest is not None:
            by_case[digest] = u
        kept.append(u)
    units = kept
    horizon = dt.timedelta(days=attempt["label_horizon_days"])
    wait = (
        horizon
        + dt.timedelta(days=attempt.get("adjudication_days", 0))
        + dt.timedelta(hours=attempt.get("resolution_window_hours") or 0)
    )
    for u in units:
        _classify(attempt, u, u.selected or not exploring)
        u.tested = (u.selected or not exploring) and u.eligible and (u.automated or u.unclassifiable)
        matures = _t(u.time) + wait
        u.mature = matures <= cutoff
        if not u.tested:
            continue
        if u.first is None:
            u.resolution, u.label_basis, u.error = "not_executed", "action_conditional", True
        else:
            _resolve(attempt, u)
        if any(_erased(r, matures) for r in u.records):
            u.erased = True  # erased before it matured: its resolution cannot be relied on
        if u.erased:
            u.resolution, u.label, u.label_basis = "missing_as_error", None, u.label_basis
            u.contested = u.adjudicated = False
            u.error = True
        keys = {u.key, *u.duplicates} if exploring else {str(r["decision_id"]) for r in u.records}
        early = any(_t(o["at"]) < sealed_at for r in u.records for o in r.get("outcomes") or [])
        if keys & excluded or early:
            u.pre_known = u.error = True
    return units, post_close


def count(attempt: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> Count:
    """Count an attempt (spec v1.6 §1.1, §1.6): its units, the stop, the per-class counts, the tail and the
    reconciliation. Raises `Refused` when the attempt cannot be issued."""
    exploring = attempt["basis"] == "exploration"
    close = _t(attempt["enrollment_close"])
    lim = attempt["limits"]
    lost = int(attempt.get("lost_draws", 0)) if exploring else 0
    if lost > lim["lost_draws"]:
        raise Refused("too_many_lost_draws", f"{lost} unreconciled lost draws")
    units, post_close = resolve(attempt, records)
    # the stop: the first mature tested unit at which every class has crossed, once the window spans the cycles and
    # within the maximum window; each lost draw counts as an error in every class from the first unit on
    values: list[str | None] = list(attempt["classes"]["values"]) if attempt["classes"]["by"] != "none" else [None]
    k = len(values)
    delta_c = attempt["delta"] / float(k)
    start = _t(units[0].time) if units else None
    tally = {v: [lost, lost] for v in values}
    stop: Unit | None = None
    for u in units:
        if not u.tested or not u.mature:
            continue
        for v in values if u.unclassifiable else [u.cls]:
            tally[v][0] += 1
            tally[v][1] += int(u.error)
        assert start is not None
        span = _t(u.time) - start
        if span > dt.timedelta(days=attempt["max_window_days"]):
            break
        spans = span >= dt.timedelta(days=7 * attempt["min_weekly_cycles"])
        if spans and all(crossed(n, e, attempt["alpha"], delta_c) for n, e in tally.values()):
            stop = u
            break
    if stop is None:
        raise Refused("not_crossed", "no mature prefix of the tested units crosses in every class in the window")
    inside = [u for u in units if u.order <= stop.order]
    tail = [u for u in units if u.order > stop.order]
    tested = [u for u in inside if u.tested]
    unclass = [u for u in tested if u.unclassifiable]
    n_dup = sum(len(u.duplicates) for u in inside)
    n_pre = sum(u.pre_known for u in tested)
    n_erased = sum(u.erased for u in tested)
    for code, n, cap in (
        ("too_many_unclassifiable", len(unclass), lim["unclassifiable"]),
        ("too_many_duplicates", n_dup, lim["duplicates"]),
        ("too_many_pre_known", n_pre, lim["pre_known"]),
        ("too_many_erased", n_erased, lim["erased"]),
    ):
        if n > cap:
            raise Refused(code, f"{n} units above the limit {cap}")
    window = {"start": inside[0].time, "end": stop.time}
    # pauses inside the window, against the pre-registered budget (spec v1.6 §1.6)
    ws, we = _t(window["start"]), _t(window["end"])
    n_pauses, seconds = 0, 0
    for p in attempt.get("pauses") or []:
        lo, hi = max(ws, _t(p["start"])), min(we, _t(p["end"]))
        if lo < hi:
            n_pauses += 1
            seconds += int((hi - lo).total_seconds())
    budget = attempt["pause_budget"]
    if n_pauses > budget["count"] or seconds > budget["seconds"]:
        raise Refused("pause_budget_exceeded", f"{n_pauses} pauses, {seconds} seconds in the window")
    decided = sorted((r for u in inside for r in u.records), key=lambda r: r["record"])
    # the fidelity check of a recompute release (spec v1.6 §1.1)
    by_ref = {r["record"]: r for r in decided}
    fidelity = list(attempt.get("fidelity") or [])
    recompute = attempt["model_verification"] == "recompute"
    if recompute and len(fidelity) != attempt["fidelity_sample"]:
        raise Refused("rescore_fidelity", f"{len(fidelity)} fidelity re-scores, {attempt['fidelity_sample']} sealed")
    if len({f["record"] for f in fidelity}) != len(fidelity):
        raise Refused("rescore_fidelity", "a record is re-scored more than once in the fidelity sample")
    for f in fidelity if recompute else []:
        r = by_ref.get(f["record"])
        if r is None or r.get("scores") is None:
            raise Refused("rescore_fidelity", f"{f['record']} is not a scored decided record")
        if list(f["scores"]) != list(r["scores"]):
            raise Refused("rescore_fidelity", f"{f['record']}'s re-score differs from its sealed score")
    # the tail monitor (spec v1.6 §1.3, §1.6)
    resolved = [u for u in tail if u.tested and u.mature]
    t_err = sum(u.error for u in resolved)
    if tail_trips(len(resolved), t_err, attempt["alpha"], attempt["tail_level"]):
        raise Refused("tail_monitor_tripped", f"{t_err} errors in {len(resolved)} resolved tail units")
    results = []
    for v in values:
        mine = [u for u in tested if u.unclassifiable or u.cls == v]
        results.append(
            {
                "value": v,
                "n": len(mine) + lost,
                "errors": sum(u.error for u in mine) + lost,
                "delta": delta_c,
                "status": _status_count(mine),
                "unsealed": sum(u.first is None for u in mine) + lost,
                "rescored": sum(u.rescored for u in mine),
            }
        )
    lb = {"ground_truth": 0, "action_conditional": 0, "decider_choice": 0}
    lr = {"observed": 0, "no_news": 0, "missing_as_error": 0, "not_executed": 0}
    for u in tested:
        assert u.label_basis is not None and u.resolution is not None
        lb[u.label_basis] += 1
        lr[u.resolution] += 1
    lb["action_conditional"] += lost
    lr["not_executed"] += lost
    sealed_units = {unit_key(attempt, r) for r in records} if exploring else set()
    answered = list(attempt.get("draw_records") or []) if exploring else []
    sealed = sum(1 for d in answered if d["unit"] in sealed_units)
    tail_sel = [u for u in tail if u.selected]
    tail_decided = sum(1 for u in tail for r in u.records if _t(r["decided_at"]) <= close)
    reconciliation = {
        "draws": {"answered": len(answered), "sealed": sealed, "unsealed": len(answered) - sealed, "lost": lost},
        "unclassifiable": len(unclass),
        "duplicates": n_dup,
        "pre_known": n_pre,
        "erased": n_erased,
        "rescored_untested": sum(1 for u in inside if u.selected and u.rescored and not u.tested),
        "fidelity_checked": len(fidelity) if recompute else 0,
        "pauses": {"count": n_pauses, "seconds": seconds},
        "tail": {
            "decided": tail_decided,
            "selected": len(tail_sel),
            "status": _status_count(tail_sel),
            "resolved": len(resolved),
            "errors": t_err,
        },
    }
    first = min(decided, key=lambda r: (r["decided_at"], r["record"]))
    last = stop.first or max(decided, key=lambda r: (r["decided_at"], r["record"]))
    record_range = {
        "first": first["record"],
        "last": last["record"],
        "decided": len(decided),
        "tested": len(tested) + lost,
    }
    return Count(
        units=units,
        stop=stop,
        decided=decided,
        tail=tail,
        tail_records=tail_decided,
        post_close=post_close,
        results=results,
        labels={
            "basis": lb,
            "resolution": lr,
            "contested": sum(u.contested for u in tested),
            "adjudicated": sum(u.adjudicated for u in tested),
        },
        reconciliation=reconciliation,
        window=window,
        record_range=record_range,
        data_hash=data_hash(attempt, inside),
    )


def data_hash(attempt: Mapping[str, Any], units: Sequence[Unit]) -> str:
    """`sha256:` of the JCS bytes of the decided records' rows (spec v1.6 §2.1); unsealed draws have no row."""
    exploring = attempt["basis"] == "exploration"
    options = list(attempt["options"])
    cutoff = _t(attempt["cutoff"])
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
                    _erased(r, cutoff),
                ]
            )
    rows.sort(key=lambda row: row[0].encode())
    return "sha256:" + hashlib.sha256(rfc8785.dumps(rows)).hexdigest()


def unit_summary(units: Sequence[Unit], tail: Sequence[Unit] = ()) -> list[dict[str, Any]]:
    """Each unit as a counting vector states it."""
    in_tail = {id(u) for u in tail}
    return [
        {
            "unit": u.key,
            "first": u.first["record"] if u.first is not None else None,
            "time": u.time,
            "duplicates": list(u.duplicates),
            "selected": u.selected,
            "tested": u.tested,
            "class": u.cls,
            "unclassifiable": u.unclassifiable,
            "rescored": u.rescored,
            "resolution": u.resolution,
            "contested": u.contested,
            "pre_known": u.pre_known,
            "erased": u.erased,
            "mature": u.mature,
            "error": u.error if u.tested else None,
            "executing": u.executing["record"] if u.executing is not None else None,
            "in_tail": id(u) in in_tail,
        }
        for u in units
    ]


def summary(c: Count) -> dict[str, Any]:
    """The counts a counting vector expects: per unit, per class, the labels, the reconciliation and the range."""
    return {
        "units": unit_summary(c.units, c.tail),
        "results": c.results,
        "labels": c.labels,
        "reconciliation": c.reconciliation,
        "post_close": c.post_close,
        "window": c.window,
        "record_range": c.record_range,
        "data_hash": c.data_hash,
    }
