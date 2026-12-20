"""An independent second implementation of the decision-certificate.v1.6 counting rules (spec §1.1, §1.5, §1.6,
§2.1 to §2.6), written from the spec text alone to cross-check the counting vectors in `fixtures/v1.6-counting/`.

It shares only the normative primitives with the package: the confidence-sequence crossing and tail monitor of §1.3
(`crossed`, `tail_trips`) and the draw of §1.7 (`explore_bucket`).

Refusal precedence, where the spec names none, is the order of the checks below: attempt-level inputs, then each
record's inputs, then draws, then fidelity, then unit classing (re-scores), then labels, then the attempt-wide limits
(lost draws), then the stop, then the window limits (unclassifiable, duplicates, pre-known, erased), then the pause
budget, then the tail monitor.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import rfc8785

from decision_cert import crossed, explore_bucket, tail_trips
from decision_cert._verify import STATUSES

Json = dict[str, Any]

_DAY = 86400
_HOUR = 3600
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class Refused(Exception):
    """The attempt is refused with `code`."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _t(s: str) -> int:
    return int(datetime.strptime(s, _TIME_FORMAT).replace(tzinfo=UTC).timestamp())


def _ts(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime(_TIME_FORMAT)


def _bits(xs: list[float]) -> list[bytes]:
    return [struct.pack(">d", float(x)) for x in xs]


@dataclass
class Unit:
    key: str
    first_time: int
    own: list[Json]  # the unit's own attempt records, in decided order
    draw: Json | None = None  # the earliest draw record, for an unsealed draw
    merged: list[Json] = field(default_factory=list)  # own records plus collapsed duplicates' records
    duplicates: list[str] = field(default_factory=list)
    duplicate_keys_pre_known: bool = False
    selected: bool = False
    eligible: bool = False
    scores: list[float] | None = None
    top: str | None = None
    klass: str | None = None
    rescored: bool = False
    unclassifiable: bool = False
    automated: bool = False
    tested: bool = False
    rescored_untested: bool = False
    resolution: str | None = None
    label: str | None = None
    basis: str | None = None
    contested: bool = False
    adjudicated: bool = False
    pre_known: bool = False
    erased: bool = False
    mature: bool = False
    error: bool | None = None
    executing: Json | None = None
    in_tail: bool = False

    @property
    def first(self) -> Json | None:
        return self.own[0] if self.own else None


@dataclass
class State:
    attempt: Json
    units: list[Unit]  # in unit order, duplicates collapsed, attempt units only
    post_close: int
    draws_answered: int
    draws_sealed: int
    duplicates: int
    fidelity_checked: int


def _order(r: Json) -> tuple[int, bytes]:
    return (r["_t"], r["record"].encode())


class _Counter:
    def __init__(self, attempt: Json, records: list[Json]) -> None:
        self.a = attempt
        self.exploration = attempt["basis"] == "exploration"
        self.options: list[str] = attempt["options"]
        self.sealed_at = _t(attempt["sealed_at"])
        self.close = _t(attempt["enrollment_close"])
        self.cutoff = _t(attempt["cutoff"])
        self.horizon = attempt["label_horizon_days"] * _DAY
        self.adj = attempt["adjudication_days"] * _DAY
        self.w = (attempt["resolution_window_hours"] or 0) * _HOUR if self.exploration else 0
        self.pauses = [(_t(p["start"]), _t(p["end"])) for p in attempt.get("pauses", [])]
        self.records = [dict(r, _t=_t(r["decided_at"])) for r in records]
        self.records.sort(key=_order)

    # --- primitives of §1.1 -----------------------------------------------------------------------------------

    def _paused(self, t: int) -> bool:
        return any(s <= t < e for s, e in self.pauses)

    def _selected(self, key: str) -> bool:
        a = self.a
        return explore_bucket(a["salt"], a["experiment_id"], key) < int(a["rate_bp"])

    def _eligible(self, case: Json) -> bool:
        for name, param in self.a["eligibility"].items():
            if name == "max_amount":
                amount = case.get("amount")
                if amount is None or not amount <= param:
                    return False
            else:  # checked up front; kept for safety
                raise Refused("eligibility_unknown")
        return True

    def _key(self, r: Json) -> str:
        if not self.exploration:
            return str(r["record"])
        if self.a["unit_source"] == "business_event_id":
            return str(r["unit_digest"])
        return str(r.get("unit_ref") or r["decision_id"])

    def _class_of(self, case: Json, top: str | None) -> str | None:
        c = self.a["classes"]
        if c["by"] == "none":
            return None
        if c["by"] == "option":
            return top
        v = case.get(c["field"])
        return None if v is None else str(v)

    def _listed(self, klass: str | None) -> bool:
        c = self.a["classes"]
        if c["by"] == "none":
            return True
        return klass is not None and klass in c["values"]

    def class_values(self) -> list[str | None]:
        c = self.a["classes"]
        return [None] if c["by"] == "none" else list(c["values"])

    # --- input checks -----------------------------------------------------------------------------------------

    def check_inputs(self) -> None:
        a = self.a
        for name in a["eligibility"]:
            if name != "max_amount":
                raise Refused("eligibility_unknown")
        if self.exploration and a["unit_source"] == "business_event_id":
            # §1.1: the unit digests are keyed under the attempt's unit key; the ledger must be keyed under the same
            if not a.get("unit_key_id"):
                raise Refused("unit_key_missing")
            if a.get("excluded_units") and a.get("ledger_key_id") != a["unit_key_id"]:
                raise Refused("ledger_key_mismatch")
        ids = {r["decision_id"] for r in self.records}
        for r in self.records:
            if r["status"] not in STATUSES:
                raise Refused("unknown_status")
            if self.exploration and a["unit_source"] == "business_event_id" and not r.get("unit_digest"):
                raise Refused("unit_missing")
            if self._paused(r["_t"]):
                raise Refused("decided_while_paused")
            for o in r.get("outcomes") or []:
                if o["label"] not in self.options:
                    raise Refused("unknown_label")
            adj = r.get("adjudication")
            if adj is not None and adj["label"] not in self.options:
                raise Refused("unknown_label")
            if self.exploration and a["unit_source"] == "decision_id" and r.get("unit_ref"):
                if r["unit_ref"] not in ids:
                    raise Refused("unit_without_first_record")
        for d in a.get("draw_records") or []:
            if self._paused(_t(d["at"])):
                raise Refused("decided_while_paused")

    def check_draws(self) -> None:
        if not self.exploration:
            return
        for r in self.records:
            if r.get("explore") is not None and bool(r["explore"]) != self._selected(self._key(r)):
                raise Refused("draw_mismatch")
        for d in self.a.get("draw_records") or []:
            if not self._selected(d["unit"]):
                raise Refused("draw_mismatch")

    def check_fidelity(self) -> int:
        a = self.a
        if a["model_verification"] != "recompute":
            return 0
        by_ref = {r["record"]: r for r in self.records}
        sample = a.get("fidelity") or []
        if len(sample) < a.get("fidelity_sample", 0):
            raise Refused("rescore_fidelity")
        for f in sample:
            r = by_ref.get(f["record"])
            if r is None or r.get("scores") is None:
                raise Refused("rescore_fidelity")
            if len(f["scores"]) != len(r["scores"]) or _bits(f["scores"]) != _bits(r["scores"]):
                raise Refused("rescore_fidelity")
        return len(sample)

    # --- units ------------------------------------------------------------------------------------------------

    def build_units(self) -> tuple[list[Unit], int, int, int, int]:
        groups: dict[str, list[Json]] = {}
        for r in self.records:
            groups.setdefault(self._key(r), []).append(r)
        excluded = set(self.a.get("excluded_units") or [])
        units: list[Unit] = []
        post_close = 0
        pre_known_keys: set[str] = set()
        for key, rs in groups.items():
            attempt_rs = [r for r in rs if r["_t"] >= self.sealed_at]
            pre = [r for r in rs if r["_t"] < self.sealed_at]
            if pre:
                pre_known_keys.add(key)
            for r in rs:
                if any(_t(o["at"]) < self.sealed_at for o in r.get("outcomes") or []):
                    pre_known_keys.add(key)
            if not self.exploration:
                # under ground_truth the ledger and the pre-seal rule are keyed on the decision id
                did = rs[0]["decision_id"]
                if did in excluded or any(p["decision_id"] == did and p["_t"] < self.sealed_at for p in self.records):
                    pre_known_keys.add(key)
            elif key in excluded:
                pre_known_keys.add(key)
            if not attempt_rs:
                continue
            case = attempt_rs[0]["case_digest"]
            for r in rs:
                if r["case_digest"] != case:
                    raise Refused("unit_case_mismatch")
            u = Unit(key=key, first_time=attempt_rs[0]["_t"], own=attempt_rs)
            if u.first_time >= self.close:
                post_close += len(attempt_rs)
                continue
            units.append(u)
        # unsealed draws: draw records whose unit has no sealed record
        answered = sealed = 0
        draws_by_unit: dict[str, list[Json]] = {}
        for d in self.a.get("draw_records") or []:
            answered += 1
            if d["unit"] in groups:
                sealed += 1
            else:
                draws_by_unit.setdefault(d["unit"], []).append(d)
        for key, ds in draws_by_unit.items():
            ds.sort(key=lambda d: (_t(d["at"]), d["case_digest"]))
            if key in excluded:
                pre_known_keys.add(key)
            units.append(Unit(key=key, first_time=_t(ds[0]["at"]), own=[], draw=ds[0]))
        units.sort(key=lambda u: (u.first_time, u.key.encode()))
        # one case, one unit
        by_case: dict[str, Unit] = {}
        kept: list[Unit] = []
        n_dups = 0
        for u in units:
            case = u.own[0]["case_digest"] if u.own else u.draw["case_digest"] if u.draw else None
            u.merged = list(u.own)
            if case is not None and case in by_case:
                earliest = by_case[case]
                earliest.duplicates.append(u.key)
                earliest.merged.extend(u.own)
                earliest.merged.sort(key=_order)
                if u.key in pre_known_keys:
                    earliest.duplicate_keys_pre_known = True
                n_dups += 1
                continue
            if case is not None:
                by_case[case] = u
            kept.append(u)
        for u in kept:
            u.pre_known = u.key in pre_known_keys or u.duplicate_keys_pre_known
        return kept, post_close, answered, sealed, n_dups

    def classify(self, u: Unit) -> None:
        a = self.a
        u.selected = self._selected(u.key) if self.exploration else False
        case: Json = u.own[0] if u.own else (u.draw or {})
        u.eligible = self._eligible(case)
        needs_class = u.eligible and (u.selected or not self.exploration)
        if u.draw is not None:
            scores = u.draw.get("scores")
        else:
            scores = next((r["scores"] for r in u.own if r.get("scores") is not None), None)
        if scores is None and needs_class:
            first = u.own[0] if u.own else None
            if first is None:
                u.unclassifiable = True  # an unsealed draw with no score
            elif all(r["status"] == "gate_unavailable" for r in u.own):
                u.unclassifiable = True
            elif a["model_verification"] == "receipt":
                u.unclassifiable = True
            elif not first.get("release_runnable", True):
                u.unclassifiable = True
            else:
                rescore = next((r["rescore"] for r in u.own if r.get("rescore") is not None), None)
                if rescore is not None:
                    if rescore["case_digest"] != first["case_digest"] or rescore["release"] != a["release"]:
                        raise Refused("rescore_unbound")
                    scores = rescore["scores"]
                    u.rescored = True
                elif any(r.get("erased_at") for r in u.own):
                    u.unclassifiable = True
                    u.erased = True
                elif not first.get("case_retained", True):
                    raise Refused("case_not_retained")
                else:
                    raise Refused("rescore_missing")
        if scores is not None:
            conf = max(scores)
            u.scores = list(scores)
            u.top = self.options[list(scores).index(conf)]
            u.klass = self._class_of(case, u.top)
            u.automated = (
                u.eligible and conf >= a["abstain_below"] and u.top in a["automate_options"] and self._listed(u.klass)
            )
        elif not u.unclassifiable:
            u.klass = self._class_of(case, None)
        if u.unclassifiable:
            u.klass = None
        u.tested = needs_class and (u.unclassifiable or u.automated)
        u.rescored_untested = u.selected and u.rescored and not u.automated

    # --- labels -----------------------------------------------------------------------------------------------

    def _check_label_bases(self, r: Json) -> None:
        for o in r.get("outcomes") or []:
            if o["basis"] == "decider_choice":
                raise Refused("decider_choice_label")
            if not self.exploration and o["basis"] != "ground_truth":
                raise Refused("label_basis")

    def _label(self, r: Json, action: str | None) -> tuple[str, str | None, str, bool, bool]:
        """(resolution, label, basis, contested, adjudicated) of the record `r` at its horizon."""
        kind = "action_conditional" if self.exploration else "ground_truth"
        t0 = r["_t"]
        # §2.4: outcomes are read up to the cutoff (a unit that is not mature reports what was read by then)
        end = min(t0 + self.horizon, self.cutoff)
        counting = [o for o in r.get("outcomes") or [] if o["settled"] and t0 < _t(o["at"]) <= end]
        if not counting:
            rule = self.a.get("no_news_rule")
            if (
                rule is not None
                and action is not None
                and action in rule["observable_options"]
                and r.get("feed_complete", True)
            ):
                return "no_news", rule["label"], kind, False, False
            return "missing_as_error", None, kind, False, False
        # Every outcome not followed by a later one of its source event stands; two at one second both do (ERRATA).
        standing = [
            o for o in counting if not any(p["source"] == o["source"] and _t(p["at"]) > _t(o["at"]) for p in counting)
        ]
        if len({o["label"] for o in standing}) == 1:
            end_at = max(_t(o["at"]) for o in standing)
            # "action_conditional" sorts before "ground_truth": the weaker basis at the last second
            basis = min(o["basis"] for o in standing if _t(o["at"]) == end_at)
            return "observed", standing[0]["label"], basis, False, False
        adj = r.get("adjudication")
        if adj is not None and _t(adj["at"]) <= min(t0 + self.horizon + self.adj, self.cutoff):
            return "observed", adj["label"], kind, True, True  # §1.1: an adjudicated label takes the attempt's basis
        return "missing_as_error", None, kind, True, False

    def resolve_unit(self, u: Unit) -> None:
        u.mature = u.first_time + self.w + self.horizon + self.adj <= self.cutoff
        if not u.tested:
            u.pre_known = False
            u.erased = False
            return
        kind = "action_conditional" if self.exploration else "ground_truth"
        if self.exploration:
            if u.unclassifiable:
                u.resolution, u.basis = "not_executed", kind
            else:
                for r in u.merged:
                    is_model = r["status"] == "answered" and r.get("explore") is True and r.get("action") == u.top
                    if r.get("action") is not None and not is_model:
                        break  # another action was executed first
                    if is_model and r["_t"] - u.first_time <= self.w:
                        c = r.get("confirmed_at")
                        if c is not None and _t(c) <= min(r["_t"] + self.horizon, self.cutoff):
                            u.executing = r
                            break
                if u.executing is None:
                    u.resolution, u.basis = "not_executed", kind
                else:
                    self._check_label_bases(u.executing)
                    res = self._label(u.executing, u.executing.get("action"))
                    u.resolution, u.label, u.basis, u.contested, u.adjudicated = res
        else:
            r = u.own[0]
            self._check_label_bases(r)
            res = self._label(r, r.get("action") or u.top)
            u.resolution, u.label, u.basis, u.contested, u.adjudicated = res
        maturity = u.first_time + self.w + self.horizon + self.adj
        if u.erased or any(r.get("erased_at") and _t(r["erased_at"]) < maturity for r in u.merged):
            u.erased = True
            u.resolution, u.label, u.basis = "missing_as_error", None, kind
        u.error = (
            u.unclassifiable
            or u.resolution in ("missing_as_error", "not_executed")
            or u.label != u.top
            or u.pre_known
            or u.erased
        )

    def run(self) -> State:
        self.check_inputs()
        self.check_draws()
        fidelity = self.check_fidelity()
        units, post_close, answered, sealed, n_dups = self.build_units()
        for u in units:
            self.classify(u)
        for u in units:
            self.resolve_unit(u)
        if not self.exploration:
            answered = sealed = 0
        return State(self.a, units, post_close, answered, sealed, n_dups, fidelity)


def _unit_json(u: Unit) -> Json:
    return {
        "unit": u.key,
        "first": u.first["record"] if u.first else None,
        "time": _ts(u.first_time),
        "duplicates": list(u.duplicates),
        "selected": u.selected,
        "tested": u.tested,
        "class": u.klass,
        "unclassifiable": u.unclassifiable,
        "rescored": u.rescored,
        "resolution": u.resolution,
        "contested": u.contested,
        "pre_known": u.pre_known,
        "erased": u.erased,
        "mature": u.mature,
        "error": u.error,
        "executing": u.executing["record"] if u.executing else None,
        "in_tail": u.in_tail,
    }


def resolve(attempt: Json, records: list[Json]) -> Json:
    """Per-unit resolution (a units vector's `expect`), or `{"refused": code}`."""
    try:
        st = _Counter(attempt, records).run()
    except Refused as e:
        return {"refused": e.code}
    return {"units": [_unit_json(u) for u in st.units], "post_close": st.post_close}


def _status_count() -> dict[str, int]:
    return dict.fromkeys(STATUSES, 0)


def count(attempt: Json, records: list[Json]) -> Json:
    """The counts at the stop (a stop vector's `expect`), or `{"refused": code}`."""
    try:
        return _count(attempt, records)
    except Refused as e:
        return {"refused": e.code}


def _count(attempt: Json, records: list[Json]) -> Json:
    c = _Counter(attempt, records)
    st = c.run()
    a = attempt
    limits = a["limits"]
    lost = int(a.get("lost_draws") or 0) if c.exploration else 0
    if lost > limits["lost_draws"]:
        raise Refused("too_many_lost_draws")
    values = c.class_values()
    k = len(values)
    delta_c = a["delta"] / k
    units = st.units
    if not units:
        raise Refused("not_crossed")
    start = units[0].first_time
    n = dict.fromkeys(range(k), lost)
    e = dict.fromkeys(range(k), lost)

    def in_class(u: Unit, i: int) -> bool:
        return u.unclassifiable or u.klass == values[i]

    stop: int | None = None
    for idx, u in enumerate(units):
        if not u.mature:
            break
        span = u.first_time - start
        if span > a["max_window_days"] * _DAY:
            break
        if u.tested:
            for i in range(k):
                if in_class(u, i):
                    n[i] += 1
                    e[i] += 1 if u.error else 0
        # §1.6: the stop is a tested unit (record_range.last is its first record)
        if (
            u.tested
            and span >= 7 * a["min_weekly_cycles"] * _DAY
            and all(crossed(n[i], e[i], a["alpha"], delta_c) for i in range(k))
        ):
            stop = idx
            break
    if stop is None:
        raise Refused("not_crossed")

    window = units[: stop + 1]
    tail = units[stop + 1 :]
    for u in tail:
        u.in_tail = True
    end = window[-1].first_time
    tested = [u for u in window if u.tested]

    unclassifiable = sum(1 for u in tested if u.unclassifiable)
    pre_known = sum(1 for u in tested if u.pre_known)
    erased = sum(1 for u in tested if u.erased)
    duplicates = sum(len(u.duplicates) for u in window)  # §2.3: limits count over the units up to the stop
    if unclassifiable > limits["unclassifiable"]:
        raise Refused("too_many_unclassifiable")
    if duplicates > limits["duplicates"]:
        raise Refused("too_many_duplicates")
    if pre_known > limits["pre_known"]:
        raise Refused("too_many_pre_known")
    if erased > limits["erased"]:
        raise Refused("too_many_erased")

    p_count = p_seconds = 0
    for ps, pe in c.pauses:
        overlap = min(pe, end) - max(ps, start)
        if overlap > 0:
            p_count += 1
            p_seconds += overlap
    if p_count > a["pause_budget"]["count"] or p_seconds > a["pause_budget"]["seconds"]:
        raise Refused("pause_budget_exceeded")

    t_selected = [u for u in tail if u.selected]
    t_status = _status_count()
    for u in t_selected:
        if u.first is not None:
            t_status[u.first["status"]] += 1
    t_resolved = [u for u in tail if u.tested and u.mature]
    t_errors = sum(1 for u in t_resolved if u.error)
    if tail_trips(len(t_resolved), t_errors, a["alpha"], a["tail_level"]):
        raise Refused("tail_monitor_tripped")
    t_decided = sum(1 for u in tail for r in u.merged if r["_t"] < c.close)

    results: list[Json] = []
    for i, v in enumerate(values):
        status = _status_count()
        unsealed = lost
        rescored = 0
        for u in tested:
            if not in_class(u, i):
                continue
            if u.first is None:
                unsealed += 1
            else:
                status[u.first["status"]] += 1
            rescored += 1 if u.rescored else 0
        results.append(
            {
                "value": v,
                "n": n[i],
                "errors": e[i],
                "delta": delta_c,
                "status": status,
                "unsealed": unsealed,
                "rescored": rescored,
            }
        )

    basis = {"ground_truth": 0, "action_conditional": lost, "decider_choice": 0}
    resolution = {"observed": 0, "no_news": 0, "missing_as_error": 0, "not_executed": lost}
    for u in tested:
        assert u.basis is not None and u.resolution is not None
        basis[u.basis] += 1
        resolution[u.resolution] += 1
    labels = {
        "basis": basis,
        "resolution": resolution,
        "contested": sum(1 for u in tested if u.contested),
        "adjudicated": sum(1 for u in tested if u.adjudicated),
    }

    reconciliation = {
        "draws": {
            "answered": st.draws_answered,
            "sealed": st.draws_sealed,
            "unsealed": st.draws_answered - st.draws_sealed,
            "lost": lost,
        },
        "unclassifiable": unclassifiable,
        "duplicates": duplicates,
        "pre_known": pre_known,
        "erased": erased,
        "rescored_untested": sum(1 for u in window if u.rescored_untested),
        "fidelity_checked": st.fidelity_checked,
        "pauses": {"count": p_count, "seconds": p_seconds},
        "tail": {
            "decided": t_decided,
            "selected": len(t_selected),
            "status": t_status,
            "resolved": len(t_resolved),
            "errors": t_errors,
        },
    }

    decided = sorted((r for u in window for r in u.merged), key=_order)
    stopper = window[-1]
    if stopper.first is not None:
        last = stopper.first["record"]
    else:
        last = max((r for r in decided if r["_t"] <= end), key=_order)["record"]
    record_range = {
        "first": decided[0]["record"],
        "last": last,
        "decided": len(decided),
        "tested": len(tested) + lost,
    }

    rows: list[list[Any]] = []
    for u in window:
        for r in u.merged:
            is_first = u.first is not None and r is u.first
            raw = u.scores if (is_first and u.rescored) else r.get("scores")
            on_test = is_first and u.tested
            rows.append(
                [
                    r["record"],
                    raw,
                    r["decided_at"],
                    u.klass,
                    on_test,
                    u.selected,
                    (
                        c.options.index(u.label)
                        if on_test and u.label is not None and u.resolution in ("observed", "no_news")
                        else None
                    ),
                    u.basis if on_test else None,
                    u.resolution if on_test else None,
                    r["status"],
                    is_first and u.rescored,
                    u.key if c.exploration else None,
                    bool(r.get("erased_at")),
                ]
            )
    rows.sort(key=lambda row: str(row[0]).encode())
    data_hash = "sha256:" + hashlib.sha256(rfc8785.dumps(rows)).hexdigest()

    return {
        "units": [_unit_json(u) for u in units],
        "results": results,
        "labels": labels,
        "reconciliation": reconciliation,
        "post_close": st.post_close,
        "window": {"start": _ts(start), "end": _ts(end)},
        "record_range": record_range,
        "data_hash": data_hash,
    }
