"""The outcome-rule vectors (`fixtures/outcome-rule/`, spec v1.6 §1.1): the reference counter and the independent
counter reproduce every one in every arrival order, and each known misreading of the rule fails at least one."""

from __future__ import annotations

import datetime as dt
import itertools
import json
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import independent_counter
import pytest

from decision_cert.issue import sequential as sq

Json = dict[str, Any]
REPO = Path(__file__).resolve().parents[2]
DOC: Json = json.loads((REPO / "fixtures" / "outcome-rule" / "outcome_rule_vectors.json").read_text(encoding="utf-8"))
VECTORS: list[Json] = DOC["vectors"]
IMMATURE = {"resolution": "immature"}


def _orders(v: Json) -> Iterator[Json]:
    for p in itertools.permutations(v["outcomes"]):
        yield {**v, "outcomes": list(p)}


def _attempt(v: Json) -> tuple[Json, list[Json]]:
    """The vector as a one-record `ground_truth` attempt. The counters call the source event `source`."""
    attempt: Json = {
        "basis": "ground_truth",
        "sealed_at": "2026-08-01T00:00:00Z",
        "label_horizon_days": v["label_horizon_days"],
        "adjudication_days": v["adjudication_days"],
        "resolution_window_hours": None,
        "unit_source": "decision_id",
        "no_news_rule": None,
        "model_verification": "recompute",
        "release": "r1",
        "options": DOC["options"],
        "automate_options": DOC["options"],
        "abstain_below": 0.5,
        "classes": {"by": "none", "field": None, "values": []},
        "eligibility": {},
        "pauses": [],
        "excluded_units": [],
        "draw_records": [],
        "cutoff": v["read_at"],
        "enrollment_close": "2026-09-02T00:00:00Z",
    }
    record: Json = {
        "record": "rec-1",
        "decision_id": "d1",
        "decided_at": v["decided_at"],
        "status": "answered",
        "explore": None,
        "action": "approve",
        "scores": [0.9, 0.05, 0.05],
        "case_digest": "c1",
        "outcomes": [
            {
                "label": o["label"],
                "at": o["received_at"],
                "source": o["source_event_id"],
                "settled": o["settled"],
                "basis": "ground_truth",
            }
            for o in v["outcomes"]
        ],
        "adjudication": v["adjudication"]
        and {"label": v["adjudication"]["label"], "at": v["adjudication"]["received_at"]},
    }
    return attempt, [record]


def _expectation(unit: sq.Unit | independent_counter.Unit) -> Json:
    if not unit.mature:
        return IMMATURE
    return {
        "resolution": unit.resolution,
        "label": unit.label,
        "contested": unit.contested,
        "adjudicated": unit.adjudicated,
    }


def _reference(v: Json) -> Json:
    units, _ = sq.resolve(*_attempt(v))
    return _expectation(units[0])


def _independent(v: Json) -> Json:
    return _expectation(independent_counter._Counter(*_attempt(v)).run().units[0])


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_counters_reproduce_every_vector_in_every_order(v: Json) -> None:
    for o in _orders(v):
        assert _reference(o) == v["expect"]
        assert _independent(o) == v["expect"]


@dataclass(frozen=True)
class Rule:
    """The rule as written; each field set otherwise is one misreading."""

    group_by: str = "source_event_id"
    time: str = "received_at"
    change_is_dispute: bool = False
    provisional_counts: bool = False
    first_wins: bool = False
    list_order: bool = False
    latest_of_all: bool = False
    ruling_is_final: bool = False
    horizon_inclusive: bool = True
    late_outcomes_count: bool = False
    late_rulings_count: bool = False
    read_early: bool = False


def _t(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s)


def _resolve(v: Json, rule: Rule) -> Json:
    decided, read = _t(v["decided_at"]), _t(v["read_at"])
    horizon = decided + dt.timedelta(days=v["label_horizon_days"])
    deadline = horizon + dt.timedelta(days=v["adjudication_days"])
    if read < deadline and not rule.read_early:
        return IMMATURE

    def counts(o: Json) -> bool:
        at = _t(o[rule.time])
        by_horizon = at <= horizon if rule.horizon_inclusive else at < horizon
        return (o["settled"] or rule.provisional_counts) and decided < at and (by_horizon or rule.late_outcomes_count)

    counted = [o for o in v["outcomes"] if counts(o)]
    if not rule.list_order:
        counted.sort(key=lambda o: _t(o[rule.time]), reverse=rule.first_wins)
    latest = {o[rule.group_by]: o["label"] for o in counted}
    bodies = {(o["source_event_id"], o["label"]) for o in counted}
    changed = len(bodies) > len({o["source_event_id"] for o in counted})
    contested = len(set(latest.values())) > 1 or (rule.change_is_dispute and changed)
    adj = v["adjudication"]
    ruled = adj is not None and (_t(adj["received_at"]) <= deadline or rule.late_rulings_count)
    if rule.latest_of_all and counted:
        return {"resolution": "observed", "label": counted[-1]["label"], "contested": False, "adjudicated": False}
    if ruled and (contested or rule.ruling_is_final):
        return {"resolution": "observed", "label": adj["label"], "contested": True, "adjudicated": True}
    if contested or not counted:
        return {"resolution": "missing_as_error", "label": None, "contested": contested, "adjudicated": False}
    return {"resolution": "observed", "label": counted[-1]["label"], "contested": False, "adjudicated": False}


def _failed(rule: Rule) -> set[str]:
    return {v["name"] for v in VECTORS if any(_resolve(o, rule) != v["expect"] for o in _orders(v))}


def test_the_rule_as_written_passes_every_vector() -> None:
    assert _failed(Rule()) == set()


# Each misreading, and vectors that must catch it.
MISREADINGS: dict[str, tuple[Json, set[str]]] = {
    "a changed body under one source event id is a dispute": (
        {"change_is_dispute": True},
        {"correction", "correction_twice", "correction_listed_first", "reordered_corrections_of_two_events"},
    ),
    "labels are grouped by source, not by source event": (
        {"group_by": "source"},
        {"one_source_two_events_disagree", "one_source_two_events_adjudicated"},
    ),
    "the reporter's event time is used": ({"time": "event_time"}, {"correction_with_an_older_event_time"}),
    "a provisional outcome counts": ({"provisional_counts": True}, {"provisional_only", "provisional_after_settled"}),
    "the first label wins": ({"first_wins": True}, {"correction"}),
    "the order read decides": ({"list_order": True}, {"correction", "correction_listed_first"}),
    "the latest label of any source event wins": ({"latest_of_all": True}, {"two_events_disagree"}),
    "an adjudication is used with no contest left": (
        {"ruling_is_final": True},
        {"adjudicated_then_correction_ends_the_contest"},
    ),
    "the horizon is exclusive": ({"horizon_inclusive": False}, {"outcome_at_the_horizon"}),
    "an outcome after the horizon counts": ({"late_outcomes_count": True}, {"correction_after_the_horizon"}),
    "a late adjudication counts": ({"late_rulings_count": True}, {"adjudicated_late"}),
    "resolved before it is mature": ({"read_early": True}, {"immature", "immature_awaiting_adjudication"}),
}


@pytest.mark.parametrize("name", MISREADINGS)
def test_each_misreading_fails_its_vectors(name: str) -> None:
    change, caught_by = MISREADINGS[name]
    assert caught_by <= _failed(replace(Rule(), **change))


def test_vector_names_are_unique() -> None:
    assert len({v["name"] for v in VECTORS}) == len(VECTORS) > 0


def test_vectors_are_current() -> None:
    tool = REPO / "python" / "tools" / "gen_outcome_rule_vectors.py"
    run = subprocess.run([sys.executable, str(tool), "--check"], capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stderr
