"""Write `fixtures/outcome-rule/outcome_rule_vectors.json`: the replay vectors of the label-resolution contract (spec
v1.6 §1.1). Never hand-edit the output; `--check` compares instead of writing.

Every expectation below is written by hand from the spec text, never taken from a resolver: `tests/test_outcome_rule.py`
then holds the reference counter and the independent counter to them.

    uv run python tools/gen_outcome_rule_vectors.py [--check]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parents[2] / "fixtures" / "outcome-rule" / "outcome_rule_vectors.json"
T0 = dt.datetime(2026, 9, 1, tzinfo=dt.UTC)  # every vector's decision
HORIZON, ADJUDICATION = 30, 10  # days
DEADLINE = HORIZON + ADJUDICATION
SECOND = 1 / 86400

Json = dict[str, Any]


def ts(days: float) -> str:
    return (T0 + dt.timedelta(seconds=round(days * 86400))).strftime("%Y-%m-%dT%H:%M:%SZ")


def settled(event: str, label: str, day: float, source: str = "bank", event_day: float | None = None) -> Json:
    """A settled outcome received `day` days after the decision; by default it happened an hour earlier."""
    return {
        "source_event_id": event,
        "source": source,
        "label": label,
        "settled": True,
        "event_time": ts(day - 1 / 24 if event_day is None else event_day),
        "received_at": ts(day),
    }


def provisional(event: str, label: str, day: float, source: str = "bank") -> Json:
    return {**settled(event, label, day, source), "settled": False}


def ruling(label: str, day: float) -> Json:
    return {"label": label, "received_at": ts(day)}


def observed(label: str) -> Json:
    return {"resolution": "observed", "label": label, "contested": False, "adjudicated": False}


def adjudicated(label: str) -> Json:
    return {"resolution": "observed", "label": label, "contested": True, "adjudicated": True}


NO_LABEL: Json = {"resolution": "missing_as_error", "label": None, "contested": False, "adjudicated": False}
UNRULED: Json = {"resolution": "missing_as_error", "label": None, "contested": True, "adjudicated": False}
IMMATURE: Json = {"resolution": "immature"}


def vectors() -> list[Json]:
    out: list[Json] = []

    def vec(
        name: str, rule: str, outcomes: list[Json], expect: Json, adjudication: Json | None = None, read: float = 60
    ) -> None:
        out.append(
            {
                "name": name,
                "rule": rule,
                "decided_at": ts(0),
                "label_horizon_days": HORIZON,
                "adjudication_days": ADJUDICATION,
                "read_at": ts(read),
                "outcomes": outcomes,
                "adjudication": adjudication,
                "expect": expect,
            }
        )

    # one source event
    vec("one_settled_outcome", "the one settled label is the label", [settled("e1", "approve", 5)], observed("approve"))
    vec(
        "exact_duplicate",
        "a repeat with the same body is a no-op",
        [settled("e1", "approve", 5), settled("e1", "approve", 5)],
        observed("approve"),
    )
    vec(
        "duplicate_received_later",
        "a repeat with the same body is a no-op, also when it is received later",
        [settled("e1", "approve", 5, event_day=4), settled("e1", "approve", 9, event_day=4)],
        observed("approve"),
    )
    vec(
        "correction",
        "a later settled outcome of the same source event replaces the earlier one; it is not a dispute",
        [settled("e1", "approve", 5), settled("e1", "decline", 12)],
        observed("decline"),
    )
    vec(
        "correction_twice",
        "each later settled outcome of the same source event replaces the one before",
        [settled("e1", "approve", 5), settled("e1", "decline", 12), settled("e1", "refer", 20)],
        observed("refer"),
    )
    vec(
        "correction_listed_first",
        "the correction is handed over before the outcome it replaces: receipt time decides, not the order read",
        [settled("e1", "decline", 12), settled("e1", "approve", 5)],
        observed("decline"),
    )
    vec(
        "correction_with_an_older_event_time",
        "an outcome's time is its receipt time, never the reporter's event time: the later received one replaces",
        [settled("e1", "approve", 5, event_day=4), settled("e1", "decline", 12, event_day=2)],
        observed("decline"),
    )

    # provisional outcomes
    vec(
        "provisional_then_settled",
        "a provisional outcome never counts; the settled one of the same source event does",
        [provisional("e1", "decline", 3), settled("e1", "approve", 12)],
        observed("approve"),
    )
    vec(
        "provisional_after_settled",
        "a later provisional outcome never replaces a settled one",
        [settled("e1", "approve", 5), provisional("e1", "decline", 12)],
        observed("approve"),
    )
    vec(
        "provisional_of_another_event_disagrees",
        "a provisional outcome never counts, so it cannot contest a settled one",
        [settled("e1", "approve", 5), provisional("e2", "decline", 12, "bureau")],
        observed("approve"),
    )
    vec(
        "provisional_only",
        "only a provisional outcome by the horizon: no label",
        [provisional("e1", "decline", 3)],
        NO_LABEL,
    )

    # several source events
    vec(
        "two_events_agree",
        "every source event's latest label agrees: that label",
        [settled("e1", "approve", 5), settled("e2", "approve", 12, "bureau")],
        observed("approve"),
    )
    vec(
        "two_events_disagree",
        "the latest labels of different source events disagree: contested, and an error with no adjudication",
        [settled("e1", "approve", 5), settled("e2", "decline", 12, "bureau")],
        UNRULED,
    )
    vec(
        "one_source_two_events_agree",
        "two source events from one source that agree: that label",
        [settled("e1", "approve", 5), settled("e2", "approve", 12)],
        observed("approve"),
    )
    vec(
        "one_source_two_events_disagree",
        "the rule is per source event, not per source: the later event does not correct the earlier one",
        [settled("e1", "approve", 5), settled("e2", "decline", 12)],
        UNRULED,
    )
    vec(
        "one_source_two_events_adjudicated",
        "two disagreeing source events from one source are adjudicated like any others",
        [settled("e1", "approve", 5), settled("e2", "decline", 12)],
        adjudicated("approve"),
        ruling("approve", 35),
    )
    vec(
        "correction_ends_a_contest",
        "only each source event's latest label is compared: corrected into agreement, the unit is not contested",
        [settled("e1", "approve", 5), settled("e2", "decline", 6, "bureau"), settled("e2", "approve", 12, "bureau")],
        observed("approve"),
    )
    vec(
        "correction_starts_a_contest",
        "a correction that leaves two source events' latest labels in disagreement makes the unit contested",
        [settled("e1", "approve", 5), settled("e2", "approve", 6, "bureau"), settled("e2", "decline", 12, "bureau")],
        UNRULED,
    )
    vec(
        "reordered_corrections_of_two_events",
        "two source events, each corrected, read in a mixed order: both latest labels are decline",
        [
            settled("e2", "decline", 20, "bureau"),
            settled("e1", "approve", 5),
            settled("e1", "decline", 12),
            settled("e2", "approve", 6, "bureau"),
        ],
        observed("decline"),
    )

    # equal receipt times
    vec(
        "equal_times_agree",
        "two source events received at the same second that agree: that label",
        [settled("e1", "approve", 5), settled("e2", "approve", 5, "bureau")],
        observed("approve"),
    )
    vec(
        "equal_times_disagree",
        "two source events received at the same second that disagree: contested; no tie-break picks one",
        [settled("e1", "approve", 5), settled("e2", "decline", 5, "bureau")],
        UNRULED,
    )
    vec(
        "equal_times_provisional_and_settled",
        "a provisional and a settled outcome of one source event at the same second: the settled one",
        [provisional("e1", "decline", 5), settled("e1", "approve", 5)],
        observed("approve"),
    )

    two_at_once = [settled("e1", "approve", 12), settled("e1", "decline", 12)]
    vec(
        "one_event_same_second_two_labels",
        "two labels of one source event received at the same second: neither is later, so both stand and the unit is "
        "contested; no tie-break picks one",
        two_at_once,
        UNRULED,
    )
    vec(
        "one_event_same_second_adjudicated",
        "contested by two labels of one source event at the same second: adjudicated like any other contest",
        two_at_once,
        adjudicated("decline"),
        ruling("decline", 35),
    )
    vec(
        "one_event_same_second_then_correction",
        "a later settled outcome of the source event replaces both labels it reported at the same second",
        [*two_at_once, settled("e1", "refer", 20)],
        observed("refer"),
    )
    vec(
        "corrected_to_two_labels_in_one_second",
        "two corrections at the same second replace the earlier label and contest the unit; the earlier one does not "
        "return",
        [settled("e1", "approve", 5), settled("e1", "decline", 12), settled("e1", "refer", 12)],
        UNRULED,
    )
    vec(
        "one_event_same_second_another_event_agrees_with_one",
        "another source event that agrees with one of two labels reported at the same second does not decide between "
        "them",
        [*two_at_once, settled("e2", "approve", 5, "bureau")],
        UNRULED,
    )

    # adjudication
    dispute = [settled("e1", "approve", 5), settled("e2", "decline", 12, "bureau")]
    vec(
        "adjudicated",
        "contested, and the adjudication was received in its period: the adjudicated label",
        dispute,
        adjudicated("approve"),
        ruling("approve", 35),
    )
    vec(
        "adjudicated_at_the_deadline",
        "an adjudication received at exactly the horizon + adjudication_days counts",
        dispute,
        adjudicated("approve"),
        ruling("approve", DEADLINE),
    )
    vec(
        "adjudicated_late",
        "an adjudication received one second after the adjudication period is ignored",
        dispute,
        UNRULED,
        ruling("approve", DEADLINE + SECOND),
    )
    vec(
        "adjudicated_then_correction_after_the_horizon",
        "an outcome after the horizon is ignored, so the unit stays contested and the adjudicated label stands",
        [*dispute, settled("e1", "decline", 36)],
        adjudicated("approve"),
        ruling("approve", 35),
    )
    vec(
        "adjudicated_then_correction_ends_the_contest",
        "the label is resolved at the horizon: a correction by then left every latest label in agreement, so the unit "
        "is not contested and the earlier adjudication is not used",
        [*dispute, settled("e2", "approve", 20, "bureau")],
        observed("approve"),
        ruling("decline", 15),
    )

    # the window
    vec(
        "outcome_at_the_horizon",
        "an outcome received at exactly the horizon counts",
        [settled("e1", "approve", HORIZON)],
        observed("approve"),
    )
    vec(
        "outcome_after_the_horizon",
        "an outcome received one second after the horizon is ignored, though its event time is before it",
        [settled("e1", "approve", HORIZON + SECOND, event_day=10)],
        NO_LABEL,
    )
    vec(
        "correction_after_the_horizon",
        "a correction received after the horizon is ignored: the earlier label stands",
        [settled("e1", "approve", 5), settled("e1", "decline", 31)],
        observed("approve"),
    )
    vec(
        "disagreeing_event_after_the_horizon",
        "another source event received after the horizon is ignored: the unit is not contested",
        [settled("e1", "approve", 5), settled("e2", "decline", 31, "bureau")],
        observed("approve"),
    )
    vec(
        "outcome_at_the_decision",
        "an outcome counts only when received after the decision",
        [settled("e1", "approve", 0)],
        NO_LABEL,
    )
    vec("no_outcome", "no outcome was recorded by the horizon: no label", [], NO_LABEL)

    # read too early
    vec("immature", "read before the horizon: not resolved yet", [settled("e1", "approve", 5)], IMMATURE, read=20)
    vec("immature_no_outcome", "read before the horizon with no outcome: not resolved yet", [], IMMATURE, read=20)
    vec(
        "immature_awaiting_adjudication",
        "contested and read inside the adjudication period, with no adjudication yet: not resolved yet",
        dispute,
        IMMATURE,
        read=35,
    )
    return out


def text() -> str:
    doc = {
        "format": "decision-cert.outcome-rule-vectors.v1",
        "rule": "spec/decision-certificate.v1.6.md §1.1, the label-resolution contract",
        "options": ["approve", "decline", "refer"],
        "vectors": vectors(),
    }
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare with the committed file instead of writing")
    args = ap.parse_args(argv)
    want = text()
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != want:
            print(f"stale: {OUT.name}", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(want, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
