"""`decision-certificate.v1.7` (spec/decision-certificate.v1.7.md): the attempt's role, the champion a challenger
runs beside and what it changes (§1.1 to §1.4), the delta budget (§1.5), the checks beyond the schema (§2.5) and the
differences promotion compares (§4.2).

A v1.7 certificate is a v1.6 certificate with three more fields in `sequential`. They are read apart from the v1.6
block, so a v1.6 certificate parses, and is refused, exactly as before. The Rust crate's `challenger` module is the
same, check for check and message for message.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Mapping
from typing import Any

#: The `changes` a challenger may declare (spec v1.7 §1.4), sorted bytewise.
CHANGES = (
    "abstain_below",
    "alpha",
    "automate_options",
    "calibration_map",
    "classes",
    "configuration",
    "eligibility",
    "model_release",
    "rule",
)
#: The fields a v1.7 certificate adds to `sequential`, read apart from the v1.6 block.
FIELDS = ("role", "challenger", "budget")
#: The largest amount of the budget, in parts per million (spec v1.7 §2.4).
MAX_PPM = 999_999

_LEAP = "a v1.6 date has no leap second (seconds 60) (spec v1.6 §2.7)"


def _v16_timestamp(s: str) -> Any:
    from ._verify import Invalid, timestamp

    b = s.encode()  # bytes, as the crate counts them
    if len(b) == 20 and b[17:19] == b"60":
        raise Invalid(_LEAP)
    return timestamp(s)


def check(c: Mapping[str, Any]) -> str | None:
    """The checks of spec v1.7 §2.5, after every v1.6 check: the message of the first that fails, or None."""
    from ._verify import SPEC_V1_6, SPEC_V1_7, _model_id_ok, _sha256_ok, _tenant_ok

    a = c.get("attempt_role")
    if a is None:
        return "a v1.7 certificate needs role, challenger and budget in sequential"
    s = c["sequential"]
    ch = a["challenger"]
    if not ((a["role"] == "standalone" and ch is None) or (a["role"] == "challenger" and ch is not None)):
        return "role must be standalone with challenger null, or challenger with a challenger object"
    b = a["budget"]
    if (
        not 1 <= b["window_days"] <= 3650
        or not 1 <= b["total_ppm"] <= MAX_PPM
        or b["spent_ppm"] > MAX_PPM
        or not 1 <= b["debit_ppm"] <= MAX_PPM
    ):
        return "budget: window_days 1 to 3650, total_ppm and debit_ppm 1 to 999999, spent_ppm 0 to 999999"
    if c["delta"] != b["debit_ppm"] / 1e6 or b["spent_ppm"] + b["debit_ppm"] > b["total_ppm"]:
        return "budget: delta must be debit_ppm / 10^6, and spent_ppm + debit_ppm at most total_ppm (spec v1.7 §2.5)"
    if ch is None:
        return None
    changes = ch["changes"]
    if not all(x in CHANGES for x in changes) or not all(
        x.encode() < y.encode() for x, y in itertools.pairwise(changes)
    ):
        return "challenger changes must be distinct names of spec v1.7 §1.4, sorted bytewise"
    cp = ch["champion"]
    forms = (
        _sha256_ok(cp["certificate_id"])
        and _sha256_ok(cp["preregistration_digest"])
        and cp["spec"] in (SPEC_V1_6, SPEC_V1_7)
        and _tenant_ok(cp["attempt"])
        and (cp["experiment_id"] is None or _tenant_ok(cp["experiment_id"]))
        and _model_id_ok(cp["model_id"])
        and (cp["manifest_hash"] is None or _sha256_ok(cp["manifest_hash"]))
    )
    if not forms:
        return (
            "challenger champion: certificate_id and preregistration_digest sha256:<64 hex>, spec v1.6 or v1.7, "
            "attempt and experiment_id 1 to 128 characters of A-Z a-z 0-9 . _ : -, model_id "
            "<backend>/<model>@<version>, manifest_hash sha256:<64 hex> or null"
        )
    p = s["preregistration"]
    if _v16_timestamp(p["sealed_at"]) >= _v16_timestamp(cp["expires_at"]):
        return "a challenger is pre-registered before its champion's expires_at (spec v1.7 §2.5)"
    if s["attempt"] == cp["attempt"] or p["digest"] == cp["preregistration_digest"]:
        return "a challenger's attempt and pre-registration differ from its champion's"
    e = p["exploration"]
    if e is not None and cp["experiment_id"] is not None and e["experiment_id"] == cp["experiment_id"]:
        return "a challenger's experiment_id differs from its champion's (spec v1.6 §1.7)"
    new_release = c["model_id"] != cp["model_id"] or c["manifest_hash"] != cp["manifest_hash"]
    if new_release != ("model_release" in changes):
        return (
            "challenger changes list model_release exactly when model_id or manifest_hash differs from the champion's"
        )
    return None


def debit_ppm(delta: float) -> int:
    """A v1.6 attempt's debit in the account: the least whole number of parts per million whose binary64 quotient by
    10^6 is at least its `delta` (spec v1.7 §1.5)."""
    d = int(min(max(math.ceil(delta * 1e6), 0), 1_000_000))
    while d / 1e6 < delta and d < 1_000_000:
        d += 1
    while d > 0 and (d - 1) / 1e6 >= delta:
        d -= 1
    return d


def differences(
    challenger: tuple[Mapping[str, Any], Mapping[str, Any]], champion: tuple[Mapping[str, Any], Mapping[str, Any]]
) -> list[tuple[str, bool]]:
    """The two certificates' differences in each named change of spec v1.7 §1.4 but `configuration`, in `CHANGES`
    order: (name, differs). Each pair is (typed, raw)."""
    from ._verify import canonical

    (a, av), (b, bv) = challenger, champion
    pa, pb = a["sequential"]["preregistration"], b["sequential"]["preregistration"]
    return [
        ("abstain_below", a["abstain_below"] != b["abstain_below"]),
        ("alpha", a["alpha"] != b["alpha"]),
        ("automate_options", a.get("automate_options") != b.get("automate_options")),
        ("calibration_map", canonical(av["calibration_map"]) != canonical(bv["calibration_map"])),
        (
            "classes",
            canonical(av["sequential"]["preregistration"]["classes"])
            != canonical(bv["sequential"]["preregistration"]["classes"]),
        ),
        ("eligibility", pa["eligibility"] != pb["eligibility"]),
        ("model_release", a["model_id"] != b["model_id"] or a["manifest_hash"] != b["manifest_hash"]),
        ("rule", canonical(av["rule"]) != canonical(bv["rule"])),
    ]
