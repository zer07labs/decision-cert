"""The v1.6 crossing (spec v1.6 §1.3): whether one class's test supermartingale crossed 1/δ_c.

The recipe uses only IEEE-754 double addition, subtraction, multiplication and division, in the order the spec
states, with exact power-of-two renormalisation. So it gives the same bits in every conforming implementation; no
logarithm or exponential (whose rounding differs between maths libraries) is involved. The Rust crate's
`sequential::crossed` is the same recipe, and the two must agree on every input.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import itertools
import math
from collections.abc import Mapping
from typing import Any

GRID = 20  # q_j = alpha * j / GRID, j = 1 .. GRID - 1 (spec v1.6 §1.3)
MAX_TESTED = 1_000_000_000  # the largest n of one class (spec v1.6 §2)
_MAX_COUNT = 2**53 - 1
# The least alpha, per-class level delta_c and tail_level a v1.6 certificate may carry (spec v1.6 §2.7): below it,
# 19 / level or the tail's ratio can leave binary64's range and the recipe is undefined.
MIN_LEVEL = 1e-12


def _level_ok(x: float) -> bool:
    return MIN_LEVEL <= x < 1.0


_UP = 18446744073709551616.0  # 2^64
_DOWN = 1.0 / 18446744073709551616.0  # 2^-64, exact

Scaled = tuple[float, int]  # (m, k): the value m * 2^k, m in [1, 2^64), k a multiple of 64


def _norm(m: float, k: int) -> Scaled:
    while m >= _UP:
        m *= _DOWN
        k += 64
    while m < 1.0:
        m *= _UP
        k -= 64
    return m, k


def _mul(a: Scaled, b: Scaled) -> Scaled:
    return _norm(a[0] * b[0], a[1] + b[1])


def _pow(base: float, exp: int) -> Scaled:
    """base^exp for base > 0 by squaring from the lowest bit, renormalising after every product."""
    result: Scaled = (1.0, 0)
    sq = _norm(base, 0)
    while exp > 0:
        if exp & 1:
            result = _mul(result, sq)
        exp >>= 1
        if exp > 0:
            sq = _mul(sq, sq)
    return result


def _sum(terms: list[Scaled]) -> Scaled:
    """Steps 3 of the recipe: the terms aligned to the largest exponent and added in order."""
    top = max(k for _, k in terms)
    total = 0.0
    for m, k in terms:
        while k < top and m != 0.0:  # m is 0 after at most 18 steps and stays 0: the same bits (spec §1.3, step 3)
            m *= _DOWN
            k += 64
        total += m
    return _norm(total, top)


def mixture(n: int, errors: int, alpha: float) -> Scaled:
    """19 · E_n: the sum over j = 1..19 of (j/20)^e · ((1 - alpha·j/20)/(1 - alpha))^(n - e), scaled."""
    terms = []
    den = 1.0 - alpha
    for j in range(1, GRID):
        r = float(j) / float(GRID)
        a = (alpha * float(j)) / float(GRID)
        b = (1.0 - a) / den
        terms.append(_mul(_pow(r, errors), _pow(b, n - errors)))
    return _sum(terms)


def tail_mixture(n: int, errors: int, alpha: float) -> Scaled:
    """19 · M: the tail monitor's sum over j = 1..19 of (q'_j/alpha)^e · ((1 - q'_j)/(1 - alpha))^(n - e), with
    q'_j = alpha + (1 - alpha)·j/20 (spec v1.6 §1.3, the tail monitor), scaled."""
    terms = []
    for j in range(1, GRID):
        r = (alpha + ((1.0 - alpha) * float(j)) / float(GRID)) / alpha
        b = float(GRID - j) / float(GRID)
        terms.append(_mul(_pow(r, errors), _pow(b, n - errors)))
    return _sum(terms)


def _at_least(s: Scaled, level: float) -> bool:
    t = _norm(float(GRID - 1) / level, 0)
    return s[1] > t[1] or (s[1] == t[1] and s[0] >= t[0])


def crossed(n: int, errors: int, alpha: float, delta_c: float) -> bool:
    """Whether the class's mixture is at least 1/δ_c: 19 · E_n ≥ 19 / δ_c, compared exactly in scaled form."""
    if not (0 <= errors <= n <= MAX_TESTED) or not _level_ok(alpha) or not _level_ok(delta_c):
        raise ValueError("crossed needs 0 <= errors <= n <= 10^9, alpha and delta_c in [10^-12, 1)")
    return _at_least(mixture(n, errors, alpha), delta_c)


def tail_trips(n: int, errors: int, alpha: float, level: float) -> bool:
    """Whether the tail monitor trips on n resolved tail units with `errors` errors: 19 · M ≥ 19 / level."""
    if not (0 <= errors <= n <= _MAX_COUNT) or not _level_ok(alpha) or not _level_ok(level):
        raise ValueError("tail_trips needs 0 <= errors <= n <= 2^53 - 1, alpha and level in [10^-12, 1)")
    return _at_least(tail_mixture(n, errors, alpha), level)


# ---------- the exploration draw (spec v1.6 §1.7) ----------

EXPLORE_COMMIT_PREFIX = b"seam.gate.explore.v1\n"  # the salt commitment's domain-separation prefix
BUCKET_MSG_PREFIX = b"bp2\n"  # the draw's message prefix (bucket_version bp2)
BUCKETS = 10_000


def _salt_bytes(salt: str) -> bytes:
    if len(salt) != 64 or any(ch not in "0123456789abcdef" for ch in salt):
        raise ValueError("salt must be 64 lowercase hex characters (32 bytes)")
    return bytes.fromhex(salt)


def salt_commitment(salt: str) -> str:
    """`sha256:` + hex SHA-256(`"seam.gate.explore.v1" 0x0A` ‖ salt bytes), the commitment sealed at READY."""
    return "sha256:" + hashlib.sha256(EXPLORE_COMMIT_PREFIX + _salt_bytes(salt)).hexdigest()


def explore_bucket(salt: str, experiment_id: str, unit: str) -> int:
    """A unit's bp2 bucket: the first eight bytes of HMAC-SHA-256(salt, `"bp2" 0x0A` ‖ experiment_id ‖ `0x0A` ‖
    unit), big-endian, modulo 10000 (spec v1.6 §1.7). The unit is selected when the bucket is below the rate in
    basis points."""
    msg = BUCKET_MSG_PREFIX + experiment_id.encode() + b"\n" + unit.encode()
    d = hmac.new(_salt_bytes(salt), msg, hashlib.sha256).digest()
    return int.from_bytes(d[:8], "big") % BUCKETS


def rate_bp(rate: float) -> int | None:
    """The whole number of basis points r with rate = r / 10000 (one IEEE division), 1 <= r <= 9999, or None."""
    r = math.floor(rate * 10000.0 + 0.5)
    return r if 1 <= r <= 9999 and float(r) / 10000.0 == rate else None


# ---------- the checks of spec v1.6 §2.7 beyond the schema (the crate's `sequential::check`) ----------

_SOURCE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_TABLE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/-")


def _record_ref_ok(s: str) -> bool:
    """`<source>:sha256:<64 lowercase hex>`, `<source>` 1 to 32 of `a-z 0-9 -` starting with a letter."""
    source, sep, hexpart = s.partition(":sha256:")
    return (
        bool(sep)
        and 1 <= len(source) <= 32
        and "a" <= source[0] <= "z"
        and set(source) <= _SOURCE_CHARS
        and len(hexpart) == 64
        and all(ch in "0123456789abcdef" for ch in hexpart)
    )


def _hex64(s: str) -> bool:
    return len(s) == 64 and all(ch in "0123456789abcdef" for ch in s)


def _outcome_source_ok(o: Mapping[str, Any] | None) -> bool:
    if o is None:
        return True
    t, sid = o["table"], o["snapshot_id"]
    digits = sid[1:] if sid.startswith("-") else sid
    return (
        1 <= len(t) <= 256
        and set(t) <= _TABLE_CHARS
        and 1 <= len(digits) <= 19
        and all("0" <= ch <= "9" for ch in digits)
    )


def check(c: Mapping[str, Any]) -> str | None:
    """The reason a v1.6 certificate fails spec v1.6 §2.7 beyond the schema and v1.5's checks, or None. Same
    checks, order and messages as the crate's `sequential::check`."""
    from ._verify import STATUSES, _sha256_ok, _tenant_ok, timestamp

    s = c.get("sequential")
    if s is None:
        return "a v1.6 certificate needs sequential"
    a = c.get("automated")
    automated_ok = (
        a is not None
        and a["ucb"] is None
        and a["realized_band"] == c["realized_band"]
        and "loss_sum" in a
        and a["loss_sum"] is None
        and "realized_cost" in a
        and a["realized_cost"] is None
    )
    if (
        c["n_cal"] != c["n"]
        or c["n_temperature"] != 0
        or c["split"]["method"] != "time"
        or c["split"]["seed"] is not None
        or c["ucb"] is not None
        or c["segments"]
        or c.get("cost", 0) is not None
        or c.get("pvalue", 0) is not None
        or c.get("loss_sum", 0) is not None
        or c.get("realized_cost", 0) is not None
        or c["abstain_below"] > 1.0
        or not automated_ok
    ):
        return (
            "a v1.6 certificate has n_cal = n, n_temperature 0, split time with no seed, ucb null, no segments, "
            "null cost fields, abstain_below at most 1, and automated with ucb null and the top-level realized_band"
        )
    window = c["window"]
    if window is None:
        return "a v1.6 certificate has a window"
    if not all(_tenant_ok(x) for x in (s["flow"], s["env"], s["attempt"])):
        return "flow, env and attempt must be 1 to 128 characters of A-Z a-z 0-9 . _ : -"
    p = s["preregistration"]
    rec = s["reconciliation"]
    if not all(_sha256_ok(x) for x in (p["digest"], p["config_digest"], rec["health_digest"])):
        return "preregistration digest and config_digest, and reconciliation health_digest, must be sha256:<64 hex>"
    auto = list(c.get("automate_options") or [])
    cl = p["classes"]
    by, fld, vals = cl["by"], cl["field"], cl["values"]
    values: list[str | None]
    if by == "none" and fld is None and not vals:
        values = [None]
    elif by == "option" and fld is None and list(vals) == auto:
        values = list(vals)
    elif (
        by == "segment"
        and fld is not None
        and fld != ""
        and vals
        and all(v != "" for v in vals)
        and all(x.encode() < y.encode() for x, y in itertools.pairwise(vals))
    ):
        values = list(vals)
    else:
        return (
            "classes must be none (no field, no values), option (no field, values equal to automate_options) or "
            "segment (a field and distinct non-empty values, sorted bytewise)"
        )
    rate = p["exploration_rate"]
    exploring = p["basis"] == "exploration"
    basis_ok = (exploring and 0.0 < rate < 1.0) or (p["basis"] == "ground_truth" and 0.0 <= rate < 1.0)
    rule = p["no_news_rule"]
    elig = p["eligibility"]
    lim = p["limits"]
    if (
        not basis_ok
        or p["interim_rule"] not in ("own_rule", "follow_model", "escalate", "refuse")
        or p["stopping_rule"] != "every_class_crosses"
        or p["model_verification"] not in ("recompute", "receipt")
        or not 1 <= p["label_horizon_days"] <= 3650
        or not 1 <= p["ttl_days"] <= 3650
        or not 1 <= p["min_weekly_cycles"] <= 520
        or (rule is not None and rule["label"] not in c["options"])
        or not all(_tenant_ok(x) for x in elig)
        or not all(x.encode() < y.encode() for x, y in itertools.pairwise(elig))
        or lim["unclassifiable"] > _MAX_COUNT
        or lim["lost_draws"] > _MAX_COUNT
    ):
        return (
            "preregistration out of range: basis and exploration_rate, interim_rule, stopping_rule, "
            "model_verification, label_horizon_days, ttl_days, min_weekly_cycles, a no_news_rule label that is not "
            "an option, eligibility not distinct reference strings sorted bytewise, or limits above 2^53 - 1"
        )
    obs = rule["observable_options"] if rule is not None else []
    budget = p["pause_budget"]
    recompute = p["model_verification"] == "recompute"
    if (
        (rule is not None and (not obs or not all(o in c["options"] for o in obs)))
        or not all(x.encode() < y.encode() for x, y in itertools.pairwise(obs))
        or not 0 <= p["adjudication_days"] <= 365
        or not 7 <= p["max_window_days"] <= 3650
        or p["max_window_days"] < 7 * p["min_weekly_cycles"]
        or any(lim[k] > _MAX_COUNT for k in ("duplicates", "pre_known", "erased"))
        or budget["count"] > _MAX_COUNT
        or budget["seconds"] > _MAX_COUNT
        or p["fidelity_sample"] > _MAX_COUNT
        or (recompute and p["fidelity_sample"] < 1)
        or (not recompute and p["fidelity_sample"] != 0)
        or not _level_ok(p["tail_level"])
    ):
        return (
            "preregistration out of range: no_news_rule observable_options not distinct options sorted bytewise, "
            "adjudication_days, max_window_days (7 to 3650 and at least 7 min_weekly_cycles), limits or pause_budget "
            "above 2^53 - 1, fidelity_sample (at least 1 under recompute, 0 under receipt) or tail_level"
        )
    ex = p["exploration"]
    w = p["resolution_window_hours"]
    if exploring:
        if (
            ex is None
            or w is None
            or not 1 <= w <= 87600
            or w > 24 * p["label_horizon_days"]
            or rate_bp(rate) is None
            or not _tenant_ok(ex["experiment_id"])
            or ex["bucket_version"] != "bp2"
            or ex["unit"] != "decision"
            or ex["unit_source"] not in ("decision_id", "business_event_id")
            or (ex["unit_key_id"] is None) != (ex["unit_source"] == "decision_id")
            or (ex["unit_key_id"] is not None and not _tenant_ok(ex["unit_key_id"]))
            or not _sha256_ok(ex["salt_commitment"])
        ):
            return (
                "under exploration: exploration (experiment_id, bucket_version bp2, unit decision, unit_source "
                "decision_id with unit_key_id null or business_event_id with unit_key_id a reference, "
                "salt_commitment), resolution_window_hours from 1 to 24 times "
                "label_horizon_days, and exploration_rate a whole number of basis points"
            )
        salt = ex["salt"]
        if salt is None or not _hex64(salt):
            return "an exploration certificate reveals its salt: 64 lowercase hex"
        if salt_commitment(salt) != ex["salt_commitment"]:
            return "the revealed salt does not match salt_commitment (spec v1.6 §1.7)"
    elif ex is not None or w is not None:
        return "under ground_truth, exploration and resolution_window_hours are null"
    delta = c["delta"] if c["delta"] is not None else 0.0
    delta_c = delta / float(len(values))
    if not _level_ok(c["alpha"]) or not _level_ok(delta_c):
        return "alpha and delta / K must each be at least 10^-12 (spec v1.6 §2.7)"
    results = s["results"]
    if len(results) != len(values) or not all(r["value"] == v for r, v in zip(results, values, strict=False)):
        return "results must have one entry per pre-registered class, in order"
    total = 0
    for r in results:
        if (
            r["errors"] > r["n"]
            or r["n"] > MAX_TESTED
            or r["delta"] != delta_c
            or r["unsealed"] > r["n"]
            or sum(r["status"][k] for k in STATUSES) != r["n"] - r["unsealed"]
            or r["rescored"] > r["n"]
            or (p["model_verification"] == "receipt" and r["rescored"] != 0)
        ):
            return (
                "each result has errors at most n, n at most 10^9, delta equal to delta / K, a status count summing "
                "to n - unsealed, and rescored at most n (0 under a receipt release)"
            )
        total += r["n"]
    for r in results:
        if not crossed(r["n"], r["errors"], c["alpha"], delta_c):
            name = "(all)" if r["value"] is None else r["value"]
            return f"class {name} did not cross: its test supermartingale is below 1/delta_c (spec v1.6 §1.3)"
    unclass, draws, tail = rec["unclassifiable"], rec["draws"], rec["tail"]
    lost = draws["lost"]
    if (
        unclass > lim["unclassifiable"]
        or any(unclass + lost > r["errors"] for r in results)
        or any(r["unsealed"] < lost for r in results)
        or draws["answered"] != draws["sealed"] + draws["unsealed"]
        or draws["answered"] > _MAX_COUNT
        or lost > lim["lost_draws"]
        or rec["duplicates"] > lim["duplicates"]
        or rec["pre_known"] > lim["pre_known"]
        or rec["erased"] > lim["erased"]
        or rec["rescored_untested"] > _MAX_COUNT
        or rec["fidelity_checked"] != p["fidelity_sample"]
        or rec["fidelity_checked"] > c["n"]
        or (not recompute and (rec["rescored_untested"] != 0 or rec["fidelity_checked"] != 0))
        or rec["pauses"]["count"] > budget["count"]
        or rec["pauses"]["seconds"] > budget["seconds"]
        or tail["decided"] > _MAX_COUNT
        or tail["selected"] > _MAX_COUNT
        or sum(tail["status"][k] for k in STATUSES) > tail["selected"]
        or tail["errors"] > tail["resolved"]
        or tail["resolved"] > _MAX_COUNT
    ):
        return (
            "reconciliation: unclassifiable, duplicates, pre_known and erased at most their limits, unclassifiable "
            "plus lost draws at most every class's errors and lost draws at most every class's unsealed, draws "
            "answered = sealed + unsealed, lost draws at most their limit, rescored_untested and fidelity_checked 0 "
            "under receipt, fidelity_checked equal to fidelity_sample and at most n, pauses within pause_budget, "
            "the tail's status count at most its selected units and its errors at most its resolved units"
        )
    if tail_trips(tail["resolved"], tail["errors"], c["alpha"], p["tail_level"]):
        return "the tail monitor tripped on the tail's resolved units: issuance is refused (spec v1.6 §1.3, §1.6)"
    rr = s["record_range"]
    if not _record_ref_ok(rr["first"]) or not _record_ref_ok(rr["last"]):
        return "record_range first and last must be <source>:sha256:<64 hex>"
    if not _outcome_source_ok(rr["outcome_source"]):
        return (
            "record_range outcome_source must be a table of 1 to 256 of A-Z a-z 0-9 . _ : / - and a decimal snapshot_id"
        )
    tested = rr["tested"]
    if (
        rr["decided"] != c["n"]
        or c["audit"]["n"] != tested
        or tested > _MAX_COUNT
        or rec["pre_known"] > tested
        or rec["erased"] > tested
        or total != tested + (len(values) - 1) * (unclass + lost)
        or rr["revision_from"] > rr["revision_to"]
        or rr["revision_to"] > _MAX_COUNT
    ):
        return (
            "record_range: decided equals n, tested equals audit.n and is at least pre_known and erased, the results' "
            "n sum to tested plus (K - 1) (unclassifiable + lost draws), and revision_from at most revision_to"
        )
    labels = s["labels"]
    lb, lr = labels["basis"], labels["resolution"]
    if (
        lb["ground_truth"] + lb["action_conditional"] + lb["decider_choice"] != tested
        or lr["observed"] + lr["no_news"] + lr["missing_as_error"] + lr["not_executed"] != tested
        or lb["decider_choice"] != 0
        or (not exploring and lb["action_conditional"] != 0)
        or (rule is None and lr["no_news"] != 0)
        or labels["adjudicated"] > labels["contested"]
        or labels["contested"] > tested
        or labels["contested"] - labels["adjudicated"] > lr["missing_as_error"]
    ):
        return (
            "labels: each group sums to tested, decider_choice is 0, no action_conditional under ground_truth, no "
            "no_news without a no-news rule, and adjudicated <= contested <= tested with the unadjudicated ones "
            "at most missing_as_error"
        )
    if not exploring and (
        lr["not_executed"] != 0
        or any(r["status"]["explore_refused"] or r["status"]["explore_prepared"] for r in results)
        or tail["status"]["explore_refused"]
        or tail["status"]["explore_prepared"]
        or any(draws[k] for k in ("answered", "sealed", "unsealed", "lost"))
        or any(r["unsealed"] for r in results)
        or tail["selected"] != 0
    ):
        return (
            "under ground_truth: no not_executed, no explore_refused or explore_prepared units, no draws, no unsealed "
            "units and no selected tail units"
        )
    audit = c["audit"]
    if exploring:
        audit_ok = audit["mode"] == "sample" and audit["rate"] == rate and audit["propensity_logged"]
    else:
        audit_ok = audit["mode"] == "full-label" and audit["rate"] == 1.0 and not audit["propensity_logged"]
    if not audit_ok:
        return (
            "audit must be sample at the exploration rate with propensity logged under exploration, full-label at "
            "rate 1 without under ground_truth"
        )
    dates = (window["start"], window["end"], rr["cutoff"], p["sealed_at"], c["fitted_at"], c["expires_at"])
    if any(isinstance(d, str) and len(d) == 20 and d[17:19] == "60" for d in dates):
        return "a v1.6 date has no leap second (seconds 60) (spec v1.6 §2.7)"
    start, end, cutoff, sealed, fitted, expires = (timestamp(d) for d in dates)
    wait = dt.timedelta(hours=w or 0) + dt.timedelta(days=p["label_horizon_days"] + p["adjudication_days"])
    if (
        sealed > start
        or start > end
        or _add(end, wait) is None
        or _add(end, wait) > cutoff  # type: ignore[operator]
        or cutoff > fitted
        or end - start < dt.timedelta(days=7 * p["min_weekly_cycles"])
        or end - start > dt.timedelta(days=p["max_window_days"])
        or rec["pauses"]["seconds"] > int((end - start).total_seconds())
    ):
        return (
            "dates: sealed_at <= window.start <= window.end, window.end + resolution window + label_horizon_days + "
            "adjudication_days <= cutoff <= fitted_at, the window spans min_weekly_cycles weeks and at most "
            "max_window_days, and the paused seconds fit in it"
        )
    if _add(cutoff, dt.timedelta(days=p["ttl_days"])) != expires:
        return "expires_at must be record_range.cutoff + ttl_days days"
    return None


def _add(t: dt.datetime, d: dt.timedelta) -> dt.datetime | None:
    """t + d, or None when the sum is past 9999-12-31T23:59:59Z, which no v1.6 date can be (spec v1.6 §2.7)."""
    try:
        return t + d
    except OverflowError:
        return None
