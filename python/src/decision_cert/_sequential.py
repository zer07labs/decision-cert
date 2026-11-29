"""The v1.6 crossing (spec v1.6 §1.3): whether one class's test supermartingale crossed 1/δ_c.

The recipe uses only IEEE-754 double addition, subtraction, multiplication and division, in the order the spec
states, with exact power-of-two renormalisation. So it gives the same bits in every conforming implementation; no
logarithm or exponential (whose rounding differs between maths libraries) is involved. The Rust crate's
`sequential::crossed` is the same recipe, and the two must agree on every input.
"""

from __future__ import annotations

import datetime as dt
import itertools
from collections.abc import Mapping
from typing import Any

GRID = 20  # q_j = alpha * j / GRID, j = 1 .. GRID - 1 (spec v1.6 §1.3)
MAX_TESTED = 1_000_000_000  # the largest n of one class (spec v1.6 §2)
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


def mixture(n: int, errors: int, alpha: float) -> Scaled:
    """19 · E_n: the sum over j = 1..19 of (j/20)^e · ((1 - alpha·j/20)/(1 - alpha))^(n - e), scaled."""
    terms = []
    den = 1.0 - alpha
    for j in range(1, GRID):
        r = float(j) / float(GRID)
        a = (alpha * float(j)) / float(GRID)
        b = (1.0 - a) / den
        terms.append(_mul(_pow(r, errors), _pow(b, n - errors)))
    top = max(k for _, k in terms)
    total = 0.0
    for m, k in terms:
        while k < top and m != 0.0:  # m is 0 after at most 18 steps and stays 0: the same bits (spec §1.3, step 3)
            m *= _DOWN
            k += 64
        total += m
    return _norm(total, top)


def crossed(n: int, errors: int, alpha: float, delta_c: float) -> bool:
    """Whether the class's mixture is at least 1/δ_c: 19 · E_n ≥ 19 / δ_c, compared exactly in scaled form."""
    if not (0 <= errors <= n <= MAX_TESTED) or not (0.0 < alpha < 1.0) or not (0.0 < delta_c < 1.0):
        raise ValueError("crossed needs 0 <= errors <= n <= 10^9, alpha and delta_c in (0, 1)")
    s = mixture(n, errors, alpha)
    t = _norm(float(GRID - 1) / delta_c, 0)
    return s[1] > t[1] or (s[1] == t[1] and s[0] >= t[0])


# ---------- the checks of spec v1.6 §2.6 beyond the schema (the crate's `sequential::check`) ----------

_MAX_COUNT = 2**53 - 1
_SOURCE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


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


def check(c: Mapping[str, Any]) -> str | None:
    """The reason a v1.6 certificate fails spec v1.6 §2.6 beyond the schema and v1.5's checks, or None. Same
    checks, order and messages as the crate's `sequential::check`."""
    from ._verify import _sha256_ok, _tenant_ok, timestamp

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
    if not _sha256_ok(p["digest"]) or not _sha256_ok(p["config_digest"]):
        return "preregistration digest and config_digest must be sha256:<64 hex>"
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
    basis_ok = (p["basis"] == "exploration" and 0.0 < rate < 1.0) or (
        p["basis"] == "ground_truth" and 0.0 <= rate < 1.0
    )
    rule = p["no_news_rule"]
    if (
        not basis_ok
        or p["interim_rule"] not in ("own_rule", "follow_model", "escalate", "refuse")
        or p["stopping_rule"] != "every_class_crosses"
        or not 1 <= p["label_horizon_days"] <= 3650
        or not 1 <= p["ttl_days"] <= 3650
        or not 1 <= p["min_weekly_cycles"] <= 520
        or (rule is not None and rule["label"] not in c["options"])
    ):
        return (
            "preregistration out of range: basis and exploration_rate, interim_rule, stopping_rule, "
            "label_horizon_days, ttl_days, min_weekly_cycles, or a no_news_rule label that is not an option"
        )
    delta = c["delta"] if c["delta"] is not None else 0.0
    delta_c = delta / float(len(values))
    results = s["results"]
    if len(results) != len(values) or not all(r["value"] == v for r, v in zip(results, values, strict=False)):
        return "results must have one entry per pre-registered class, in order"
    tested = 0
    for r in results:
        if r["errors"] > r["n"] or r["n"] > MAX_TESTED or r["delta"] != delta_c:
            return "each result has errors at most n, n at most 10^9, and delta equal to delta / K"
        tested += r["n"]
    for r in results:
        if not crossed(r["n"], r["errors"], c["alpha"], delta_c):
            name = "(all)" if r["value"] is None else r["value"]
            return f"class {name} did not cross: its test supermartingale is below 1/delta_c (spec v1.6 §1.3)"
    rr = s["record_range"]
    if not _record_ref_ok(rr["first"]) or not _record_ref_ok(rr["last"]):
        return "record_range first and last must be <source>:sha256:<64 hex>"
    if (
        rr["decided"] != c["n"]
        or rr["tested"] != tested
        or c["audit"]["n"] != tested
        or rr["revision_from"] > rr["revision_to"]
        or rr["revision_to"] > _MAX_COUNT
    ):
        return (
            "record_range: decided equals n, tested equals the results' n and audit.n, and revision_from at most "
            "revision_to"
        )
    lb, lr = s["labels"]["basis"], s["labels"]["resolution"]
    if (
        lb["ground_truth"] + lb["action_conditional"] + lb["decider_choice"] != tested
        or lr["observed"] + lr["no_news"] + lr["missing_as_error"] != tested
        or lb["decider_choice"] != 0
        or (p["basis"] == "ground_truth" and lb["action_conditional"] != 0)
        or (rule is None and lr["no_news"] != 0)
        or (rule is not None and lr["missing_as_error"] != 0)
    ):
        return (
            "labels: each group sums to tested, decider_choice is 0, no action_conditional under ground_truth, and "
            "no_news or missing_as_error as the no-news rule allows"
        )
    audit = c["audit"]
    if p["basis"] == "exploration":
        audit_ok = audit["mode"] == "sample" and audit["rate"] == rate and audit["propensity_logged"]
    else:
        audit_ok = audit["mode"] == "full-label" and audit["rate"] == 1.0 and not audit["propensity_logged"]
    if not audit_ok:
        return (
            "audit must be sample at the exploration rate with propensity logged under exploration, full-label at "
            "rate 1 without under ground_truth"
        )
    start, end = timestamp(window["start"]), timestamp(window["end"])
    cutoff, sealed = timestamp(rr["cutoff"]), timestamp(p["sealed_at"])
    fitted, expires = timestamp(c["fitted_at"]), timestamp(c["expires_at"])
    if (
        sealed > start
        or start > end
        or end + dt.timedelta(days=p["label_horizon_days"]) > cutoff
        or cutoff > fitted
        or end - start < dt.timedelta(days=7 * p["min_weekly_cycles"])
    ):
        return (
            "dates: sealed_at <= window.start <= window.end, window.end + label_horizon_days <= cutoff <= fitted_at, "
            "and the window spans min_weekly_cycles weeks"
        )
    if expires != cutoff + dt.timedelta(days=p["ttl_days"]):
        return "expires_at must be record_range.cutoff + ttl_days days"
    return None
