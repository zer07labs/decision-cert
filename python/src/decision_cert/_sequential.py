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

_MAX_COUNT = 2**53 - 1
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
            or not _sha256_ok(ex["salt_commitment"])
        ):
            return (
                "under exploration: exploration (experiment_id, bucket_version bp2, unit decision, unit_source "
                "decision_id or business_event_id, salt_commitment), resolution_window_hours from 1 to 24 times "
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
    results = s["results"]
    if len(results) != len(values) or not all(r["value"] == v for r, v in zip(results, values, strict=False)):
        return "results must have one entry per pre-registered class, in order"
    total = 0
    for r in results:
        if (
            r["errors"] > r["n"]
            or r["n"] > MAX_TESTED
            or r["delta"] != delta_c
            or sum(r["status"][k] for k in STATUSES) != r["n"]
            or r["rescored"] > r["n"]
            or (p["model_verification"] == "receipt" and r["rescored"] != 0)
        ):
            return (
                "each result has errors at most n, n at most 10^9, delta equal to delta / K, a status count summing "
                "to n, and rescored at most n (0 under a receipt release)"
            )
        total += r["n"]
    for r in results:
        if not crossed(r["n"], r["errors"], c["alpha"], delta_c):
            name = "(all)" if r["value"] is None else r["value"]
            return f"class {name} did not cross: its test supermartingale is below 1/delta_c (spec v1.6 §1.3)"
    unclass, draws, tail = rec["unclassifiable"], rec["draws"], rec["tail"]
    if (
        unclass > lim["unclassifiable"]
        or any(unclass > r["errors"] for r in results)
        or draws["answered"] != draws["sealed"] + draws["unsealed"]
        or draws["answered"] > _MAX_COUNT
        or draws["lost"] > lim["lost_draws"]
        or tail["decided"] > _MAX_COUNT
        or tail["selected"] > _MAX_COUNT
        or sum(tail["status"][k] for k in STATUSES) != tail["selected"]
    ):
        return (
            "reconciliation: unclassifiable at most its limit and every class's errors, draws answered = sealed + "
            "unsealed, lost draws at most their limit, and the tail's status count summing to its selected units"
        )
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
        or total != tested + (len(values) - 1) * unclass
        or rr["revision_from"] > rr["revision_to"]
        or rr["revision_to"] > _MAX_COUNT
    ):
        return (
            "record_range: decided equals n, tested equals audit.n, the results' n sum to tested plus (K - 1) "
            "unclassifiable, and revision_from at most revision_to"
        )
    lb, lr = s["labels"]["basis"], s["labels"]["resolution"]
    if (
        lb["ground_truth"] + lb["action_conditional"] + lb["decider_choice"] != tested
        or lr["observed"] + lr["no_news"] + lr["missing_as_error"] + lr["not_executed"] != tested
        or lb["decider_choice"] != 0
        or (not exploring and lb["action_conditional"] != 0)
        or (rule is None and lr["no_news"] != 0)
    ):
        return (
            "labels: each group sums to tested, decider_choice is 0, no action_conditional under ground_truth, and "
            "no no_news without a no-news rule"
        )
    if not exploring and (
        lr["not_executed"] != 0
        or any(r["status"]["explore_refused"] or r["status"]["explore_prepared"] for r in results)
        or tail["status"]["explore_refused"]
        or tail["status"]["explore_prepared"]
        or any(draws[k] for k in ("answered", "sealed", "unsealed", "lost"))
        or tail["selected"] != 0
    ):
        return (
            "under ground_truth: no not_executed, no explore_refused or explore_prepared units, no draws and no "
            "selected tail units"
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
    start, end = timestamp(window["start"]), timestamp(window["end"])
    cutoff, sealed = timestamp(rr["cutoff"]), timestamp(p["sealed_at"])
    fitted, expires = timestamp(c["fitted_at"]), timestamp(c["expires_at"])
    wait = dt.timedelta(hours=w or 0) + dt.timedelta(days=p["label_horizon_days"])
    if (
        sealed > start
        or start > end
        or end + wait > cutoff
        or cutoff > fitted
        or end - start < dt.timedelta(days=7 * p["min_weekly_cycles"])
    ):
        return (
            "dates: sealed_at <= window.start <= window.end, window.end + resolution window + label_horizon_days <= "
            "cutoff <= fitted_at, and the window spans min_weekly_cycles weeks"
        )
    if expires != cutoff + dt.timedelta(days=p["ttl_days"]):
        return "expires_at must be record_range.cutoff + ttl_days days"
    return None
