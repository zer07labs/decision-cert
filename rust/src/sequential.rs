//! `decision-certificate.v1.6` (spec/decision-certificate.v1.6.md): the `sequential` block, the
//! anytime-valid crossing of each class (§1.3) and the checks beyond the schema (§2.6).
//!
//! [`crossed`] is the spec's normative recipe: IEEE-754 binary64 `+ - * /` only, in a fixed order,
//! with exact power-of-two renormalisation, so it gives the same bits in this crate, its WebAssembly
//! build and the Python package. No logarithm or exponential is used: their rounding differs between
//! maths libraries.

use serde::Deserialize;
use time::Duration;

use crate::{nullable, tenant_ok, timestamp, CertError, Certificate};

/// The grid of §1.3: qⱼ = alpha · j / GRID for j = 1 .. GRID − 1.
pub const GRID: u32 = 20;
/// The largest `n` of one class (spec v1.6 §2.2).
pub const MAX_TESTED: u64 = 1_000_000_000;
/// The largest integer a count may be (2^53 − 1).
const MAX_COUNT: u64 = 9_007_199_254_740_991;
const UP: f64 = 18_446_744_073_709_551_616.0; // 2^64
const DOWN: f64 = 1.0 / 18_446_744_073_709_551_616.0; // 2^-64, exact

/// The `sequential` block of a v1.6 certificate (spec v1.6 §2.2).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Sequential {
    pub flow: String,
    pub env: String,
    pub attempt: String,
    pub preregistration: Preregistration,
    pub record_range: RecordRange,
    pub labels: Labels,
    pub results: Vec<ClassResult>,
}

/// The citation of the sealed pre-registration (spec v1.6 §2.3).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Preregistration {
    pub digest: String,
    pub config_digest: String,
    pub sealed_at: String,
    pub classes: Classes,
    pub basis: String,
    pub exploration_rate: f64,
    pub interim_rule: String,
    pub label_horizon_days: u32,
    #[serde(deserialize_with = "nullable")]
    pub no_news_rule: Option<NoNewsRule>,
    pub min_weekly_cycles: u32,
    pub ttl_days: u32,
    pub stopping_rule: String,
}

/// How records are put in classes (spec v1.6 §1.5): `none`, `option` or `segment`.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Classes {
    pub by: String,
    #[serde(deserialize_with = "nullable")]
    pub field: Option<String>,
    pub values: Vec<String>,
}

/// The label a record with no outcome by its horizon takes (spec v1.6 §2.3).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NoNewsRule {
    pub label: String,
}

/// The records the certificate was computed over (spec v1.6 §2.4).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecordRange {
    pub cutoff: String,
    pub revision_from: u64,
    pub revision_to: u64,
    pub first: String,
    pub last: String,
    pub decided: u64,
    pub tested: u64,
}

/// Label counts over the tested records (spec v1.6 §2.5).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    pub basis: LabelBasis,
    pub resolution: LabelResolution,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LabelBasis {
    pub ground_truth: u64,
    pub action_conditional: u64,
    pub decider_choice: u64,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LabelResolution {
    pub observed: u64,
    pub no_news: u64,
    pub missing_as_error: u64,
}

/// One pre-registered class's tested records, errors and level `δ_c` (spec v1.6 §2.2).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClassResult {
    #[serde(deserialize_with = "nullable")]
    pub value: Option<String>,
    pub n: u64,
    pub errors: u64,
    pub delta: f64,
}

/// A scaled value `m · 2^k`, `1 <= m < 2^64`, `k` a multiple of 64 (spec v1.6 §1.3).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Scaled {
    m: f64,
    k: i64,
}

fn norm(mut m: f64, mut k: i64) -> Scaled {
    while m >= UP {
        m *= DOWN;
        k += 64;
    }
    while m < 1.0 {
        m *= UP;
        k -= 64;
    }
    Scaled { m, k }
}

fn mul(a: Scaled, b: Scaled) -> Scaled {
    norm(a.m * b.m, a.k + b.k)
}

/// `base^exp`, `base > 0`, by squaring from the lowest bit (recipe step 1).
fn pow(base: f64, mut exp: u64) -> Scaled {
    let mut r = Scaled { m: 1.0, k: 0 };
    let mut s = norm(base, 0);
    while exp > 0 {
        if exp & 1 == 1 {
            r = mul(r, s);
        }
        exp >>= 1;
        if exp > 0 {
            s = mul(s, s);
        }
    }
    r
}

/// 19 · E_n, scaled (recipe steps 2 and 3).
fn mixture(n: u64, errors: u64, alpha: f64) -> Scaled {
    let den = 1.0 - alpha;
    let terms: Vec<Scaled> = (1..GRID)
        .map(|j| {
            let j = f64::from(j);
            let r = j / f64::from(GRID);
            let a = (alpha * j) / f64::from(GRID);
            let b = (1.0 - a) / den;
            mul(pow(r, errors), pow(b, n - errors))
        })
        .collect();
    let top = terms.iter().map(|t| t.k).max().unwrap_or(0);
    let mut total = 0.0;
    for t in &terms {
        let (mut m, mut k) = (t.m, t.k);
        // m is 0 after at most 18 steps and stays 0: stopping there gives the same bits (spec §1.3, step 3)
        while k < top && m != 0.0 {
            m *= DOWN;
            k += 64;
        }
        total += m;
    }
    norm(total, top)
}

/// Whether a class with `n` tested records and `errors` errors crossed at level `delta_c`: its
/// grid-mixture test supermartingale is at least `1 / delta_c` (spec v1.6 §1.3), by the spec's
/// recipe. None when the inputs are out of range (`errors <= n <= 10^9`, `alpha` and `delta_c` in
/// (0, 1)).
pub fn crossed(n: u64, errors: u64, alpha: f64, delta_c: f64) -> Option<bool> {
    let open = |x: f64| x > 0.0 && x < 1.0;
    if errors > n || n > MAX_TESTED || !open(alpha) || !open(delta_c) {
        return None;
    }
    let s = mixture(n, errors, alpha);
    let t = norm(f64::from(GRID - 1) / delta_c, 0);
    Some(s.k > t.k || (s.k == t.k && s.m >= t.m))
}

/// `<source>:sha256:<64 lowercase hex>`, `<source>` 1 to 32 of `a-z 0-9 -` starting with a letter.
fn record_ref_ok(s: &str) -> bool {
    let Some((source, hex)) = s.split_once(":sha256:") else {
        return false;
    };
    let b = source.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && crate::sha256_ok(&format!("sha256:{hex}"))
}

/// The checks of spec v1.6 §2.6 beyond the schema and beyond v1.5's (which [`crate::check`] runs).
pub(crate) fn check(c: &Certificate) -> Result<(), CertError> {
    let bad = |m: &str| Err(CertError::Invalid(m.to_string()));
    let Some(s) = &c.sequential else {
        return bad("a v1.6 certificate needs sequential");
    };
    // §2.1's fixed values
    let automated_ok = c.automated.as_ref().is_some_and(|a| {
        a.ucb.is_none()
            && a.realized_band.as_ref() == Some(&c.realized_band)
            && a.loss_sum == Some(None)
            && a.realized_cost == Some(None)
    });
    if c.n_cal != c.n
        || c.n_temperature != 0
        || c.split.method != "time"
        || c.split.seed.is_some()
        || c.ucb.is_some()
        || !c.segments.is_empty()
        || c.cost != Some(None)
        || c.pvalue != Some(None)
        || c.loss_sum != Some(None)
        || c.realized_cost != Some(None)
        || c.abstain_below > 1.0
        || !automated_ok
    {
        return bad("a v1.6 certificate has n_cal = n, n_temperature 0, split time with no seed, ucb null, no segments, null cost fields, abstain_below at most 1, and automated with ucb null and the top-level realized_band");
    }
    let Some(window) = &c.window else {
        return bad("a v1.6 certificate has a window");
    };
    if ![&s.flow, &s.env, &s.attempt].iter().all(|x| tenant_ok(x)) {
        return bad("flow, env and attempt must be 1 to 128 characters of A-Z a-z 0-9 . _ : -");
    }
    let p = &s.preregistration;
    if !crate::sha256_ok(&p.digest) || !crate::sha256_ok(&p.config_digest) {
        return bad("preregistration digest and config_digest must be sha256:<64 hex>");
    }
    // classes (§1.5)
    let auto = c.automate_options.as_deref().unwrap_or_default();
    let cl = &p.classes;
    let values: Vec<Option<&str>> = match (cl.by.as_str(), cl.field.as_deref()) {
        ("none", None) if cl.values.is_empty() => vec![None],
        ("option", None) if cl.values.as_slice() == auto => {
            cl.values.iter().map(|v| Some(v.as_str())).collect()
        }
        ("segment", Some(f))
            if !f.is_empty()
                && !cl.values.is_empty()
                && cl.values.iter().all(|v| !v.is_empty())
                && cl.values.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()) =>
        {
            cl.values.iter().map(|v| Some(v.as_str())).collect()
        }
        _ => return bad("classes must be none (no field, no values), option (no field, values equal to automate_options) or segment (a field and distinct non-empty values, sorted bytewise)"),
    };
    let basis_ok = match p.basis.as_str() {
        "exploration" => p.exploration_rate > 0.0 && p.exploration_rate < 1.0,
        "ground_truth" => (0.0..1.0).contains(&p.exploration_rate),
        _ => false,
    };
    if !basis_ok
        || !matches!(
            p.interim_rule.as_str(),
            "own_rule" | "follow_model" | "escalate" | "refuse"
        )
        || p.stopping_rule != "every_class_crosses"
        || !(1..=3650).contains(&p.label_horizon_days)
        || !(1..=3650).contains(&p.ttl_days)
        || !(1..=520).contains(&p.min_weekly_cycles)
        || p
            .no_news_rule
            .as_ref()
            .is_some_and(|r| !c.options.contains(&r.label))
    {
        return bad("preregistration out of range: basis and exploration_rate, interim_rule, stopping_rule, label_horizon_days, ttl_days, min_weekly_cycles, or a no_news_rule label that is not an option");
    }
    // results: one per class, in order, δ_c = delta / K, and every class crosses
    let delta = c.delta.unwrap_or(0.0);
    let k = values.len() as f64;
    let delta_c = delta / k;
    if s.results.len() != values.len()
        || !s
            .results
            .iter()
            .zip(&values)
            .all(|(r, v)| r.value.as_deref() == *v)
    {
        return bad("results must have one entry per pre-registered class, in order");
    }
    let mut tested: u64 = 0;
    for r in &s.results {
        if r.errors > r.n || r.n > MAX_TESTED || r.delta != delta_c {
            return bad("each result has errors at most n, n at most 10^9, and delta equal to delta / K");
        }
        tested += r.n;
    }
    for r in &s.results {
        if crossed(r.n, r.errors, c.alpha, delta_c) != Some(true) {
            return Err(CertError::Invalid(format!(
                "class {} did not cross: its test supermartingale is below 1/delta_c (spec v1.6 §1.3)",
                r.value.as_deref().unwrap_or("(all)")
            )));
        }
    }
    // record range, labels, audit
    let rr = &s.record_range;
    if !record_ref_ok(&rr.first) || !record_ref_ok(&rr.last) {
        return bad("record_range first and last must be <source>:sha256:<64 hex>");
    }
    if rr.decided != c.n
        || rr.tested != tested
        || c.audit.n != tested
        || rr.revision_from > rr.revision_to
        || rr.revision_to > MAX_COUNT
    {
        return bad("record_range: decided equals n, tested equals the results' n and audit.n, and revision_from at most revision_to");
    }
    let lb = &s.labels.basis;
    let lr = &s.labels.resolution;
    let sum = |xs: &[u64]| xs.iter().try_fold(0u64, |a, &x| a.checked_add(x));
    if sum(&[lb.ground_truth, lb.action_conditional, lb.decider_choice]) != Some(tested)
        || sum(&[lr.observed, lr.no_news, lr.missing_as_error]) != Some(tested)
        || lb.decider_choice != 0
        || (p.basis == "ground_truth" && lb.action_conditional != 0)
        || (p.no_news_rule.is_none() && lr.no_news != 0)
        || (p.no_news_rule.is_some() && lr.missing_as_error != 0)
    {
        return bad("labels: each group sums to tested, decider_choice is 0, no action_conditional under ground_truth, and no_news or missing_as_error as the no-news rule allows");
    }
    let audit_ok = match p.basis.as_str() {
        "exploration" => {
            c.audit.mode == "sample"
                && c.audit.rate == p.exploration_rate
                && c.audit.propensity_logged
        }
        _ => c.audit.mode == "full-label" && c.audit.rate == 1.0 && !c.audit.propensity_logged,
    };
    if !audit_ok {
        return bad("audit must be sample at the exploration rate with propensity logged under exploration, full-label at rate 1 without under ground_truth");
    }
    // dates
    let start = timestamp(&window.start)?;
    let end = timestamp(&window.end)?;
    let cutoff = timestamp(&rr.cutoff)?;
    let sealed = timestamp(&p.sealed_at)?;
    let fitted = timestamp(&c.fitted_at)?;
    let expires = timestamp(&c.expires_at)?;
    if sealed > start
        || start > end
        || end + Duration::days(i64::from(p.label_horizon_days)) > cutoff
        || cutoff > fitted
        || end - start < Duration::days(7 * i64::from(p.min_weekly_cycles))
    {
        return bad("dates: sealed_at <= window.start <= window.end, window.end + label_horizon_days <= cutoff <= fitted_at, and the window spans min_weekly_cycles weeks");
    }
    if expires != cutoff + Duration::days(i64::from(p.ttl_days)) {
        return bad("expires_at must be record_range.cutoff + ttl_days days");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_errors_cross_where_the_review_simulated() {
        // 90 records at delta 0.05 and 124 at 0.0125, alpha 0.05 (DECISIONS.md V16-3)
        assert_eq!(crossed(89, 0, 0.05, 0.05), Some(false));
        assert_eq!(crossed(90, 0, 0.05, 0.05), Some(true));
        assert_eq!(crossed(123, 0, 0.05, 0.0125), Some(false));
        assert_eq!(crossed(124, 0, 0.05, 0.0125), Some(true));
    }

    #[test]
    fn crossing_is_monotone_in_errors_and_never_at_zero_records() {
        assert_eq!(crossed(0, 0, 0.05, 0.5), Some(false));
        assert_eq!(crossed(276, 5, 0.05, 0.05), Some(true));
        assert_eq!(crossed(275, 5, 0.05, 0.05), Some(false));
        assert_eq!(crossed(276, 6, 0.05, 0.05), Some(false));
        // a rate at alpha never crosses, however many records
        assert_eq!(crossed(MAX_TESTED, MAX_TESTED / 20, 0.05, 0.05), Some(false));
        assert_eq!(
            crossed(MAX_TESTED, MAX_TESTED / 25, 0.05, 0.05),
            Some(true)
        );
    }

    #[test]
    fn out_of_range_inputs_have_no_verdict() {
        assert_eq!(crossed(5, 6, 0.05, 0.05), None);
        assert_eq!(crossed(MAX_TESTED + 1, 0, 0.05, 0.05), None);
        assert_eq!(crossed(5, 0, 0.0, 0.05), None);
        assert_eq!(crossed(5, 0, 0.05, 1.0), None);
    }
}
