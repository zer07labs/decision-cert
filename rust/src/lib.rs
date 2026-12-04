//! Load, verify and apply decision certificates: `decision-certificate.v1`
//! (spec/decision-certificate.v1.md), `decision-certificate.v1.1` (spec/decision-certificate.v1.1.md)
//! `decision-certificate.v1.2` (spec/decision-certificate.v1.2.md), `decision-certificate.v1.3`
//! (spec/decision-certificate.v1.3.md), `decision-certificate.v1.4` (spec/decision-certificate.v1.4.md)
//! `decision-certificate.v1.5` (spec/decision-certificate.v1.5.md) and `decision-certificate.v1.6`
//! (spec/decision-certificate.v1.6.md).
//!
//! Verification canonicalises the JSON value exactly as received (RFC 8785, JCS), never a
//! re-serialised struct, so number formatting can't drift from the issuer's. The typed
//! [`Certificate`] is read from the same value afterwards, rejecting unknown fields.
//!
//! A v1.2 certificate also stores the confidence histogram of its threshold split, so a consumer can
//! monitor without labels: [`Histogram::of`] bins a window of use-time confidences and
//! [`shift_score`] compares it with the stored one. The score is descriptive, a prompt to measure
//! again; it never shows that the bound holds or has failed.
//!
//! [`probabilities`] applies a certificate's calibration map to a case's raw scores, for the map
//! kinds v1.2 defines (`temperature` and `dr`, [`MAP_KINDS`]).
//!
//! A v1.3 certificate also names the options a consumer automates (`automate_options`) and reports,
//! per test, the share and error of the answered cases whose answer is one of them ([`Automated`]).
//!
//! A v1.5 certificate also names its `tenant` and who signed it ([`Signer`]: the tenant as operator,
//! or a hosting service for the tenant), and its signature covers the tenant. It is verified with
//! the tenant the consumer expects and that tenant's moded keys: [`verify_for_tenant`]. [`verify`]
//! keeps its meaning for v1 to v1.4 and refuses a v1.5 certificate.
//!
//! A v1.6 certificate is a sequential, anytime-valid measurement over the records of a
//! pre-registered attempt in one flow and environment ([`sequential`]). It is verified only on
//! request, with the expected tenant, flow and environment: [`verify_sequential`].
//! [`verify_for_tenant`] refuses it, so a consumer that only upgrades the crate never accepts one.
//!
//! [`inclusion`] checks `decision-cert-inclusion.v1`
//! (spec/decision-cert-inclusion.v1.md) offline: a bundle showing that a tenant's
//! transparency log recorded a leaf in a checkpoint its witnesses cosigned
//! ([`inclusion::verify_bundle`]), a consistency proof between two checkpoints
//! ([`inclusion::verify_consistency`]), and the consumer's policy for a certificate without a bundle
//! ([`inclusion::apply_policy`]).

pub mod challenger;
pub mod inclusion;
mod map;
mod monitor;
pub mod sequential;

pub use challenger::AttemptRole;
pub use map::{confidence, probabilities, MAP_KINDS};
pub use monitor::{bin_of, chi2_sf, shift_score, ShiftScore};
pub use sequential::{explore_bucket, salt_commitment, tail_trips, Sequential};
/// The UTC time type of [`timestamp`], [`Verified::expires_at`] and [`Verified::is_expired`],
/// re-exported so a caller need not depend on `time` to name it.
pub use time::UtcDateTime;

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::{Date, Month, Time};

/// The `spec` of a certificate produced by the v1 procedure.
pub const SPEC: &str = "decision-certificate.v1";
/// The `spec` of a certificate produced by the v1.1 procedure (the per-test grid start).
pub const SPEC_V1_1: &str = "decision-certificate.v1.1";
/// The `spec` of a v1.2 certificate: v1.1's procedure, plus the stored confidence histogram.
pub const SPEC_V1_2: &str = "decision-certificate.v1.2";
/// The `spec` of a v1.3 certificate: v1.2, plus the automated options and their answered share and
/// error per test.
pub const SPEC_V1_3: &str = "decision-certificate.v1.3";
/// The `spec` of a v1.4 certificate: v1.3, plus the cost risk `selective_cost`.
pub const SPEC_V1_4: &str = "decision-certificate.v1.4";
/// The `spec` of a v1.5 certificate: v1.4, plus `tenant` and `signer`, signed over bytes that bind
/// the tenant.
pub const SPEC_V1_5: &str = "decision-certificate.v1.5";
/// The `spec` of a v1.6 certificate: v1.5's fields, with fixed values for the calibration split, and
/// the `sequential` block; method `confidence_sequence`, risk `automated_error`.
pub const SPEC_V1_6: &str = "decision-certificate.v1.6";
/// The `spec` of a v1.7 certificate: v1.6, plus the attempt's role (standalone or challenger, with
/// the champion it runs beside) and its delta budget, in `sequential`.
pub const SPEC_V1_7: &str = "decision-certificate.v1.7";
/// Every `spec` this verifier accepts. v1 and v1.1 have the same fields; v1.2 adds some, v1.3 more,
/// v1.4 more again, v1.5 more again.
pub const SPECS: [&str; 8] = [
    SPEC, SPEC_V1_1, SPEC_V1_2, SPEC_V1_3, SPEC_V1_4, SPEC_V1_5, SPEC_V1_6, SPEC_V1_7,
];
/// The context string a v1.5 signature's bytes start with (spec v1.5 §3).
pub const CONTEXT_V1_5: &str = "decision-cert/certificate.v1.5";
/// The context string a v1.6 signature's bytes start with (spec v1.6 §3).
pub const CONTEXT_V1_6: &str = "decision-cert/certificate.v1.6";
/// The context string a v1.7 signature's bytes start with (spec v1.7 §3).
pub const CONTEXT_V1_7: &str = "decision-cert/certificate.v1.7";
/// The longest `tenant` (spec v1.5 §2).
pub const MAX_TENANT: usize = 128;
/// Most bins a `confidence_bins` may define.
pub const MAX_BINS: usize = 100;
/// `abstain_below` that abstains on every case (as `dk calibrate` writes it).
pub const ABSTAIN_ALL: f64 = 1.01;

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("certificate is not a valid decision certificate: {0}")]
    Invalid(String),
    #[error("certificate signed by {0}, which is not a trusted key")]
    UntrustedKey(String),
    #[error("trusted key {0} is malformed or does not hash to its id")]
    BadKey(String),
    #[error("certificate signature does not verify")]
    BadSignature,
    /// v1.5 check 1: the certificate's `tenant` is not the tenant the verifier expects.
    #[error("certificate is for tenant {0}, not the expected tenant")]
    WrongTenant(String),
    /// v1.5 check 3 (and an earlier certificate under a hosted key): the key's entry does not allow
    /// the certificate's signer mode, or its `host` is not the certificate's.
    #[error("trusted key {0} may not sign in this mode")]
    KeyMode(String),
    /// v1.6 check 5: the certificate's `sequential.flow` is not the flow the verifier expects.
    #[error("certificate is for flow {0}, not the expected flow")]
    WrongFlow(String),
    /// v1.6 check 6: the certificate's `sequential.env` is not the environment the verifier expects.
    #[error("certificate is for environment {0}, not the expected environment")]
    WrongEnv(String),
    /// v1.7 §4.2: the pair of certificates does not allow the promotion, with the reason.
    #[error("challenger is not promotable: {0}")]
    NotPromotable(String),
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Band {
    pub level: f64,
    pub low: f64,
    pub high: f64,
}

/// A test's threshold-split cases per bin of `confidence_bins`, and the cases the rule abstains on
/// whatever the threshold (unscored, or above the `cannot_tell` cut). v1.2.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Histogram {
    pub counts: Vec<u64>,
    pub unscored: u64,
}

/// A test's answered cases whose answer is one of `automate_options` (v1.3): their share of the
/// test's `n` cases, and `ucb` and `realized_band` of their error, as the test's own (descriptive,
/// spec v1.2 §1.2). Null exactly where the test's are.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Automated {
    pub coverage: f64,
    #[serde(deserialize_with = "nullable")]
    pub ucb: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub realized_band: Option<Band>,
    /// v1.4 only (absent before v1.4): the automated cases' exact sum of whole costs under
    /// `selective_cost`; present and null otherwise.
    #[serde(default, deserialize_with = "present")]
    pub loss_sum: Option<Option<u64>>,
    /// v1.4 only (absent before v1.4): the automated cases' mean normalised cost under
    /// `selective_cost`, `loss_sum / (c_max * answered)`; present and null otherwise.
    #[serde(default, deserialize_with = "present")]
    pub realized_cost: Option<Option<f64>>,
}

/// A v1.4 `selective_cost` certificate's costs: `matrix[label][answered option]`, in the options'
/// order, whole numbers in the consumer's `unit` (informational), and its largest entry `c_max`.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub matrix: Vec<Vec<u64>>,
    pub c_max: u64,
    #[serde(deserialize_with = "nullable")]
    pub unit: Option<String>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub field: String,
    pub value: String,
    pub n: u64,
    pub abstain_below: f64,
    pub coverage: f64,
    #[serde(deserialize_with = "nullable")]
    pub ucb: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub realized_band: Option<Band>,
    pub inherited: bool,
    /// v1.2 only: absent (None) before v1.2; present and null (Some(None)) when withheld.
    #[serde(default, deserialize_with = "present")]
    pub confidence_histogram: Option<Option<Histogram>>,
    /// v1.3 only: absent (None) before v1.3.
    #[serde(default, deserialize_with = "present")]
    pub automated: Option<Automated>,
    /// v1.4 only: absent (None) before v1.4.
    #[serde(default, deserialize_with = "present")]
    pub loss_sum: Option<Option<u64>>,
    /// v1.4 only: absent (None) before v1.4.
    #[serde(default, deserialize_with = "present")]
    pub realized_cost: Option<Option<f64>>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Split {
    pub method: String,
    #[serde(deserialize_with = "nullable")]
    pub seed: Option<i64>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CalibrationMap {
    pub kind: String,
    pub params: BTreeMap<String, f64>,
    #[serde(deserialize_with = "nullable")]
    pub label_budget: Option<u64>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(deserialize_with = "nullable")]
    pub cannot_tell_above: Option<f64>,
    pub unscored: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub start: String,
    pub end: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub mode: String,
    pub rate: f64,
    pub n: u64,
    pub propensity_logged: bool,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub tool: String,
    pub version: String,
}

/// Who signed a v1.5 certificate: `mode` `operator` (the tenant, with its own key; no `host`), or
/// `hosted` (a hosting service for the tenant; `host` is the hosting service's own key id,
/// `ed25519:<16 lowercase hex>`).
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    pub mode: String,
    #[serde(default, deserialize_with = "present")]
    pub host: Option<String>,
}

/// Every field is required; `Option` fields must be present (as null): a missing field is an error.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub spec: String,
    pub domain: String,
    pub decision: String,
    pub options: Vec<String>,
    pub model_id: String,
    #[serde(deserialize_with = "nullable")]
    pub manifest_hash: Option<String>,
    pub data_hash: String,
    pub n_cal: u64,
    pub n_temperature: u64,
    pub split: Split,
    pub calibration_map: CalibrationMap,
    pub rule: Rule,
    pub alpha: f64,
    #[serde(deserialize_with = "nullable")]
    pub delta: Option<f64>,
    pub method: String,
    pub risk: String,
    pub n: u64,
    pub abstain_below: f64,
    pub coverage: f64,
    #[serde(deserialize_with = "nullable")]
    pub ucb: Option<f64>,
    pub realized_band: Band,
    pub segments: Vec<Segment>,
    #[serde(deserialize_with = "nullable")]
    pub window: Option<Window>,
    pub fitted_at: String,
    pub expires_at: String,
    pub audit: Audit,
    pub issuer: Issuer,
    pub signer_key_id: String,
    pub signature: String,
    /// v1.2 only (absent, so None, before v1.2): the histogram bin edges, rising from 0 to 1.
    #[serde(default, deserialize_with = "present")]
    pub confidence_bins: Option<Vec<f64>>,
    /// v1.2 only: the remainder's histogram; present and null (Some(None)) when withheld.
    #[serde(default, deserialize_with = "present")]
    pub confidence_histogram: Option<Option<Histogram>>,
    /// v1.3 only (absent before v1.3): the options a consumer decides automatically; a case answered
    /// with another option goes to a person.
    #[serde(default, deserialize_with = "present")]
    pub automate_options: Option<Vec<String>>,
    /// v1.3 only: the remainder's automated cases.
    #[serde(default, deserialize_with = "present")]
    pub automated: Option<Automated>,
    /// v1.4 only (absent before v1.4): the costs of a `selective_cost` certificate; present and null
    /// for the error risks.
    #[serde(default, deserialize_with = "present")]
    pub cost: Option<Option<Cost>>,
    /// v1.4 only: the `ltt` p-value, `binomial` or `hoeffding_bentkus`; null for `crc`.
    #[serde(default, deserialize_with = "present")]
    pub pvalue: Option<Option<String>>,
    /// v1.4 only: the remainder's exact sum of whole costs over its answered cases.
    #[serde(default, deserialize_with = "present")]
    pub loss_sum: Option<Option<u64>>,
    /// v1.4 only: the remainder's mean normalised cost of its answered cases (descriptive).
    #[serde(default, deserialize_with = "present")]
    pub realized_cost: Option<Option<f64>>,
    /// v1.5 only (absent before v1.5): the tenant the certificate is issued for.
    #[serde(default, deserialize_with = "present")]
    pub tenant: Option<String>,
    /// v1.5 only: who signed, the tenant as operator or a hosting service for it.
    #[serde(default, deserialize_with = "present")]
    pub signer: Option<Signer>,
    /// v1.6 only (absent before v1.6): the attempt, its pre-registration, records and per-class
    /// results.
    #[serde(default, deserialize_with = "present")]
    pub sequential: Option<Sequential>,
    /// v1.7 only (None before v1.7): the role, challenger and budget fields of `sequential`, read
    /// apart from the v1.6 block (spec v1.7 §2.2 to §2.4).
    #[serde(skip)]
    pub attempt_role: Option<AttemptRole>,
}

/// A field that may be absent (with `default`, as None) but, when present, is read as `T`: so a
/// present null reads as `Some(None)` for `T = Option<_>`, and is an error for any other `T`.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// A present field that may be null. serde reads a missing `Option` as null, the spec does not:
/// with `deserialize_with` and no `default`, a missing field is an error at every level.
fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// A certificate whose signature verified against a trusted key.
#[derive(Clone, Debug, PartialEq)]
pub struct Verified {
    /// `sha256:<hex>` of the signed certificate's JCS bytes.
    pub id: String,
    pub cert: Certificate,
    pub expires_at: UtcDateTime,
}

impl Verified {
    /// The threshold for a case in `segment`: a certified segment's own, else the top-level one.
    pub fn threshold_for(&self, segment: Option<&str>) -> f64 {
        segment
            .and_then(|v| {
                self.cert
                    .segments
                    .iter()
                    .find(|s| !s.inherited && s.value == v)
            })
            .map_or(self.cert.abstain_below, |s| s.abstain_below)
    }

    /// Whether the certificate has expired at `now`: `now` is not before its `expires_at`.
    pub fn is_expired(&self, now: UtcDateTime) -> bool {
        now >= self.expires_at
    }

    /// The bin edges of a v1.2 certificate's confidence histograms; None before v1.2.
    pub fn confidence_bins(&self) -> Option<&[f64]> {
        self.cert.confidence_bins.as_deref()
    }

    /// The stored confidence histogram of the cases decided by the same threshold as a case in
    /// `segment`: a certified segment's own, else the top level's. None before v1.2, or when the
    /// issuer withheld it.
    pub fn histogram_for(&self, segment: Option<&str>) -> Option<&Histogram> {
        let own = segment.and_then(|v| {
            self.cert
                .segments
                .iter()
                .find(|s| !s.inherited && s.value == v)
        });
        match own {
            Some(s) => s.confidence_histogram.as_ref()?.as_ref(),
            None => self.cert.confidence_histogram.as_ref()?.as_ref(),
        }
    }

    /// The options a v1.3 certificate's consumer automates; None before v1.3. A consumer refuses a
    /// certificate whose list differs from the options it automates (spec v1.3 §4).
    pub fn automate_options(&self) -> Option<&[String]> {
        self.cert.automate_options.as_deref()
    }

    /// The automated cases of the test that decides a case in `segment` (a certified segment's own,
    /// else the top level's): their share and error. None before v1.3.
    pub fn automated_for(&self, segment: Option<&str>) -> Option<&Automated> {
        let own = segment.and_then(|v| {
            self.cert
                .segments
                .iter()
                .find(|s| !s.inherited && s.value == v)
        });
        match own {
            Some(s) => s.automated.as_ref(),
            None => self.cert.automated.as_ref(),
        }
    }

    /// A v1.4 `selective_cost` certificate's costs; None otherwise. A consumer refuses a certificate
    /// whose matrix differs from the costs it is configured with (spec v1.4 §4), and reports the
    /// bound as `alpha * c_max` in `unit`.
    pub fn cost(&self) -> Option<&Cost> {
        self.cert.cost.as_ref().and_then(|c| c.as_ref())
    }

    /// A v1.6 certificate's attempt, pre-registration citation, records and per-class results; None
    /// before v1.6.
    pub fn sequential(&self) -> Option<&Sequential> {
        self.cert.sequential.as_ref()
    }

    /// A v1.7 certificate's role, the champion a challenger runs beside, and its delta budget; None
    /// before v1.7.
    pub fn attempt_role(&self) -> Option<&AttemptRole> {
        self.cert.attempt_role.as_ref()
    }

    /// A v1.5 certificate's tenant (equal to the expected tenant it was verified with); None before
    /// v1.5.
    pub fn tenant(&self) -> Option<&str> {
        self.cert.tenant.as_deref()
    }

    /// Who signed a v1.5 certificate; None before v1.5.
    pub fn signer(&self) -> Option<&Signer> {
        self.cert.signer.as_ref()
    }

    /// The probabilities the certificate's calibration map gives a case's raw scores, one per
    /// option (spec v1.2 §1, [`probabilities`]). None when the map's kind is not one this crate
    /// applies ([`MAP_KINDS`]), its params do not fit that kind, or `scores` does not have one score
    /// per option, or the map is `dr` in a certificate before v1.2, which did not define it. A
    /// consumer refuses a certificate whose map it does not apply (spec v1.2 §4).
    pub fn probabilities(&self, scores: &[f64]) -> Option<Vec<f64>> {
        let defined = self.cert.calibration_map.kind == "temperature"
            || self.cert.spec == SPEC_V1_2
            || self.cert.spec == SPEC_V1_3
            || self.cert.spec == SPEC_V1_4
            || self.cert.spec == SPEC_V1_5
            || self.cert.spec == SPEC_V1_6
            || self.cert.spec == SPEC_V1_7;
        (defined && scores.len() == self.cert.options.len())
            .then(|| probabilities(&self.cert.calibration_map, scores))
            .flatten()
    }

    /// A case's confidence: the largest of its [`Verified::probabilities`]. A case is answered when
    /// this is at least [`Verified::threshold_for`] its segment (and the rule does not abstain on it).
    pub fn confidence(&self, scores: &[f64]) -> Option<f64> {
        self.probabilities(scores)
            .map(|p| p.into_iter().fold(f64::NEG_INFINITY, f64::max))
    }

    /// The temperature of a `kind: temperature` calibration map; None for other kinds.
    pub fn temperature(&self) -> Option<f64> {
        (self.cert.calibration_map.kind == "temperature")
            .then(|| self.cert.calibration_map.params.get("temperature").copied())
            .flatten()
    }
}

/// The JCS bytes of a JSON value.
pub fn canonical(v: &serde_json::Value) -> Result<Vec<u8>, CertError> {
    serde_jcs::to_vec(v).map_err(|e| CertError::Invalid(format!("not canonicalisable: {e}")))
}

pub fn certificate_id(v: &serde_json::Value) -> Result<String, CertError> {
    Ok(format!("sha256:{}", hex(&Sha256::digest(canonical(v)?))))
}

/// `ed25519:` + the first 16 hex chars of SHA-256 of the raw public key.
pub fn key_id(key: &VerifyingKey) -> String {
    format!("ed25519:{}", &hex(&Sha256::digest(key.as_bytes()))[..16])
}

/// Verify `v` against `keys` (key id → base64url raw public key) and read it.
///
/// For v1 to v1.4. A v1.5 certificate binds a tenant, so it is refused here; verify it with the
/// tenant the consumer expects, [`verify_for_tenant`]. A v1.6 certificate is refused too
/// ([`verify_sequential`]).
pub fn verify(
    v: &serde_json::Value,
    keys: &BTreeMap<String, String>,
) -> Result<Verified, CertError> {
    let (obj, cert) = read(v)?;
    if cert.spec == SPEC_V1_5 {
        return Err(CertError::Invalid(
            "a v1.5 certificate is verified with its expected tenant (verify_for_tenant)".into(),
        ));
    }
    if cert.spec == SPEC_V1_6 {
        return Err(CertError::Invalid(V1_6_ONLY_SEQUENTIAL.into()));
    }
    if cert.spec == SPEC_V1_7 {
        return Err(CertError::Invalid(V1_7_ONLY_ATTEMPT.into()));
    }
    let raw = keys
        .get(&cert.signer_key_id)
        .ok_or_else(|| CertError::UntrustedKey(cert.signer_key_id.clone()))?;
    let key = public_key(raw, &cert.signer_key_id)?;
    check_signature(&key, &cert, &bare_body(obj)?)?;
    verified(v, cert)
}

/// The mode a trusted key may sign in (spec v1.5 §4): `Operator` (the tenant's own key, as every key
/// in v1 to v1.4), or `Hosted` by the hosting service whose own key id is `host`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyMode {
    Operator,
    Hosted { host: String },
}

/// A trusted certificate-signing key of one tenant: the base64url raw Ed25519 public key, and the
/// mode it may sign in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key: String,
    pub mode: KeyMode,
}

/// One tenant's trusted keys: key id → [`TrustedKey`].
pub type TenantKeys = BTreeMap<String, TrustedKey>;

/// Read a tenant's trusted keys from a JSON object of key id → entry. An entry is a bare base64url
/// string (an `operator` key, as in a v1 to v1.4 key map), `{"key": ..., "mode": "operator"}`, or
/// `{"key": ..., "mode": "hosted", "host": "ed25519:<16 lowercase hex>"}` (spec v1.5 §4). Any
/// other entry, an unknown field, or a `host` not in that form is refused as [`CertError::BadKey`].
/// The key is checked against its id when a certificate is verified, as in [`verify`].
pub fn tenant_keys_from_json(v: &serde_json::Value) -> Result<TenantKeys, CertError> {
    let obj = v.as_object().ok_or_else(|| {
        CertError::Invalid("trusted keys are not a JSON object of key id -> key entry".into())
    })?;
    let mut out = TenantKeys::new();
    for (kid, entry) in obj {
        let bad = || CertError::BadKey(kid.clone());
        let trusted = match entry {
            serde_json::Value::String(key) => TrustedKey {
                key: key.clone(),
                mode: KeyMode::Operator,
            },
            serde_json::Value::Object(e) => {
                if e.keys()
                    .any(|k| !matches!(k.as_str(), "key" | "mode" | "host"))
                {
                    return Err(bad());
                }
                let key = e.get("key").and_then(|k| k.as_str()).ok_or_else(bad)?;
                let host = e.get("host");
                let mode = match (e.get("mode").and_then(|m| m.as_str()), host) {
                    (Some("operator"), None) => KeyMode::Operator,
                    (Some("hosted"), Some(serde_json::Value::String(h))) if key_id_form(h) => {
                        KeyMode::Hosted { host: h.clone() }
                    }
                    _ => return Err(bad()),
                };
                TrustedKey {
                    key: key.to_string(),
                    mode,
                }
            }
            _ => return Err(bad()),
        };
        out.insert(kid.clone(), trusted);
    }
    Ok(out)
}

/// Verify `v` for the tenant the consumer expects, against that tenant's moded keys, and read it
/// (spec v1.5 §4).
///
/// A v1.5 certificate: its `tenant` equals `tenant` (check 1, [`CertError::WrongTenant`]); its key
/// is in `keys` and hashes to its id (check 2); the key's entry allows the certificate's signer mode,
/// a hosted entry with the certificate's `host` (check 3, [`CertError::KeyMode`]); and the signature
/// verifies strictly over `"decision-cert/certificate.v1.5" 0x0A tenant 0x0A JCS(body)`, built with
/// the expected `tenant` (check 4). A v1 to v1.4 certificate binds no tenant: it verifies as with
/// [`verify`], and only under an `operator` entry. A v1.6 certificate is refused: it is verified
/// with its expected flow and environment, [`verify_sequential`].
pub fn verify_for_tenant(
    v: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
) -> Result<Verified, CertError> {
    expect_tenant(tenant)?;
    let (obj, cert) = read(v)?;
    if cert.spec == SPEC_V1_6 {
        return Err(CertError::Invalid(V1_6_ONLY_SEQUENTIAL.into()));
    }
    if cert.spec == SPEC_V1_7 {
        return Err(CertError::Invalid(V1_7_ONLY_ATTEMPT.into()));
    }
    let kid = &cert.signer_key_id;
    if cert.spec != SPEC_V1_5 {
        let entry = keys
            .get(kid)
            .ok_or_else(|| CertError::UntrustedKey(kid.clone()))?;
        let key = public_key(&entry.key, kid)?;
        if entry.mode != KeyMode::Operator {
            return Err(CertError::KeyMode(kid.clone()));
        }
        check_signature(&key, &cert, &bare_body(obj)?)?;
        return verified(v, cert);
    }
    tenant_bound(obj, cert, tenant, keys, CONTEXT_V1_5)
}

/// Why [`verify`] and [`verify_for_tenant`] refuse a v1.6 certificate.
const V1_6_ONLY_SEQUENTIAL: &str =
    "a v1.6 certificate is verified with its expected tenant, flow and environment (verify_sequential)";

/// Why [`verify`], [`verify_for_tenant`] and [`verify_sequential`] refuse a v1.7 certificate.
const V1_7_ONLY_ATTEMPT: &str =
    "a v1.7 certificate is verified with its expected tenant, flow and environment (verify_attempt)";

/// The expected tenant's form (spec v1.5 §4).
fn expect_tenant(tenant: &str) -> Result<(), CertError> {
    if tenant_ok(tenant) {
        Ok(())
    } else {
        Err(CertError::Invalid(format!(
            "the expected tenant must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -"
        )))
    }
}

/// Verify `v`, a `decision-certificate.v1.6`, for the expected `tenant`, `flow` and `env` (spec
/// v1.6 §4), and read it.
///
/// The schema, every v1.5 check and v1.6's checks beyond the schema (spec v1.6 §2.7, among them that
/// every pre-registered class crossed, [`sequential::crossed`], and that the revealed salt matches
/// its commitment, [`salt_commitment`]); then v1.5's checks 1 to 4 with the v1.6 signed bytes,
/// `"decision-cert/certificate.v1.6" 0x0A tenant 0x0A SHA-256(JCS(body))` (the digest's 32 raw
/// bytes) built with the expected `tenant`; then check 5, `sequential.flow` equals `flow` ([`CertError::WrongFlow`]), and
/// check 6, `sequential.env` equals `env` ([`CertError::WrongEnv`]). Any other spec is refused.
pub fn verify_sequential(
    v: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    flow: &str,
    env: &str,
) -> Result<Verified, CertError> {
    expect_tenant(tenant)?;
    if !tenant_ok(flow) || !tenant_ok(env) {
        return Err(CertError::Invalid(format!(
            "the expected flow and environment must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -"
        )));
    }
    let (obj, cert) = read(v)?;
    if cert.spec != SPEC_V1_6 {
        return Err(CertError::Invalid(format!(
            "verify_sequential verifies a {SPEC_V1_6} certificate, not {}",
            cert.spec
        )));
    }
    let verified = tenant_bound(obj, cert, tenant, keys, CONTEXT_V1_6)?;
    // check() has made `sequential` present
    let (own_flow, own_env) = verified
        .cert
        .sequential
        .as_ref()
        .map(|s| (s.flow.clone(), s.env.clone()))
        .unwrap_or_default();
    if own_flow != flow {
        return Err(CertError::WrongFlow(own_flow));
    }
    if own_env != env {
        return Err(CertError::WrongEnv(own_env));
    }
    Ok(verified)
}

/// Verify `v`, a `decision-certificate.v1.7`, for the expected `tenant`, `flow` and `env` (spec
/// v1.7 §4.1), and read it.
///
/// As [`verify_sequential`] does for v1.6: the schema, every v1.6 check and v1.7's (spec v1.7 §2.5:
/// the role, the champion a challenger cites, the delta budget); v1.5's checks 1 to 4 with the v1.7
/// signed bytes, `"decision-cert/certificate.v1.7" 0x0A tenant 0x0A SHA-256(JCS(body))`; then the
/// flow ([`CertError::WrongFlow`]) and the environment ([`CertError::WrongEnv`]). Any other spec
/// is refused. A challenger's certificate takes force only by promotion: see [`verify_promotion`].
pub fn verify_attempt(
    v: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    flow: &str,
    env: &str,
) -> Result<Verified, CertError> {
    expect_tenant(tenant)?;
    if !tenant_ok(flow) || !tenant_ok(env) {
        return Err(CertError::Invalid(format!(
            "the expected flow and environment must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -"
        )));
    }
    let (obj, cert) = read(v)?;
    if cert.spec != SPEC_V1_7 {
        return Err(CertError::Invalid(format!(
            "verify_attempt verifies a {SPEC_V1_7} certificate, not {}",
            cert.spec
        )));
    }
    let verified = tenant_bound(obj, cert, tenant, keys, CONTEXT_V1_7)?;
    // check() has made `sequential` present
    let (own_flow, own_env) = verified
        .cert
        .sequential
        .as_ref()
        .map(|s| (s.flow.clone(), s.env.clone()))
        .unwrap_or_default();
    if own_flow != flow {
        return Err(CertError::WrongFlow(own_flow));
    }
    if own_env != env {
        return Err(CertError::WrongEnv(own_env));
    }
    Ok(verified)
}

/// Verify that `challenger` may replace `champion` as the certificate a domain automates under
/// (spec v1.7 §4.2), for the expected `tenant`, `flow` and `env` at the caller's `now`, and read
/// the challenger.
///
/// The challenger verifies ([`verify_attempt`]) and is a challenger; the champion verifies
/// ([`verify_sequential`] for v1.6, [`verify_attempt`] for v1.7) for the same tenant, flow and
/// environment; the champion's id and values are the ones the challenger cites; the two share
/// `domain`, `decision` and `options`; the champion was issued before the challenger was
/// pre-registered; `changes` lists exactly the changes that differ, a renewal keeps the champion's
/// `config_digest`; `alpha` is not raised; and `now` is before both certificates' `expires_at`.
/// The challenger's own failure is returned as it is; every other refusal is
/// [`CertError::NotPromotable`]. Whether the champion is the certificate in force in the revision
/// the promotion replaces is the caller's to check.
#[allow(clippy::too_many_arguments)]
pub fn verify_promotion(
    challenger: &serde_json::Value,
    champion: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    flow: &str,
    env: &str,
    now: UtcDateTime,
) -> Result<Verified, CertError> {
    let no = |m: String| Err(CertError::NotPromotable(m));
    let ch = verify_attempt(challenger, tenant, keys, flow, env)?;
    let Some(cited) = ch
        .attempt_role()
        .and_then(|r| r.challenger.as_ref())
        .cloned()
    else {
        return no("the certificate is a standalone attempt, not a challenger".into());
    };
    let champion_spec = champion.get("spec").and_then(|s| s.as_str());
    let verified = match champion_spec {
        Some(SPEC_V1_6) => verify_sequential(champion, tenant, keys, flow, env),
        Some(SPEC_V1_7) => verify_attempt(champion, tenant, keys, flow, env),
        _ => Err(CertError::Invalid(
            "the champion's spec is not decision-certificate.v1.6 or decision-certificate.v1.7"
                .into(),
        )),
    };
    let cv = match verified {
        Ok(x) => x,
        Err(e) => return no(format!("the champion does not verify: {e}")),
    };
    let (a, b) = (&ch.cert, &cv.cert);
    let (Some(sa), Some(sb)) = (&a.sequential, &b.sequential) else {
        return no("a sequential certificate needs sequential".into());
    };
    let cp = &cited.champion;
    let experiment = sb
        .preregistration
        .exploration
        .as_ref()
        .map(|e| &e.experiment_id);
    let own = [
        (
            "certificate_id",
            certificate_id(champion)? == cp.certificate_id,
        ),
        ("spec", b.spec == cp.spec),
        ("attempt", sb.attempt == cp.attempt),
        (
            "preregistration_digest",
            sb.preregistration.digest == cp.preregistration_digest,
        ),
        ("experiment_id", experiment == cp.experiment_id.as_ref()),
        ("model_id", b.model_id == cp.model_id),
        ("manifest_hash", b.manifest_hash == cp.manifest_hash),
        ("expires_at", b.expires_at == cp.expires_at),
    ];
    if let Some((field, _)) = own.iter().find(|(_, same)| !same) {
        return no(format!(
            "the champion is not the certificate the challenger cites: its {field} differs"
        ));
    }
    if a.domain != b.domain || a.decision != b.decision || a.options != b.options {
        return no("the champion and the challenger differ in domain, decision or options".into());
    }
    if timestamp(&b.fitted_at)? > timestamp(&sa.preregistration.sealed_at)? {
        return no(
            "the challenger was pre-registered before its champion was issued (fitted_at)".into(),
        );
    }
    for (name, differs) in challenger::differences((a, challenger), (b, champion))? {
        if differs != cited.changes.iter().any(|x| x == name) {
            return no(format!(
                "changes must list {name} exactly when the two certificates differ in it"
            ));
        }
    }
    let same_config = sa.preregistration.config_digest == sb.preregistration.config_digest;
    if cited.changes.is_empty() && !same_config {
        return no("a renewal (no changes) pre-registers its champion's config_digest".into());
    }
    if cited.changes.iter().any(|x| x == "configuration") && same_config {
        return no("changes lists configuration, but the config_digest is the champion's".into());
    }
    if a.alpha > b.alpha {
        return no("a promotion never raises alpha".into());
    }
    // check 8: one account, and the champion's READY in the challenger's spent (spec v1.7 §1.5)
    let (Some(ab), bb) = (
        ch.attempt_role().map(|r| &r.budget),
        b.attempt_role.as_ref().map(|r| &r.budget),
    ) else {
        return no("the certificate is a standalone attempt, not a challenger".into());
    };
    if bb.is_some_and(|bb| ab.window_days != bb.window_days || ab.total_ppm != bb.total_ppm) {
        return no("the challenger's window_days and total_ppm differ from its champion's: one account (spec v1.7 §1.5)".into());
    }
    let (sealed_a, sealed_b) = (
        sequential::v16_timestamp(&sa.preregistration.sealed_at)?,
        sequential::v16_timestamp(&sb.preregistration.sealed_at)?,
    );
    let from = sealed_a.checked_sub(time::Duration::days(i64::from(ab.window_days)));
    if from.is_none_or(|f| f < sealed_b) && sealed_b <= sealed_a {
        let debit = match bb {
            Some(bb) => bb.debit_ppm,
            None => challenger::debit_ppm(b.delta.unwrap_or(0.0)),
        };
        if ab.spent_ppm < debit {
            return no("the challenger's spent_ppm omits its champion's debit, sealed in its window (spec v1.7 §1.5)".into());
        }
    }
    if now >= cv.expires_at {
        return no("the champion has expired".into());
    }
    if now >= ch.expires_at {
        return no("the challenger has expired".into());
    }
    Ok(ch)
}

/// v1.5's checks 1 to 4 for a certificate that binds its tenant (v1.5 to v1.7), with the signed
/// bytes' context string.
fn tenant_bound(
    obj: &serde_json::Map<String, serde_json::Value>,
    cert: Certificate,
    tenant: &str,
    keys: &TenantKeys,
    context: &str,
) -> Result<Verified, CertError> {
    let kid = &cert.signer_key_id;
    // check() has made both present, the tenant well-formed and the signer one of the two modes
    let (Some(own), Some(signer)) = (&cert.tenant, &cert.signer) else {
        return Err(CertError::Invalid(
            "a certificate that binds its tenant needs tenant and signer".into(),
        ));
    };
    if own != tenant {
        return Err(CertError::WrongTenant(own.clone()));
    }
    let entry = keys
        .get(kid)
        .ok_or_else(|| CertError::UntrustedKey(kid.clone()))?;
    let key = public_key(&entry.key, kid)?;
    let allowed = match (&entry.mode, signer.mode.as_str()) {
        (KeyMode::Operator, "operator") => true,
        (KeyMode::Hosted { host }, "hosted") => signer.host.as_deref() == Some(host.as_str()),
        _ => false,
    };
    if !allowed {
        return Err(CertError::KeyMode(kid.clone()));
    }
    let mut msg = format!("{context}\n{tenant}\n").into_bytes();
    let body = bare_body(obj)?;
    if context == CONTEXT_V1_6 || context == CONTEXT_V1_7 {
        // v1.6 and v1.7 sign the body's SHA-256, a fixed-size message (spec v1.6 §3, v1.7 §3)
        msg.extend(Sha256::digest(&body));
    } else {
        msg.extend(body);
    }
    check_signature(&key, &cert, &msg)?;
    verified_obj(obj, cert)
}

/// A verified certificate's expiry at the caller's `now` ([`Verified::is_expired`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiry {
    /// The time the caller checked expiry at.
    pub now: UtcDateTime,
    /// The certificate's `expires_at`.
    pub expires_at: UtcDateTime,
    /// Whether `now` is not before `expires_at`.
    pub expired: bool,
}

/// The separate results of [`verify_document`]. They are never folded into one yes or no: a
/// consumer reads each.
#[derive(Debug)]
pub struct DocumentVerdict {
    /// `sha256:<hex>` of the document's JCS bytes, as [`certificate_id`] computes it, whatever the
    /// verdict; None only when the document cannot be canonicalised.
    pub certificate_id: Option<String>,
    /// What [`verify_for_tenant`] returns for the document: the form, tenant, key, key mode and
    /// signature checks.
    pub verification: Result<Verified, CertError>,
    /// The expiry at `now`, when the document verified; None when it did not.
    pub expiry: Option<Expiry>,
}

/// Verify `v` for the expected `tenant` exactly as [`verify_for_tenant`] does, check its expiry at
/// the caller's `now`, and recompute its id, returning the three as separate results.
///
/// The crate reads no clock: the caller passes `now`, so the same document, keys and `now` give the
/// same verdict wherever it runs.
pub fn verify_document(
    v: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    now: UtcDateTime,
) -> DocumentVerdict {
    document_verdict(v, verify_for_tenant(v, tenant, keys), now)
}

/// [`verify_document`] for a v1.6 certificate: [`verify_sequential`] with the expected `flow` and
/// `env`, the expiry at the caller's `now`, and the recomputed id, as separate results.
pub fn verify_sequential_document(
    v: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    flow: &str,
    env: &str,
    now: UtcDateTime,
) -> DocumentVerdict {
    document_verdict(v, verify_sequential(v, tenant, keys, flow, env), now)
}

/// [`verify_document`] for a v1.7 certificate: [`verify_attempt`] with the expected `flow` and
/// `env`, the expiry at the caller's `now`, and the recomputed id, as separate results.
pub fn verify_attempt_document(
    v: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    flow: &str,
    env: &str,
    now: UtcDateTime,
) -> DocumentVerdict {
    document_verdict(v, verify_attempt(v, tenant, keys, flow, env), now)
}

/// [`verify_promotion`] as separate results: the promotion's verdict, the challenger's expiry at
/// `now` and the challenger's recomputed id.
pub fn verify_promotion_document(
    challenger: &serde_json::Value,
    champion: &serde_json::Value,
    tenant: &str,
    keys: &TenantKeys,
    flow: &str,
    env: &str,
    now: UtcDateTime,
) -> DocumentVerdict {
    let verdict = verify_promotion(challenger, champion, tenant, keys, flow, env, now);
    document_verdict(challenger, verdict, now)
}

fn document_verdict(
    v: &serde_json::Value,
    verification: Result<Verified, CertError>,
    now: UtcDateTime,
) -> DocumentVerdict {
    let expiry = verification.as_ref().ok().map(|x| Expiry {
        now,
        expires_at: x.expires_at,
        expired: x.is_expired(now),
    });
    DocumentVerdict {
        certificate_id: certificate_id(v).ok(),
        verification,
        expiry,
    }
}

/// The value as a JSON object and its typed, checked certificate.
fn read(
    v: &serde_json::Value,
) -> Result<(&serde_json::Map<String, serde_json::Value>, Certificate), CertError> {
    let obj = v
        .as_object()
        .ok_or_else(|| CertError::Invalid("not a JSON object".into()))?;
    let invalid = |e: serde_json::Error| CertError::Invalid(e.to_string());
    // A v1.7 certificate's role, challenger and budget are read apart from the v1.6 block, so a
    // v1.6 certificate is read, and refused, exactly as before (spec v1.7 §2.5).
    let mut body = v.clone();
    let mut role = None;
    if obj.get("spec").and_then(|s| s.as_str()) == Some(SPEC_V1_7) {
        if let Some(seq) = body.get_mut("sequential").and_then(|s| s.as_object_mut()) {
            let mut own = serde_json::Map::new();
            for k in challenger::FIELDS {
                if let Some(x) = seq.remove(k) {
                    own.insert(k.to_string(), x);
                }
            }
            role = Some(serde_json::Value::Object(own));
        }
    }
    let mut cert: Certificate = serde_json::from_value(body).map_err(invalid)?;
    if let Some(r) = role {
        cert.attempt_role = Some(serde_json::from_value(r).map_err(invalid)?);
    }
    check(&cert)?;
    Ok((obj, cert))
}

/// A trusted key's base64url raw public key, which must hash to `kid`.
fn public_key(raw: &str, kid: &str) -> Result<VerifyingKey, CertError> {
    URL_SAFE_NO_PAD
        .decode(raw)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .and_then(|b| VerifyingKey::from_bytes(&b).ok())
        .filter(|k| key_id(k) == kid)
        .ok_or_else(|| CertError::BadKey(kid.to_string()))
}

/// The JCS bytes of the certificate without `signature`.
fn bare_body(obj: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>, CertError> {
    let mut body = obj.clone();
    body.remove("signature");
    canonical(&serde_json::Value::Object(body))
}

/// `verify_strict` of the certificate's signature over `msg`.
fn check_signature(key: &VerifyingKey, cert: &Certificate, msg: &[u8]) -> Result<(), CertError> {
    let sig = URL_SAFE_NO_PAD
        .decode(&cert.signature)
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
        .ok_or(CertError::BadSignature)?;
    key.verify_strict(msg, &sig)
        .map_err(|_| CertError::BadSignature)
}

fn verified_obj(
    obj: &serde_json::Map<String, serde_json::Value>,
    cert: Certificate,
) -> Result<Verified, CertError> {
    verified(&serde_json::Value::Object(obj.clone()), cert)
}

fn verified(v: &serde_json::Value, cert: Certificate) -> Result<Verified, CertError> {
    Ok(Verified {
        id: certificate_id(v)?,
        expires_at: timestamp(&cert.expires_at)?,
        cert,
    })
}

/// 1 to 128 characters of `A-Z a-z 0-9 . _ : -` (spec v1.5 §2).
fn tenant_ok(t: &str) -> bool {
    (1..=MAX_TENANT).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `ed25519:` and 16 lowercase hex characters: a key id's form.
fn key_id_form(s: &str) -> bool {
    s.strip_prefix("ed25519:")
        .is_some_and(|h| h.len() == 16 && lower_hex(h))
}

/// The schema's constraints (spec/decision-certificate.v1.schema.json, the v1.1 schema, which
/// differs only in `spec`, and the v1.2 schema) that a typed read doesn't already enforce, so this
/// verifier accepts exactly what the schemas accept; and for v1.2, the histogram and calibration map
/// checks the schema cannot express (spec v1.2 §2).
fn check(c: &Certificate) -> Result<(), CertError> {
    let bad = |m: &str| Err(CertError::Invalid(m.to_string()));
    let unit = |x: f64| (0.0..=1.0).contains(&x);
    let open = |x: f64| x > 0.0 && x < 1.0;
    let threshold = |x: f64| (0.0..=ABSTAIN_ALL).contains(&x);
    if !SPECS.contains(&c.spec.as_str()) {
        return bad("spec is not decision-certificate.v1, decision-certificate.v1.1, decision-certificate.v1.2, decision-certificate.v1.3, decision-certificate.v1.4, decision-certificate.v1.5, decision-certificate.v1.6 or decision-certificate.v1.7");
    }
    fields_for_spec(c)?;
    let mut seen = std::collections::BTreeSet::new();
    if c.options.len() < 2 || !c.options.iter().all(|o| !o.is_empty() && seen.insert(o)) {
        return bad("options needs at least 2 distinct non-empty ids");
    }
    if [
        &c.domain,
        &c.decision,
        &c.calibration_map.kind,
        &c.issuer.tool,
        &c.issuer.version,
    ]
    .iter()
    .any(|s| s.is_empty())
    {
        return bad("domain, decision, calibration_map.kind and issuer must be non-empty");
    }
    // a v1.7 certificate is a v1.6 one with three more fields (spec v1.7 §2.1)
    let v17 = c.spec == SPEC_V1_7;
    let v16 = c.spec == SPEC_V1_6 || v17;
    let v15 = c.spec == SPEC_V1_5 || v16;
    let v14 = c.spec == SPEC_V1_4 || v15;
    match (c.method.as_str(), c.risk.as_str(), c.delta, c.ucb) {
        ("ltt", "selective_error", Some(d), _) if !v16 && open(d) => {}
        ("ltt", "selective_cost", Some(d), _) if v14 && !v16 && open(d) => {}
        ("crc", "joint_error", None, None) if !v16 => {}
        ("confidence_sequence", "automated_error", Some(d), None) if v16 && open(d) => {}
        _ => return bad("method, risk, delta and ucb disagree"),
    }
    if !open(c.alpha) || !threshold(c.abstain_below) || !unit(c.coverage) {
        return bad("alpha, abstain_below or coverage out of range");
    }
    if c.ucb.is_some_and(|u| !unit(u)) || !band_ok(&c.realized_band) {
        return bad("ucb or realized_band out of range");
    }
    for s in &c.segments {
        if s.field.is_empty()
            || !threshold(s.abstain_below)
            || !unit(s.coverage)
            || s.ucb.is_some_and(|u| !unit(u))
            || s.realized_band.as_ref().is_some_and(|b| !band_ok(b))
        {
            return bad("a segment is out of range");
        }
    }
    if !matches!(
        (c.split.method.as_str(), c.split.seed),
        ("time", None) | ("seeded", Some(_))
    ) {
        return bad("split.method and split.seed disagree");
    }
    if c.rule.unscored != "abstain" || c.rule.cannot_tell_above.is_some_and(|x| !unit(x)) {
        return bad("rule out of range");
    }
    if !matches!(c.audit.mode.as_str(), "sample" | "full-label")
        || !(c.audit.rate > 0.0 && c.audit.rate <= 1.0)
    {
        return bad("audit out of range");
    }
    if !model_id_ok(&c.model_id) {
        return bad("model_id must be <backend>/<model>@<version>");
    }
    if !sha256_ok(&c.data_hash) || c.manifest_hash.as_deref().is_some_and(|h| !sha256_ok(h)) {
        return bad("data_hash and manifest_hash must be sha256:<64 hex>");
    }
    if !key_id_form(&c.signer_key_id) {
        return bad("signer_key_id must be ed25519:<16 hex>");
    }
    if c.signature.len() != 86
        || !c
            .signature
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return bad("signature must be 86 base64url characters");
    }
    timestamp(&c.fitted_at)?;
    timestamp(&c.expires_at)?;
    if let Some(w) = &c.window {
        timestamp(&w.start)?;
        timestamp(&w.end)?;
    }
    if c.spec == SPEC_V1_2 || c.spec == SPEC_V1_3 || v14 {
        histograms(c)?;
        map::check(&c.calibration_map, c.options.len())?;
    }
    if c.spec == SPEC_V1_3 || v14 {
        automated(c)?;
    }
    if v14 {
        cost(c)?;
    }
    if v15 {
        if !c.tenant.as_deref().is_some_and(tenant_ok) {
            return Err(CertError::Invalid(format!(
                "tenant must be 1 to {MAX_TENANT} characters of A-Z a-z 0-9 . _ : -"
            )));
        }
        let signer_ok =
            c.signer
                .as_ref()
                .is_some_and(|s| match (s.mode.as_str(), s.host.as_deref()) {
                    ("operator", None) => true,
                    ("hosted", Some(h)) => key_id_form(h),
                    _ => false,
                });
        if !signer_ok {
            return bad("signer must be {\"mode\": \"operator\"} or {\"mode\": \"hosted\", \"host\": \"ed25519:<16 hex>\"}");
        }
    }
    if v16 {
        sequential::check(c)?;
    }
    if v17 {
        challenger::check(c)?;
    }
    Ok(())
}

/// A v1.2 certificate has every v1.2 field, a v1.3 certificate every v1.2 and v1.3 field, and an
/// earlier certificate none of them, at the top level and in every segment. A certificate whose
/// fields belong to another spec is refused as a spec it is not, so a v1.1-shaped certificate naming
/// v1.2, or a v1.2-shaped one naming v1.3, is still refused as an unknown spec.
fn fields_for_spec(c: &Certificate) -> Result<(), CertError> {
    let v16 = c.spec == SPEC_V1_6 || c.spec == SPEC_V1_7;
    let v15 = c.spec == SPEC_V1_5 || v16;
    let v14 = c.spec == SPEC_V1_4 || v15;
    let v13 = c.spec == SPEC_V1_3 || v14;
    let v12 = c.spec == SPEC_V1_2 || v13;
    // (name, present, required by this spec): the v1.2 fields first, then the v1.3 ones.
    let mut present = vec![
        ("confidence_bins", c.confidence_bins.is_some(), v12),
        (
            "confidence_histogram",
            c.confidence_histogram.is_some(),
            v12,
        ),
        ("automate_options", c.automate_options.is_some(), v13),
        ("automated", c.automated.is_some(), v13),
        ("cost", c.cost.is_some(), v14),
        ("pvalue", c.pvalue.is_some(), v14),
        ("loss_sum", c.loss_sum.is_some(), v14),
        ("realized_cost", c.realized_cost.is_some(), v14),
        ("tenant", c.tenant.is_some(), v15),
        ("signer", c.signer.is_some(), v15),
        ("sequential", c.sequential.is_some(), v16),
    ];
    for s in &c.segments {
        present.push((
            "segments[].confidence_histogram",
            s.confidence_histogram.is_some(),
            v12,
        ));
        present.push(("segments[].automated", s.automated.is_some(), v13));
        present.push(("segments[].loss_sum", s.loss_sum.is_some(), v14));
        present.push(("segments[].realized_cost", s.realized_cost.is_some(), v14));
    }
    if let Some(a) = &c.automated {
        present.push(("automated.loss_sum", a.loss_sum.is_some(), v14));
        present.push(("automated.realized_cost", a.realized_cost.is_some(), v14));
    }
    for s in &c.segments {
        if let Some(a) = &s.automated {
            present.push(("segments[].automated.loss_sum", a.loss_sum.is_some(), v14));
            present.push((
                "segments[].automated.realized_cost",
                a.realized_cost.is_some(),
                v14,
            ));
        }
    }
    for (name, here, required) in present {
        if required && !here {
            return Err(CertError::Invalid(format!(
                "spec is not consistent with the fields: {} requires `{name}`",
                c.spec
            )));
        }
        if !required && here {
            return Err(CertError::Invalid(format!(
                "unknown field `{name}` in a {} certificate",
                c.spec
            )));
        }
    }
    Ok(())
}

/// v1.2's checks beyond the schema: the bins rise strictly from 0 to 1, and each histogram has one
/// count per bin and counts exactly its test's `n` cases.
fn histograms(c: &Certificate) -> Result<(), CertError> {
    let bins = c.confidence_bins.as_deref().unwrap_or_default();
    let rising = bins.windows(2).all(|w| w[0] < w[1]);
    if !(2..=MAX_BINS + 1).contains(&bins.len())
        || bins[0] != 0.0
        || bins[bins.len() - 1] != 1.0
        || !rising
    {
        return Err(CertError::Invalid(format!(
            "confidence_bins must rise strictly from 0 to 1, with 1 to {MAX_BINS} bins"
        )));
    }
    let tests = std::iter::once((&c.confidence_histogram, c.n))
        .chain(c.segments.iter().map(|s| (&s.confidence_histogram, s.n)));
    for (h, n) in tests {
        if let Some(Some(h)) = h {
            let total: u128 =
                h.counts.iter().map(|&x| u128::from(x)).sum::<u128>() + u128::from(h.unscored);
            if h.counts.len() != bins.len() - 1 || total != u128::from(n) {
                return Err(CertError::Invalid(
                    "a confidence_histogram needs one count per bin, and its counts and unscored must sum to n".into(),
                ));
            }
        }
    }
    Ok(())
}

/// v1.3's checks beyond the schema: `automate_options` names options of the certificate, once each
/// and in their order; each test's `automated` share is at most its `coverage`, its numbers are in
/// range, and its `ucb` and `realized_band` are null exactly where the test's are.
fn automated(c: &Certificate) -> Result<(), CertError> {
    let auto = c.automate_options.as_deref().unwrap_or_default();
    let mut at = c.options.iter();
    if auto.is_empty() || !auto.iter().all(|o| at.any(|x| x == o)) {
        return Err(CertError::Invalid(
            "automate_options must name one or more of the options, once each and in their order"
                .into(),
        ));
    }
    let unit = |x: f64| (0.0..=1.0).contains(&x);
    let tests = std::iter::once((
        &c.automated,
        c.coverage,
        c.ucb.is_some(),
        true, // the top level's realized_band is never null
    ))
    .chain(c.segments.iter().map(|s| {
        (
            &s.automated,
            s.coverage,
            s.ucb.is_some(),
            s.realized_band.is_some(),
        )
    }));
    for (a, coverage, ucb, band) in tests {
        let Some(a) = a else { continue };
        if !unit(a.coverage)
            || a.coverage > coverage
            || a.ucb.is_some_and(|u| !unit(u))
            || a.realized_band.as_ref().is_some_and(|b| !band_ok(b))
            || a.ucb.is_some() != ucb
            || a.realized_band.is_some() != band
        {
            return Err(CertError::Invalid(
                "automated must agree with its test: coverage at most the test's, and ucb and realized_band null exactly where the test's are".into(),
            ));
        }
    }
    // Every option automated: the automated cases are the answered cases, so each block is its
    // test's own numbers.
    if auto.len() == c.options.len() {
        let same = |a: &Option<Automated>, coverage: f64, ucb: Option<f64>, band: Option<&Band>| {
            a.as_ref().is_none_or(|a| {
                a.coverage == coverage && a.ucb == ucb && a.realized_band.as_ref() == band
            })
        };
        // v1.4: the loss sums (whole numbers, compared exactly) and realized costs agree too (both
        // absent before v1.4)
        let same_cost =
            |a: &Option<Automated>, ls: Option<Option<u64>>, rc: Option<Option<f64>>| {
                a.as_ref()
                    .is_none_or(|a| a.loss_sum == ls && a.realized_cost == rc)
            };
        if !same(&c.automated, c.coverage, c.ucb, Some(&c.realized_band))
            || !same_cost(&c.automated, c.loss_sum, c.realized_cost)
            || !c
                .segments
                .iter()
                .all(|s| same(&s.automated, s.coverage, s.ucb, s.realized_band.as_ref()))
            || !c
                .segments
                .iter()
                .all(|s| same_cost(&s.automated, s.loss_sum, s.realized_cost))
        {
            return Err(CertError::Invalid(
                "automated must equal its test's coverage, ucb and realized_band when every option is automated".into(),
            ));
        }
    }
    Ok(())
}

/// v1.4's checks beyond the schema (spec v1.4 §2): `cost` and `pvalue` pair with `risk`; the cost
/// matrix is options x options with a zero diagonal, whole-number entries in [0, c_max], `c_max` its
/// largest entry, above 0 and at most 10^6, and its off-diagonal entries not all equal; `loss_sum`
/// and `realized_cost` are null for the error risks, for an inherited segment and wherever their test
/// answered no case, and otherwise `loss_sum` is at most c_max * k and `realized_cost` is exactly
/// `loss_sum / (c_max * k)`, k = floor(coverage * n + 1/2) the answered cases.
/// v1.4: the largest `c_max`.
pub const MAX_C: u64 = 1_000_000;
/// v1.4: the largest `c_max * answered`, 2^53, so that it and every `loss_sum` are exact in an f64.
const SAFE_SCALE: f64 = 9_007_199_254_740_992.0;

fn cost(c: &Certificate) -> Result<(), CertError> {
    let bad = |m: &str| Err(CertError::Invalid(m.to_string()));
    let cost = c.cost.clone().flatten();
    let pvalue = c.pvalue.clone().flatten();
    let want = match c.risk.as_str() {
        "selective_error" => Some("binomial"),
        "selective_cost" => Some("hoeffding_bentkus"),
        _ => None,
    };
    if cost.is_some() != (c.risk == "selective_cost") || pvalue.as_deref() != want {
        return bad("cost, pvalue and risk disagree");
    }
    if let Some(k) = &cost {
        let n = c.options.len();
        let m = &k.matrix;
        let all = || m.iter().flatten().copied();
        let ok = m.len() == n
            && m.iter().all(|r| r.len() == n)
            && (0..n).all(|i| m[i][i] == 0)
            && all().all(|x| x <= k.c_max)
            && (1..=MAX_C).contains(&k.c_max)
            && all().max() == Some(k.c_max)
            && k.unit.as_deref() != Some("");
        if !ok {
            return bad("cost.matrix must be options x options with a zero diagonal and entries in [0, c_max], c_max its largest entry, above 0 and at most 10^6");
        }
        let off: Vec<u64> = (0..n)
            .flat_map(|i| (0..n).filter(move |&j| j != i).map(move |j| (i, j)))
            .map(|(i, j)| m[i][j])
            .collect();
        if off.iter().all(|&x| x == off[0]) {
            return bad("a cost risk needs unequal off-diagonal costs; with equal costs it is selective_error");
        }
    }
    let unit = |x: f64| (0.0..=1.0).contains(&x);
    // (realized_cost, loss_sum, coverage, its test's n, own test): each test, and each test's automated
    // cases, whose coverage is a share of the test's n
    type Row = (Option<f64>, Option<u64>, f64, u64, bool);
    let auto = |a: &Option<Automated>, n: u64, own: bool| -> Row {
        a.as_ref().map_or((None, None, 0.0, n, own), |a| {
            (
                a.realized_cost.flatten(),
                a.loss_sum.flatten(),
                a.coverage,
                n,
                own,
            )
        })
    };
    let mut tests: Vec<Row> = vec![(
        c.realized_cost.flatten(),
        c.loss_sum.flatten(),
        c.coverage,
        c.n,
        true,
    )];
    tests.extend(c.segments.iter().map(|s| {
        (
            s.realized_cost.flatten(),
            s.loss_sum.flatten(),
            s.coverage,
            s.n,
            !s.inherited,
        )
    }));
    tests.push(auto(&c.automated, c.n, true));
    tests.extend(
        c.segments
            .iter()
            .map(|s| auto(&s.automated, s.n, !s.inherited)),
    );
    for (rc, ls, coverage, n, own) in tests {
        let expect = cost.is_some() && own && coverage > 0.0;
        if rc.is_some() != expect || ls.is_some() != expect || rc.is_some_and(|x| !unit(x)) {
            return bad("realized_cost and loss_sum must be null for the error risks, an inherited segment and a test that answered no case, and only there");
        }
        if let (Some(rc), Some(ls), Some(k)) = (rc, ls, &cost) {
            // whole costs: one exact division, so every verifier, in any language, gets the same
            // number. Both operands are exact in f64 (at most 2^53).
            let answered = (coverage * n as f64 + 0.5).floor();
            // k can't be fudged by rounding: coverage is exactly k / n, one correctly rounded division
            // of two exact integers, as the issuer writes it
            if !(1..=1u64 << 53).contains(&n) || coverage != answered / n as f64 {
                return bad(
                    "coverage must be exactly answered / n, a whole number of answered cases",
                );
            }
            let ok = (1.0..=SAFE_SCALE).contains(&answered) && {
                let scale = u128::from(k.c_max) * answered as u128;
                scale <= SAFE_SCALE as u128
                    && u128::from(ls) <= scale
                    && rc == ls as f64 / scale as f64
            };
            if !ok {
                return bad("realized_cost must be loss_sum / (c_max * answered), with loss_sum at most c_max * answered");
            }
        }
    }
    Ok(())
}

/// `^[^/]+/.+@.+$`, and not ending in `@?` (an unknown version).
fn model_id_ok(m: &str) -> bool {
    // The pattern's `.` matches no line terminator.
    if m.chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
    {
        return false;
    }
    let Some((backend, rest)) = m.split_once('/') else {
        return false;
    };
    let at = rest
        .char_indices()
        .skip(1)
        .any(|(i, ch)| ch == '@' && i + 1 < rest.len());
    !backend.is_empty() && at && !m.ends_with("@?")
}

fn sha256_ok(h: &str) -> bool {
    h.strip_prefix("sha256:")
        .is_some_and(|x| x.len() == 64 && lower_hex(x))
}

fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn band_ok(b: &Band) -> bool {
    b.level > 0.0 && b.level < 1.0 && (0.0..=1.0).contains(&b.low) && (0.0..=1.0).contains(&b.high)
}

/// Parse the spec's timestamp form, `YYYY-MM-DDTHH:MM:SSZ`, and nothing else.
///
/// The form is the schema's `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$` exactly (no `t`, `z`, space,
/// fraction or numeric offset), naming a real date in years 0000 to 9999 (proleptic Gregorian, so
/// 0000-02-29 exists), hours 00 to 23, minutes 00 to 59 and seconds 00 to 60. A second of 60 (a
/// leap second, accepted at the end of any minute) reads as the last nanosecond of that minute's
/// second 59: after every time of second precision up to it, and before the next minute.
pub fn timestamp(s: &str) -> Result<UtcDateTime, CertError> {
    timestamp_parts(s)
        .ok_or_else(|| CertError::Invalid(format!("timestamp {s:?} is not YYYY-MM-DDTHH:MM:SSZ")))
}

fn timestamp_parts(s: &str) -> Option<UtcDateTime> {
    let b = s.as_bytes();
    let form = b.len() == 20
        && b.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !form {
        return None;
    }
    let n = |i: usize, len: usize| {
        b[i..i + len]
            .iter()
            .fold(0u16, |acc, &c| acc * 10 + u16::from(c - b'0'))
    };
    let month = Month::try_from(u8::try_from(n(5, 2)).ok()?).ok()?;
    let date = Date::from_calendar_date(i32::from(n(0, 4)), month, u8::try_from(n(8, 2)).ok()?);
    let (second, nano) = match n(17, 2) {
        60 => (59, 999_999_999),
        sec => (u8::try_from(sec).ok()?, 0),
    };
    let time = Time::from_hms_nano(
        u8::try_from(n(11, 2)).ok()?,
        u8::try_from(n(14, 2)).ok()?,
        second,
        nano,
    );
    Some(UtcDateTime::new(date.ok()?, time.ok()?))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> serde_json::Value {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../../fixtures/valid_segments_unicode.json"))
                .unwrap();
        f["certificate"].clone()
    }

    /// v1 and v1.1 define only `temperature`, so a `dr` map in one of them gives no probabilities,
    /// though the certificate verifies as it always did.
    #[test]
    fn dr_maps_are_applied_in_v1_2_certificates_only() {
        let mut cert: Certificate = serde_json::from_value(valid()).unwrap();
        cert.calibration_map = CalibrationMap {
            kind: "dr".into(),
            params: [("a", 1.0), ("b0", 0.0), ("b1", 0.0)]
                .iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect(),
            label_budget: None,
        };
        let v = Verified {
            id: String::new(),
            cert,
            expires_at: UtcDateTime::now(),
        };
        assert!(v.probabilities(&[1.0, 0.0]).is_none() && v.confidence(&[1.0, 0.0]).is_none());
        let mut v12 = v.clone();
        v12.cert.spec = SPEC_V1_2.into();
        assert!(v12.confidence(&[1.0, 0.0]).unwrap() > 0.73);
    }

    #[test]
    fn check_rejects_what_the_schema_rejects() {
        let typed =
            |v: &serde_json::Value| serde_json::from_value::<Certificate>(v.clone()).unwrap();
        assert!(check(&typed(&valid())).is_ok());
        let edits: [(&str, serde_json::Value); 15] = [
            ("data_hash", serde_json::json!("sha256:XYZ")),
            ("manifest_hash", serde_json::json!("md5:00")),
            ("signer_key_id", serde_json::json!("ed25519:short")),
            ("model_id", serde_json::json!("/x@y")),
            ("model_id", serde_json::json!("b/m@?")),
            (
                "window",
                serde_json::json!({"start": "2023-01-02", "end": "2023-12-29T23:59:59Z"}),
            ),
            ("expires_at", serde_json::json!("2027-01-23T12:00:00+00:00")),
            ("expires_at", serde_json::json!("2027-01-23 12:00:00Z")),
            ("fitted_at", serde_json::json!("2026-10-25t12:00:00Z")),
            ("domain", serde_json::json!("")),
            ("options", serde_json::json!(["yes", "yes"])),
            ("split", serde_json::json!({"method": "time", "seed": 3})),
            ("alpha", serde_json::json!(1.0)),
            ("signature", serde_json::json!("abc")),
            ("model_id", serde_json::json!("a/b\n@c")),
        ];
        for (field, value) in edits {
            let mut v = valid();
            v[field] = value.clone();
            assert!(check(&typed(&v)).is_err(), "{field} = {value}");
        }
    }

    #[test]
    fn nested_nullable_fields_must_be_present() {
        let paths: [(&str, &str); 5] = [
            ("segments", "ucb"),
            ("segments", "realized_band"),
            ("split", "seed"),
            ("calibration_map", "label_budget"),
            ("rule", "cannot_tell_above"),
        ];
        for (outer, inner) in paths {
            let mut v = valid();
            let o = if outer == "segments" {
                &mut v[outer][0]
            } else {
                &mut v[outer]
            };
            o.as_object_mut().unwrap().remove(inner);
            let e = serde_json::from_value::<Certificate>(v).err();
            assert!(
                e.is_some_and(|e| e.to_string().contains(inner)),
                "{outer}.{inner}"
            );
        }
    }

    fn utc(y: i32, m: Month, d: u8, hh: u8, mm: u8, ss: u8, ns: u32) -> UtcDateTime {
        UtcDateTime::new(
            Date::from_calendar_date(y, m, d).unwrap(),
            Time::from_hms_nano(hh, mm, ss, ns).unwrap(),
        )
    }

    /// The timestamps accepted and refused are the ones the 0.7.0 crate accepted and refused
    /// (`chrono`'s RFC 3339 parser behind the schema's exact form).
    #[test]
    fn timestamps_accept_the_spec_form_and_real_dates_only() {
        let at = |s: &str| timestamp(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(
            at("2027-01-23T12:00:00Z"),
            utc(2027, Month::January, 23, 12, 0, 0, 0)
        );
        assert_eq!(at("1970-01-01T00:00:00Z"), UtcDateTime::UNIX_EPOCH);
        assert_eq!(at("2024-02-29T00:00:00Z").unix_timestamp(), 1_709_164_800);
        assert_eq!(
            at("0000-01-01T00:00:00Z"),
            utc(0, Month::January, 1, 0, 0, 0, 0)
        );
        assert_eq!(
            at("9999-12-31T23:59:59Z"),
            utc(9999, Month::December, 31, 23, 59, 59, 0)
        );
        for s in [
            "2000-02-29T00:00:00Z",
            "0000-02-29T00:00:00Z",
            "2400-02-29T00:00:00Z",
            "2027-12-31T00:00:00Z",
            "2027-04-30T00:00:00Z",
            "2027-01-01T23:59:59Z",
        ] {
            at(s);
        }
        let refused = [
            // not a real date or time
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2027-04-31T00:00:00Z",
            "2027-00-01T00:00:00Z",
            "2027-13-01T00:00:00Z",
            "2027-01-00T00:00:00Z",
            "2027-01-32T00:00:00Z",
            "2027-01-23T24:00:00Z",
            "2027-01-23T12:60:00Z",
            "2027-01-23T12:00:61Z",
            "2027-01-23T12:00:99Z",
            // not the form
            "2027-01-23t12:00:00Z",
            "2027-01-23T12:00:00z",
            "2027-01-23 12:00:00Z",
            "2027-01-23T12:00:00+00:00",
            "2027-01-23T12:00:00-00:00",
            "2027-01-23T12:00:00+01:00",
            "2027-01-23T12:00:00.5Z",
            "2027-01-23T12:00:00.000Z",
            "2027-01-23T12:00:00",
            "2027-01-23",
            "2027-01-23T12:00Z",
            "2027-1-23T12:00:00Z",
            "+2027-01-23T12:00:00Z",
            "-0001-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            " 2027-01-23T12:00:00Z",
            "2027-01-23T12:00:00Z ",
            "2027-01-23T12:00:00ZZ",
            "2027-01-23T12:00:00Z\n",
            "\u{ff12}027-01-23T12:00:00Z",
            "",
        ];
        for s in refused {
            let e = timestamp(s).expect_err(s);
            assert_eq!(
                e.to_string(),
                format!(
                    "certificate is not a valid decision certificate: timestamp {s:?} is not \
                     YYYY-MM-DDTHH:MM:SSZ"
                )
            );
        }
    }

    /// A second of 60 is accepted at the end of any minute, and orders after every second of
    /// that minute and before the next one, as it did with `chrono`.
    #[test]
    fn leap_seconds_are_accepted_and_ordered() {
        let leap = timestamp("2026-12-31T23:59:60Z").unwrap();
        let before = timestamp("2026-12-31T23:59:59Z").unwrap();
        let after = timestamp("2027-01-01T00:00:00Z").unwrap();
        assert!(before < leap && leap < after);
        assert_eq!(
            leap,
            utc(2026, Month::December, 31, 23, 59, 59, 999_999_999)
        );
        let mid = timestamp("2027-06-15T12:34:60Z").unwrap();
        assert!(
            timestamp("2027-06-15T12:34:59Z").unwrap() < mid
                && mid < timestamp("2027-06-15T12:35:00Z").unwrap()
        );
        assert!(timestamp("0000-01-01T00:00:60Z").is_ok());
        assert!(timestamp("9999-12-31T23:59:60Z").is_ok());

        let mut cert: Certificate = serde_json::from_value(valid()).unwrap();
        cert.expires_at = "2026-12-31T23:59:60Z".into();
        let v = Verified {
            id: String::new(),
            expires_at: timestamp(&cert.expires_at).unwrap(),
            cert,
        };
        assert!(!v.is_expired(before));
        assert!(v.is_expired(leap));
        assert!(v.is_expired(after));
    }

    /// The same table as python/tests/test_ed25519.py: every small-order encoding is a key
    /// `verify_strict` refuses (the Python verifier must refuse the same ones).
    #[test]
    fn small_order_keys_are_weak() {
        let table = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ];
        for h in table {
            let b: [u8; 32] = (0..32)
                .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            let k = VerifyingKey::from_bytes(&b).unwrap_or_else(|e| panic!("{h}: {e}"));
            assert!(k.is_weak(), "{h}");
        }
    }

    #[test]
    fn certified_segments_set_the_threshold_and_inherited_ones_do_not() {
        let cert: Certificate = serde_json::from_value(valid()).unwrap();
        let v = Verified {
            id: String::new(),
            expires_at: timestamp(&cert.expires_at).unwrap(),
            cert,
        };
        assert_eq!(v.threshold_for(Some("east")), 0.9);
        assert_eq!(
            v.threshold_for(Some("z\u{fc}rich \u{2603}")),
            v.cert.abstain_below
        );
        assert_eq!(v.threshold_for(None), v.cert.abstain_below);
        assert!(
            v.is_expired(v.expires_at) && !v.is_expired(v.expires_at - time::Duration::seconds(1))
        );
    }
}
