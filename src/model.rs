use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedIp {
    pub ip: String,
    pub service: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub subdomain: String,
    pub ips: Vec<String>,
    pub protected: Vec<ProtectedIp>,
    pub status: HostStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Found,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Pair {
    pub subdomain: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginIp {
    pub subdomain: String,
    pub ip: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginRange {
    pub range: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderLeak {
    pub header: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtrHint {
    pub ip: String,
    pub ptr: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FaviconHash {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shodan: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Candidate {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub confidence: f64,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<Candidate>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Origins {
    pub domain: String,
    pub cname_chain: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub ct_subdomains: Vec<String>,
    pub certspotter_subdomains: Vec<String>,
    pub hackertarget_pairs: Vec<Pair>,
    pub rapiddns_pairs: Vec<Pair>,
    pub otx_pairs: Vec<Pair>,
    pub fofa_pairs: Vec<Pair>,
    pub shodan_pairs: Vec<Pair>,
    pub censys_pairs: Vec<Pair>,
    pub netlas_pairs: Vec<Pair>,
    pub criminalip_pairs: Vec<Pair>,
    pub zoomeye_pairs: Vec<Pair>,
    pub securitytrails_pairs: Vec<Pair>,
    pub virustotal_pairs: Vec<Pair>,
    pub external_subdomains: Vec<String>,
    pub favicon_hash: FaviconHash,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub favicon_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crimeflare_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_ips: Vec<String>,
    pub header_leaks: Vec<HeaderLeak>,
    pub mx_hosts: Vec<String>,
    pub txt_records: Vec<String>,
    pub ptr_hints: Vec<PtrHint>,
    pub origin_ips: Vec<OriginIp>,
    pub origin_ranges: Vec<OriginRange>,
    #[serde(flatten)]
    pub modules: BTreeMap<String, ModuleResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub results: Vec<HostResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origins: Option<Origins>,
}
