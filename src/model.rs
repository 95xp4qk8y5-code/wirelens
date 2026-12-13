use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpClass {
    Public,
    FakeIp,
    Cgnat,
    Private,
    Loopback,
}

impl IpClass {
    pub fn badge(self) -> &'static str {
        match self {
            IpClass::Public => "[PUBLIC]",
            IpClass::FakeIp => "[FAKE-IP]",
            IpClass::Cgnat => "[CGNAT]",
            IpClass::Private => "[PRIVATE]",
            IpClass::Loopback => "[LOOPBACK]",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpInfo {
    pub ip: String,
    pub family: String,
    pub class: IpClass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvContext {
    pub proxies: BTreeMap<String, String>,
    pub system_nameservers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResult {
    pub ok: bool,
    pub duration_ms: f64,
    pub ipv4: Vec<IpInfo>,
    pub ipv6: Vec<IpInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectDnsResult {
    pub server: String,
    pub ok: bool,
    pub duration_ms: f64,
    pub ipv4: Vec<IpInfo>,
    pub ipv6: Vec<IpInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpAttempt {
    pub target_ip: String,
    pub family: String,
    pub class: IpClass,
    pub ok: bool,
    pub duration_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpRaceResult {
    pub ipv4: Option<TcpAttempt>,
    pub ipv6: Option<TcpAttempt>,
    pub chosen_ip: Option<String>,
    pub chosen_family: Option<String>,
    pub chosen_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_after: String,
    pub days_remaining: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsResult {
    pub ok: bool,
    pub duration_ms: f64,
    pub protocol: Option<String>,
    pub cipher_suite: Option<String>,
    pub alpn: Option<String>,
    pub verified: bool,
    pub cert: Option<CertInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResult {
    pub ok: bool,
    pub protocol: String,
    pub status: Option<u16>,
    pub ttfb_ms: f64,
    pub headers: BTreeMap<String, String>,
    pub alt_svc_h3: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicResult {
    pub attempted: bool,
    pub ok: bool,
    pub target_ip: Option<String>,
    pub duration_ms: Option<f64>,
    pub alpn: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingLevel {
    Ok,
    Info,
    Warn,
    Fail,
}

impl FindingLevel {
    pub fn badge(self) -> &'static str {
        match self {
            FindingLevel::Ok => "[OK]",
            FindingLevel::Info => "[INFO]",
            FindingLevel::Warn => "[WARN]",
            FindingLevel::Fail => "[FAIL]",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub code: String,
    pub level: FindingLevel,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub version: String,
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub env: EnvContext,
    pub dns: DnsResult,
    pub direct_dns: Option<DirectDnsResult>,
    pub tcp: TcpRaceResult,
    pub tls: Option<TlsResult>,
    pub http: Option<HttpResult>,
    pub quic: Option<QuicResult>,
    pub total_ms: f64,
    pub findings: Vec<DiagnosticFinding>,
}
