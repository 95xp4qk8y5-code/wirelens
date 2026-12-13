pub mod diagnose;
pub mod dns;
pub mod env;
pub mod model;
pub mod probe;
pub mod render;

use anyhow::{anyhow, Result};
use model::{ProbeReport, QuicResult};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use url::Url;

pub const WIRELENS_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub target: String,
    pub method: String,
    pub dns_server: Option<String>,
    pub ipv4_only: bool,
    pub ipv6_only: bool,
    pub probe_h3: bool,
    pub insecure: bool,
    pub timeout_ms: u64,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            method: "HEAD".to_string(),
            dns_server: None,
            ipv4_only: false,
            ipv6_only: false,
            probe_h3: true,
            insecure: false,
            timeout_ms: 4000,
        }
    }
}

pub fn parse_target_url(raw: &str) -> Result<Url> {
    let normalized = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let parsed = Url::parse(&normalized)?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(anyhow!(
            "Unsupported scheme '{}'; expected http or https",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none() {
        return Err(anyhow!("Target URL is missing a host: {raw}"));
    }
    Ok(parsed)
}

pub async fn run_probe(opts: &ProbeOptions) -> Result<ProbeReport> {
    let total_start = Instant::now();
    let url = parse_target_url(&opts.target)?;
    let scheme = url.scheme().to_string();
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("Missing host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("Missing port"))?;
    let mut path = url.path().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let timeout_dur = Duration::from_millis(opts.timeout_ms.max(200));
    let env_ctx = env::collect_env_context();

    let (dns_res, direct_dns) = match &opts.dns_server {
        Some(server) => {
            let (sys, dir) = tokio::join!(
                dns::resolve_system(&host, port, timeout_dur),
                dns::query_direct_dns(server, &host, timeout_dur)
            );
            (sys, Some(dir))
        }
        None => (dns::resolve_system(&host, port, timeout_dur).await, None),
    };

    let v4_cand: Option<IpAddr> = if opts.ipv6_only {
        None
    } else {
        dns_res.ipv4.first().and_then(|i| i.ip.parse().ok())
    };
    let v6_cand: Option<IpAddr> = if opts.ipv4_only {
        None
    } else {
        dns_res.ipv6.first().and_then(|i| i.ip.parse().ok())
    };

    let (tcp_res, chosen_conn) = probe::race_tcp(v4_cand, v6_cand, port, timeout_dur).await;

    let mut tls_res = None;
    let mut http_res = None;
    let mut quic_res: Option<QuicResult> = None;

    if let Some((chosen_ip, stream)) = chosen_conn {
        if scheme == "https" {
            let https_fut = probe::probe_https(
                stream,
                &host,
                port,
                &path,
                &opts.method,
                opts.insecure,
                timeout_dur,
            );
            if opts.probe_h3 {
                let quic_timeout = Duration::from_millis(opts.timeout_ms.clamp(500, 1500));
                let quic_fut =
                    probe::probe_quic_h3(chosen_ip, port, &host, opts.insecure, quic_timeout);
                let ((t, h), q) = tokio::join!(https_fut, quic_fut);
                tls_res = Some(t);
                http_res = h;
                quic_res = Some(q);
            } else {
                let (t, h) = https_fut.await;
                tls_res = Some(t);
                http_res = h;
            }
        } else {
            let h = probe::probe_http_plain(stream, &host, port, &path, &opts.method, timeout_dur)
                .await;
            http_res = Some(h);
        }
    }

    let findings = diagnose::build_findings(
        &env_ctx,
        &dns_res,
        direct_dns.as_ref(),
        &tcp_res,
        tls_res.as_ref(),
        http_res.as_ref(),
        quic_res.as_ref(),
    );

    Ok(ProbeReport {
        version: WIRELENS_VERSION.to_string(),
        url: url.to_string(),
        scheme,
        host,
        port,
        path,
        env: env_ctx,
        dns: dns_res,
        direct_dns,
        tcp: tcp_res,
        tls: tls_res,
        http: http_res,
        quic: quic_res,
        total_ms: dns::round2(total_start.elapsed().as_secs_f64() * 1000.0),
        findings,
    })
}
