use crate::model::{
    DiagnosticFinding, DirectDnsResult, DnsResult, EnvContext, FindingLevel, HttpResult, IpClass,
    QuicResult, TcpRaceResult, TlsResult,
};
use std::collections::BTreeSet;

pub fn build_findings(
    env: &EnvContext,
    dns: &DnsResult,
    direct_dns: Option<&DirectDnsResult>,
    tcp: &TcpRaceResult,
    tls: Option<&TlsResult>,
    http: Option<&HttpResult>,
    quic: Option<&QuicResult>,
) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();

    if !env.proxies.is_empty() {
        let keys: Vec<&str> = env.proxies.keys().map(String::as_str).collect();
        out.push(DiagnosticFinding {
            code: "PROXY_ENV_ACTIVE".to_string(),
            level: FindingLevel::Info,
            message: format!(
                "Proxy env var(s) set ({}); wirelens probes sockets directly to expose underlying network truth.",
                keys.join(", ")
            ),
        });
    }

    let has_fake_ip = dns
        .ipv4
        .iter()
        .chain(dns.ipv6.iter())
        .any(|i| i.class == IpClass::FakeIp);
    if has_fake_ip {
        out.push(DiagnosticFinding {
            code: "FAKE_IP_DETECTED".to_string(),
            level: FindingLevel::Warn,
            message: "System DNS returned RFC 2544 Fake-IP (198.18.0.0/15). Traffic is intercepted by a local transparent proxy; TCP RTT reflects the local proxy hop, not origin distance.".to_string(),
        });
    }

    if !dns.ok {
        out.push(DiagnosticFinding {
            code: "DNS_FAILED".to_string(),
            level: FindingLevel::Fail,
            message: format!(
                "System DNS lookup failed: {}",
                dns.error.as_deref().unwrap_or("unknown error")
            ),
        });
    } else if dns.duration_ms > 150.0 {
        out.push(DiagnosticFinding {
            code: "SLOW_DNS".to_string(),
            level: FindingLevel::Warn,
            message: format!("System DNS lookup took {:.1}ms (>150ms).", dns.duration_ms),
        });
    }

    if let Some(dd) = direct_dns {
        if dd.ok && dns.ok {
            let sys_set: BTreeSet<&str> = dns
                .ipv4
                .iter()
                .chain(dns.ipv6.iter())
                .map(|i| i.ip.as_str())
                .collect();
            let dir_set: BTreeSet<&str> = dd
                .ipv4
                .iter()
                .chain(dd.ipv6.iter())
                .map(|i| i.ip.as_str())
                .collect();
            if sys_set.is_disjoint(&dir_set) && !sys_set.is_empty() && !dir_set.is_empty() {
                out.push(DiagnosticFinding {
                    code: "DNS_DISCREPANCY".to_string(),
                    level: FindingLevel::Warn,
                    message: format!(
                        "System DNS and direct DNS ({}) returned disjoint IP sets (CDN geo-split, Fake-IP, or DNS interception).",
                        dd.server
                    ),
                });
            }
        }
    }

    // Dual-stack IPv4 vs IPv6 diagnostics
    match (&tcp.ipv4, &tcp.ipv6) {
        (Some(v4), Some(v6)) => {
            if v4.ok && !v6.ok {
                out.push(DiagnosticFinding {
                    code: "IPV6_BLACKHOLE".to_string(),
                    level: FindingLevel::Warn,
                    message: format!(
                        "AAAA record exists ({}) but IPv6 TCP failed ({}). Clients using Happy Eyeballs may suffer a 250ms+ fallback delay.",
                        v6.target_ip,
                        v6.error.as_deref().unwrap_or("unreachable")
                    ),
                });
            } else if !v4.ok && v6.ok {
                out.push(DiagnosticFinding {
                    code: "IPV4_FAILED_IPV6_OK".to_string(),
                    level: FindingLevel::Warn,
                    message: format!(
                        "IPv4 TCP failed ({}) while IPv6 ({}) succeeded.",
                        v4.error.as_deref().unwrap_or("failed"),
                        v6.target_ip
                    ),
                });
            } else if let (Some(m4), Some(m6)) = (v4.duration_ms, v6.duration_ms) {
                let delta = (m6 - m4).abs();
                if delta >= 20.0 {
                    if m6 > m4 {
                        out.push(DiagnosticFinding {
                            code: "IPV6_SLOWER".to_string(),
                            level: FindingLevel::Info,
                            message: format!(
                                "IPv6 TCP ({m6:.1}ms) is {delta:.1}ms slower than IPv4 ({m4:.1}ms)."
                            ),
                        });
                    } else {
                        out.push(DiagnosticFinding {
                            code: "IPV6_FASTER".to_string(),
                            level: FindingLevel::Ok,
                            message: format!(
                                "IPv6 TCP ({m6:.1}ms) is {delta:.1}ms faster than IPv4 ({m4:.1}ms)."
                            ),
                        });
                    }
                }
            }
        }
        (Some(v4), None) if !v4.ok => {
            out.push(DiagnosticFinding {
                code: "TCP_FAILED".to_string(),
                level: FindingLevel::Fail,
                message: format!(
                    "TCP connect to {} failed: {}",
                    v4.target_ip,
                    v4.error.as_deref().unwrap_or("failed")
                ),
            });
        }
        (None, Some(v6)) if !v6.ok => {
            out.push(DiagnosticFinding {
                code: "TCP_FAILED".to_string(),
                level: FindingLevel::Fail,
                message: format!(
                    "TCP connect to {} failed: {}",
                    v6.target_ip,
                    v6.error.as_deref().unwrap_or("failed")
                ),
            });
        }
        _ => {}
    }

    if let Some(t) = tls {
        if !t.ok {
            out.push(DiagnosticFinding {
                code: "TLS_FAILED".to_string(),
                level: FindingLevel::Fail,
                message: format!(
                    "TLS handshake failed: {}",
                    t.error.as_deref().unwrap_or("unknown error")
                ),
            });
        } else {
            if !t.verified {
                out.push(DiagnosticFinding {
                    code: "TLS_INSECURE".to_string(),
                    level: FindingLevel::Warn,
                    message: "Certificate verification was skipped (--insecure).".to_string(),
                });
            }
            if let Some(cert) = &t.cert {
                if cert.days_remaining <= 0 {
                    out.push(DiagnosticFinding {
                        code: "CERT_EXPIRED".to_string(),
                        level: FindingLevel::Fail,
                        message: format!(
                            "Leaf TLS certificate is expired ({} days remaining).",
                            cert.days_remaining
                        ),
                    });
                } else if cert.days_remaining <= 14 {
                    out.push(DiagnosticFinding {
                        code: "CERT_EXPIRING_SOON".to_string(),
                        level: FindingLevel::Warn,
                        message: format!(
                            "Leaf TLS certificate expires in {} day(s).",
                            cert.days_remaining
                        ),
                    });
                }
            }
        }
    }

    if let Some(h) = http {
        if !h.ok {
            out.push(DiagnosticFinding {
                code: "HTTP_FAILED".to_string(),
                level: FindingLevel::Fail,
                message: format!(
                    "HTTP probe failed: {}",
                    h.error.as_deref().unwrap_or("unknown error")
                ),
            });
        } else if h.ttfb_ms > 600.0 {
            out.push(DiagnosticFinding {
                code: "SLOW_TTFB".to_string(),
                level: FindingLevel::Warn,
                message: format!("HTTP TTFB took {:.1}ms (>600ms).", h.ttfb_ms),
            });
        }

        if let Some(q) = quic {
            if q.attempted {
                if !q.ok && h.alt_svc_h3 {
                    out.push(DiagnosticFinding {
                        code: "HTTP3_BLOCKED".to_string(),
                        level: FindingLevel::Warn,
                        message: format!(
                            "Server advertises Alt-Svc HTTP/3, but UDP QUIC handshake failed ({}). UDP/443 may be blocked or deprioritized.",
                            q.error.as_deref().unwrap_or("timeout")
                        ),
                    });
                } else if q.ok {
                    if let (Some(qms), Some(tcp_ms), Some(tls_r)) =
                        (q.duration_ms, tcp.chosen_ms, tls.filter(|t| t.ok))
                    {
                        let tcp_tls = tcp_ms + tls_r.duration_ms;
                        let diff = tcp_tls - qms;
                        if diff >= 10.0 {
                            out.push(DiagnosticFinding {
                                code: "HTTP3_FASTER".to_string(),
                                level: FindingLevel::Ok,
                                message: format!(
                                    "QUIC/H3 handshake ({qms:.1}ms) beat TCP+TLS ({tcp_tls:.1}ms) by {diff:.1}ms."
                                ),
                            });
                        } else {
                            out.push(DiagnosticFinding {
                                code: "HTTP3_OK".to_string(),
                                level: FindingLevel::Ok,
                                message: format!("QUIC/H3 handshake succeeded in {qms:.1}ms."),
                            });
                        }
                    }
                }
            }
        }
    }

    if out.is_empty() {
        out.push(DiagnosticFinding {
            code: "PATH_HEALTHY".to_string(),
            level: FindingLevel::Ok,
            message: "All probed network layers completed cleanly with no anomalies.".to_string(),
        });
    }

    out
}
