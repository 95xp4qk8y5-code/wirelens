use crate::model::{FindingLevel, ProbeReport};
use std::io::IsTerminal;

fn use_ansi(no_color: bool) -> bool {
    if no_color || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn paint(s: &str, code: &str, ansi: bool) -> String {
    if ansi {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn bar(ms: f64, scale_max: f64) -> String {
    let width = 22usize;
    let filled = if scale_max <= 0.0 {
        1
    } else {
        ((ms / scale_max) * width as f64)
            .round()
            .clamp(1.0, width as f64) as usize
    };
    format!("{}{}", "#".repeat(filled), ".".repeat(width - filled))
}

pub fn render_terminal(report: &ProbeReport, no_color: bool) -> String {
    let ansi = use_ansi(no_color);
    let mut lines = Vec::new();

    lines.push(format!(
        "{} v{}  Target: {}  (Total {:.1}ms)",
        paint("wirelens", "1", ansi),
        report.version,
        paint(&report.url, "1;36", ansi),
        report.total_ms
    ));

    if !report.env.system_nameservers.is_empty() {
        lines.push(format!(
            "Nameservers: {}",
            report.env.system_nameservers.join(", ")
        ));
    }

    // DNS Layer
    lines.push(String::new());
    lines.push(paint("1. DNS Resolution", "1", ansi));
    if report.dns.ok {
        let v4_list: Vec<String> = report
            .dns
            .ipv4
            .iter()
            .take(3)
            .map(|i| format!("{} {}", i.ip, i.class.badge()))
            .collect();
        let v6_list: Vec<String> = report
            .dns
            .ipv6
            .iter()
            .take(2)
            .map(|i| format!("{} {}", i.ip, i.class.badge()))
            .collect();
        lines.push(format!(
            "  [OK] System DNS ({:.1}ms)  IPv4: {}  IPv6: {}",
            report.dns.duration_ms,
            if v4_list.is_empty() {
                "none".to_string()
            } else {
                v4_list.join(", ")
            },
            if v6_list.is_empty() {
                "none".to_string()
            } else {
                v6_list.join(", ")
            }
        ));
    } else {
        lines.push(format!(
            "  {} System DNS failed: {}",
            paint("[FAIL]", "1;31", ansi),
            report.dns.error.as_deref().unwrap_or("unknown")
        ));
    }

    if let Some(dd) = &report.direct_dns {
        let ips: Vec<String> = dd
            .ipv4
            .iter()
            .chain(dd.ipv6.iter())
            .take(4)
            .map(|i| format!("{} {}", i.ip, i.class.badge()))
            .collect();
        if dd.ok {
            lines.push(format!(
                "  [OK] Direct DNS {} ({:.1}ms): {}",
                dd.server,
                dd.duration_ms,
                ips.join(", ")
            ));
        } else {
            lines.push(format!(
                "  [WARN] Direct DNS {} failed: {}",
                dd.server,
                dd.error.as_deref().unwrap_or("error")
            ));
        }
    }

    // Waterfall
    lines.push(String::new());
    lines.push(paint("2. Layer Timing Waterfall", "1", ansi));
    let mut max_ms = report.dns.duration_ms.max(1.0);
    if let Some(a) = &report.tcp.ipv4 {
        if let Some(m) = a.duration_ms {
            max_ms = max_ms.max(m);
        }
    }
    if let Some(a) = &report.tcp.ipv6 {
        if let Some(m) = a.duration_ms {
            max_ms = max_ms.max(m);
        }
    }
    if let Some(t) = &report.tls {
        max_ms = max_ms.max(t.duration_ms);
    }
    if let Some(h) = &report.http {
        max_ms = max_ms.max(h.ttfb_ms);
    }
    if let Some(q) = &report.quic {
        if let Some(m) = q.duration_ms {
            max_ms = max_ms.max(m);
        }
    }

    lines.push(format!(
        "  {:<10} [{}] {:>7.1}ms  {}",
        "DNS",
        bar(report.dns.duration_ms, max_ms),
        report.dns.duration_ms,
        if report.dns.ok { "[OK]" } else { "[FAIL]" }
    ));

    if let Some(v4) = &report.tcp.ipv4 {
        match v4.duration_ms {
            Some(m) => lines.push(format!(
                "  {:<10} [{}] {:>7.1}ms  [OK] {} {}",
                "TCP IPv4",
                bar(m, max_ms),
                m,
                v4.target_ip,
                v4.class.badge()
            )),
            None => lines.push(format!(
                "  {:<10} [{}]     ---   [FAIL] {} ({})",
                "TCP IPv4",
                ".".repeat(22),
                v4.target_ip,
                v4.error.as_deref().unwrap_or("failed")
            )),
        }
    }

    if let Some(v6) = &report.tcp.ipv6 {
        match v6.duration_ms {
            Some(m) => lines.push(format!(
                "  {:<10} [{}] {:>7.1}ms  [OK] {} {}",
                "TCP IPv6",
                bar(m, max_ms),
                m,
                v6.target_ip,
                v6.class.badge()
            )),
            None => lines.push(format!(
                "  {:<10} [{}]     ---   [FAIL] {} ({})",
                "TCP IPv6",
                ".".repeat(22),
                v6.target_ip,
                v6.error.as_deref().unwrap_or("failed")
            )),
        }
    }

    if let Some(tls) = &report.tls {
        if tls.ok {
            lines.push(format!(
                "  {:<10} [{}] {:>7.1}ms  [OK] {} / ALPN:{}",
                "TLS",
                bar(tls.duration_ms, max_ms),
                tls.duration_ms,
                tls.protocol.as_deref().unwrap_or("?"),
                tls.alpn.as_deref().unwrap_or("none")
            ));
        } else {
            lines.push(format!(
                "  {:<10} [{}] {:>7.1}ms  [FAIL] {}",
                "TLS",
                ".".repeat(22),
                tls.duration_ms,
                tls.error.as_deref().unwrap_or("failed")
            ));
        }
    }

    if let Some(http) = &report.http {
        if http.ok {
            lines.push(format!(
                "  {:<10} [{}] {:>7.1}ms  [OK] {} {}",
                "HTTP TTFB",
                bar(http.ttfb_ms, max_ms),
                http.ttfb_ms,
                http.protocol,
                http.status.map(|s| s.to_string()).unwrap_or_default()
            ));
        } else {
            lines.push(format!(
                "  {:<10} [{}] {:>7.1}ms  [FAIL] {}",
                "HTTP TTFB",
                ".".repeat(22),
                http.ttfb_ms,
                http.error.as_deref().unwrap_or("failed")
            ));
        }
    }

    if let Some(quic) = &report.quic {
        if quic.attempted {
            match quic.duration_ms {
                Some(m) => lines.push(format!(
                    "  {:<10} [{}] {:>7.1}ms  [OK] QUIC ALPN:{}",
                    "QUIC / H3",
                    bar(m, max_ms),
                    m,
                    quic.alpn.as_deref().unwrap_or("h3")
                )),
                None => {
                    let server_advertises_h3 =
                        report.http.as_ref().map(|h| h.alt_svc_h3).unwrap_or(false);
                    let badge = if server_advertises_h3 {
                        "[WARN]"
                    } else {
                        "[INFO]"
                    };
                    let detail = if server_advertises_h3 {
                        quic.error.as_deref().unwrap_or("unreachable")
                    } else {
                        "not offered / no UDP response"
                    };
                    lines.push(format!(
                        "  {:<10} [{}]     ---   {badge} {detail}",
                        "QUIC / H3",
                        ".".repeat(22),
                    ));
                }
            }
        }
    }

    // TLS & HTTP Metadata
    if let Some(tls) = &report.tls {
        if tls.ok {
            lines.push(String::new());
            lines.push(paint("3. TLS & HTTP Details", "1", ansi));
            lines.push(format!(
                "  Cipher: {}  Verified: {}",
                tls.cipher_suite.as_deref().unwrap_or("unknown"),
                if tls.verified {
                    "yes"
                } else {
                    "NO (--insecure)"
                }
            ));
            if let Some(cert) = &tls.cert {
                lines.push(format!("  Subject: {}", cert.subject));
                lines.push(format!(
                    "  Issuer:  {}  (Expires in {} days)",
                    cert.issuer, cert.days_remaining
                ));
            }
        }
    }
    if let Some(http) = &report.http {
        if !http.headers.is_empty() {
            if report.tls.as_ref().map(|t| !t.ok).unwrap_or(true) {
                lines.push(String::new());
                lines.push(paint("3. HTTP Details", "1", ansi));
            }
            for (k, v) in &http.headers {
                lines.push(format!("  Header {k}: {v}"));
            }
        }
    }

    // Findings
    lines.push(String::new());
    lines.push(paint("4. Diagnostic Findings", "1", ansi));
    for f in &report.findings {
        let badge = match f.level {
            FindingLevel::Ok => paint(f.level.badge(), "1;32", ansi),
            FindingLevel::Info => paint(f.level.badge(), "36", ansi),
            FindingLevel::Warn => paint(f.level.badge(), "1;33", ansi),
            FindingLevel::Fail => paint(f.level.badge(), "1;31", ansi),
        };
        lines.push(format!("  {badge} ({}) {}", f.code, f.message));
    }

    lines.join("\n")
}
