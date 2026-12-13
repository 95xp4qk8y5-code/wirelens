use crate::dns::round2;
use crate::env::classify_ip;
use crate::model::{CertInfo, HttpResult, QuicResult, TcpAttempt, TcpRaceResult, TlsResult};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use http::Request;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn build_tls_client_config(insecure: bool, alpn: Vec<Vec<u8>>) -> ClientConfig {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if insecure {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    cfg
}

async fn attempt_tcp(
    ip: IpAddr,
    port: u16,
    timeout_dur: Duration,
) -> (TcpAttempt, Option<TcpStream>) {
    let addr = SocketAddr::new(ip, port);
    let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" }.to_string();
    let class = classify_ip(ip);
    let started = Instant::now();
    match timeout(timeout_dur, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            let ms = round2(started.elapsed().as_secs_f64() * 1000.0);
            (
                TcpAttempt {
                    target_ip: ip.to_string(),
                    family,
                    class,
                    ok: true,
                    duration_ms: Some(ms),
                    error: None,
                },
                Some(stream),
            )
        }
        Ok(Err(e)) => (
            TcpAttempt {
                target_ip: ip.to_string(),
                family,
                class,
                ok: false,
                duration_ms: None,
                error: Some(e.to_string()),
            },
            None,
        ),
        Err(_) => (
            TcpAttempt {
                target_ip: ip.to_string(),
                family,
                class,
                ok: false,
                duration_ms: None,
                error: Some(format!(
                    "TCP connect timed out ({}ms)",
                    timeout_dur.as_millis()
                )),
            },
            None,
        ),
    }
}

pub async fn race_tcp(
    ipv4_cand: Option<IpAddr>,
    ipv6_cand: Option<IpAddr>,
    port: u16,
    timeout_dur: Duration,
) -> (TcpRaceResult, Option<(IpAddr, TcpStream)>) {
    let v4_fut = async {
        match ipv4_cand {
            Some(ip) => Some(attempt_tcp(ip, port, timeout_dur).await),
            None => None,
        }
    };
    let v6_fut = async {
        match ipv6_cand {
            Some(ip) => Some(attempt_tcp(ip, port, timeout_dur).await),
            None => None,
        }
    };

    let (v4_res, v6_res) = tokio::join!(v4_fut, v6_fut);

    let mut v4_attempt = None;
    let mut v4_stream = None;
    if let Some((att, st)) = v4_res {
        v4_attempt = Some(att);
        v4_stream = st;
    }

    let mut v6_attempt = None;
    let mut v6_stream = None;
    if let Some((att, st)) = v6_res {
        v6_attempt = Some(att);
        v6_stream = st;
    }

    // Choose whichever succeeded with lower RTT
    let chosen: Option<(IpAddr, TcpStream, String, f64)> = match (
        ipv4_cand.zip(v4_stream),
        v4_attempt.as_ref().and_then(|a| a.duration_ms),
        ipv6_cand.zip(v6_stream),
        v6_attempt.as_ref().and_then(|a| a.duration_ms),
    ) {
        (Some((ip4, s4)), Some(m4), Some((ip6, s6)), Some(m6)) => {
            if m6 <= m4 {
                Some((ip6, s6, "IPv6".to_string(), m6))
            } else {
                Some((ip4, s4, "IPv4".to_string(), m4))
            }
        }
        (Some((ip4, s4)), Some(m4), _, _) => Some((ip4, s4, "IPv4".to_string(), m4)),
        (_, _, Some((ip6, s6)), Some(m6)) => Some((ip6, s6, "IPv6".to_string(), m6)),
        _ => None,
    };

    match chosen {
        Some((ip, stream, fam, ms)) => (
            TcpRaceResult {
                ipv4: v4_attempt,
                ipv6: v6_attempt,
                chosen_ip: Some(ip.to_string()),
                chosen_family: Some(fam),
                chosen_ms: Some(ms),
            },
            Some((ip, stream)),
        ),
        None => (
            TcpRaceResult {
                ipv4: v4_attempt,
                ipv6: v6_attempt,
                chosen_ip: None,
                chosen_family: None,
                chosen_ms: None,
            },
            None,
        ),
    }
}

fn parse_leaf_cert(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push((*dns).to_string()),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    sans.push(format!(
                        "{}.{}.{}.{}",
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    ));
                }
                _ => {}
            }
        }
    }
    let not_after_ts = cert.validity().not_after.timestamp();
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days_remaining = (not_after_ts - now_ts) / 86_400;
    let not_after = cert
        .validity()
        .not_after
        .to_rfc2822()
        .unwrap_or_else(|_| not_after_ts.to_string());

    Some(CertInfo {
        subject,
        issuer,
        sans,
        not_after,
        days_remaining,
    })
}

fn server_name_for(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.to_string()).map_err(|_| anyhow!("Invalid TLS SNI/IP host: {host}"))
}

async fn send_http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    method: &str,
    host_header: &str,
    path: &str,
    timeout_dur: Duration,
) -> HttpResult {
    let started = Instant::now();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: wirelens/0.1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );

    if let Err(e) = timeout(timeout_dur, stream.write_all(req.as_bytes())).await {
        return HttpResult {
            ok: false,
            protocol: "HTTP/1.1".to_string(),
            status: None,
            ttfb_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            headers: BTreeMap::new(),
            alt_svc_h3: false,
            error: Some(format!("HTTP/1.1 write timed out: {e}")),
        };
    }

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut ttfb_ms = None;

    let read_res = timeout(timeout_dur, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if ttfb_ms.is_none() {
                ttfb_ms = Some(round2(started.elapsed().as_secs_f64() * 1000.0));
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() >= 16384 {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    let ttfb = ttfb_ms.unwrap_or_else(|| round2(started.elapsed().as_secs_f64() * 1000.0));
    if let Err(_) | Ok(Err(_)) = read_res {
        if raw.is_empty() {
            return HttpResult {
                ok: false,
                protocol: "HTTP/1.1".to_string(),
                status: None,
                ttfb_ms: ttfb,
                headers: BTreeMap::new(),
                alt_svc_h3: false,
                error: Some("Failed reading HTTP/1.1 response".to_string()),
            };
        }
    }

    let head_str = String::from_utf8_lossy(&raw);
    let header_block = head_str.split("\r\n\r\n").next().unwrap_or(&head_str);
    let mut lines = header_block.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            if matches!(
                lk.as_str(),
                "server" | "alt-svc" | "cf-ray" | "via" | "x-cache" | "location" | "content-type"
            ) {
                headers.insert(lk, v.trim().to_string());
            }
        }
    }

    let alt_svc_h3 = headers
        .get("alt-svc")
        .map(|v| v.to_ascii_lowercase().contains("h3"))
        .unwrap_or(false);

    HttpResult {
        ok: status.is_some(),
        protocol: "HTTP/1.1".to_string(),
        status,
        ttfb_ms: ttfb,
        headers,
        alt_svc_h3,
        error: if status.is_some() {
            None
        } else {
            Some("Unparseable HTTP/1.1 status line".to_string())
        },
    }
}

async fn send_http2<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    method: &str,
    scheme: &str,
    host_header: &str,
    path: &str,
    timeout_dur: Duration,
) -> HttpResult {
    let started = Instant::now();
    let res = timeout(timeout_dur, async {
        let (mut send_req, conn) = h2::client::handshake(stream).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let uri = format!("{scheme}://{host_header}{path}");
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("user-agent", "wirelens/0.1.0")
            .header("accept", "*/*")
            .body(())?;

        let (resp_fut, _send_stream) = send_req.send_request(request, true)?;
        let response = resp_fut.await?;
        let ttfb_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
        let status = response.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in response.headers() {
            let lk = k.as_str().to_ascii_lowercase();
            if matches!(
                lk.as_str(),
                "server" | "alt-svc" | "cf-ray" | "via" | "x-cache" | "location" | "content-type"
            ) {
                if let Ok(vs) = v.to_str() {
                    headers.insert(lk, vs.to_string());
                }
            }
        }
        let alt_svc_h3 = headers
            .get("alt-svc")
            .map(|v| v.to_ascii_lowercase().contains("h3"))
            .unwrap_or(false);

        // Drain first frame cleanly without reading full body
        let mut body = response.into_body();
        let _: Option<std::result::Result<Bytes, h2::Error>> =
            timeout(Duration::from_millis(200), body.data())
                .await
                .ok()
                .flatten();

        Ok::<HttpResult, anyhow::Error>(HttpResult {
            ok: true,
            protocol: "HTTP/2".to_string(),
            status: Some(status),
            ttfb_ms,
            headers,
            alt_svc_h3,
            error: None,
        })
    })
    .await;

    match res {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => HttpResult {
            ok: false,
            protocol: "HTTP/2".to_string(),
            status: None,
            ttfb_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            headers: BTreeMap::new(),
            alt_svc_h3: false,
            error: Some(e.to_string()),
        },
        Err(_) => HttpResult {
            ok: false,
            protocol: "HTTP/2".to_string(),
            status: None,
            ttfb_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            headers: BTreeMap::new(),
            alt_svc_h3: false,
            error: Some(format!("HTTP/2 timed out ({}ms)", timeout_dur.as_millis())),
        },
    }
}

pub async fn probe_https(
    stream: TcpStream,
    host: &str,
    port: u16,
    path: &str,
    method: &str,
    insecure: bool,
    timeout_dur: Duration,
) -> (TlsResult, Option<HttpResult>) {
    let started = Instant::now();
    let cfg = build_tls_client_config(insecure, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let connector = TlsConnector::from(Arc::new(cfg));
    let sni = match server_name_for(host) {
        Ok(s) => s,
        Err(e) => {
            return (
                TlsResult {
                    ok: false,
                    duration_ms: 0.0,
                    protocol: None,
                    cipher_suite: None,
                    alpn: None,
                    verified: !insecure,
                    cert: None,
                    error: Some(e.to_string()),
                },
                None,
            )
        }
    };

    let tls_stream = match timeout(timeout_dur, connector.connect(sni, stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return (
                TlsResult {
                    ok: false,
                    duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                    protocol: None,
                    cipher_suite: None,
                    alpn: None,
                    verified: !insecure,
                    cert: None,
                    error: Some(e.to_string()),
                },
                None,
            )
        }
        Err(_) => {
            return (
                TlsResult {
                    ok: false,
                    duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                    protocol: None,
                    cipher_suite: None,
                    alpn: None,
                    verified: !insecure,
                    cert: None,
                    error: Some(format!(
                        "TLS handshake timed out ({}ms)",
                        timeout_dur.as_millis()
                    )),
                },
                None,
            )
        }
    };

    let tls_ms = round2(started.elapsed().as_secs_f64() * 1000.0);
    let (_, conn) = tls_stream.get_ref();
    let protocol = conn.protocol_version().map(|v| format!("{v:?}"));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()));
    let alpn = conn
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).to_string());
    let cert = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|c| parse_leaf_cert(c.as_ref()));

    let tls_res = TlsResult {
        ok: true,
        duration_ms: tls_ms,
        protocol,
        cipher_suite,
        alpn: alpn.clone(),
        verified: !insecure,
        cert,
        error: None,
    };

    let host_header = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    let http_res = if alpn.as_deref() == Some("h2") {
        send_http2(tls_stream, method, "https", &host_header, path, timeout_dur).await
    } else {
        send_http1(tls_stream, method, &host_header, path, timeout_dur).await
    };

    (tls_res, Some(http_res))
}

pub async fn probe_http_plain(
    stream: TcpStream,
    host: &str,
    port: u16,
    path: &str,
    method: &str,
    timeout_dur: Duration,
) -> HttpResult {
    let host_header = if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    send_http1(stream, method, &host_header, path, timeout_dur).await
}

pub async fn probe_quic_h3(
    ip: IpAddr,
    port: u16,
    host: &str,
    insecure: bool,
    timeout_dur: Duration,
) -> QuicResult {
    let started = Instant::now();
    let tls_cfg = build_tls_client_config(insecure, vec![b"h3".to_vec()]);
    let quic_crypto = match quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg) {
        Ok(c) => c,
        Err(e) => {
            return QuicResult {
                attempted: true,
                ok: false,
                target_ip: Some(ip.to_string()),
                duration_ms: None,
                alpn: None,
                error: Some(e.to_string()),
            }
        }
    };

    let bind_addr: SocketAddr = if ip.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };

    let mut endpoint = match quinn::Endpoint::client(bind_addr) {
        Ok(e) => e,
        Err(e) => {
            return QuicResult {
                attempted: true,
                ok: false,
                target_ip: Some(ip.to_string()),
                duration_ms: None,
                alpn: None,
                error: Some(e.to_string()),
            }
        }
    };

    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

    let target = SocketAddr::new(ip, port);
    let connecting = match endpoint.connect(target, host) {
        Ok(c) => c,
        Err(e) => {
            return QuicResult {
                attempted: true,
                ok: false,
                target_ip: Some(ip.to_string()),
                duration_ms: None,
                alpn: None,
                error: Some(e.to_string()),
            }
        }
    };

    match timeout(timeout_dur, connecting).await {
        Ok(Ok(conn)) => {
            let ms = round2(started.elapsed().as_secs_f64() * 1000.0);
            let alpn = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|h| h.protocol)
                .map(|p| String::from_utf8_lossy(&p).to_string());
            conn.close(0u32.into(), b"done");
            QuicResult {
                attempted: true,
                ok: true,
                target_ip: Some(ip.to_string()),
                duration_ms: Some(ms),
                alpn,
                error: None,
            }
        }
        Ok(Err(e)) => QuicResult {
            attempted: true,
            ok: false,
            target_ip: Some(ip.to_string()),
            duration_ms: None,
            alpn: None,
            error: Some(e.to_string()),
        },
        Err(_) => QuicResult {
            attempted: true,
            ok: false,
            target_ip: Some(ip.to_string()),
            duration_ms: None,
            alpn: None,
            error: Some(format!(
                "QUIC/UDP handshake timed out ({}ms)",
                timeout_dur.as_millis()
            )),
        },
    }
}
