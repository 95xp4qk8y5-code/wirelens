use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wirelens::diagnose::build_findings;
use wirelens::dns::{build_dns_query, parse_dns_answers};
use wirelens::env::classify_ip;
use wirelens::model::{
    DnsResult, EnvContext, HttpResult, IpClass, IpInfo, QuicResult, TcpAttempt, TcpRaceResult,
    TlsResult,
};
use wirelens::render::render_terminal;
use wirelens::{run_probe, ProbeOptions};

#[test]
fn classifies_special_ip_ranges_correctly() {
    assert_eq!(
        classify_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42))),
        IpClass::FakeIp
    );
    assert_eq!(
        classify_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 1))),
        IpClass::FakeIp
    );
    assert_eq!(
        classify_ip(IpAddr::V4(Ipv4Addr::new(100, 69, 81, 48))),
        IpClass::Cgnat
    );
    assert_eq!(
        classify_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))),
        IpClass::Private
    );
    assert_eq!(
        classify_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
        IpClass::Loopback
    );
    assert_eq!(
        classify_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        IpClass::Public
    );
    assert_eq!(
        classify_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        IpClass::Loopback
    );
}

#[test]
fn builds_and_parses_rfc1035_dns_packet() {
    let query = build_dns_query(0x1234, "example.com", 1).unwrap();
    assert_eq!(&query[0..2], &[0x12, 0x34]);

    // Synthetic minimal response with pointer compression to question name + 1 A record (93.184.216.34)
    let mut resp = query.clone();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, RCODE=0
    resp[6] = 0x00;
    resp[7] = 0x01; // ANCOUNT=1
    resp.extend_from_slice(&[
        0xC0, 0x0C, // pointer to offset 12
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL 60
        0x00, 0x04, // RDLENGTH 4
        93, 184, 216, 34,
    ]);

    let ips = parse_dns_answers(&resp, 0x1234).unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
}

#[test]
fn diagnoses_fake_ip_ipv6_blackhole_and_http3_blocked() {
    let env = EnvContext {
        proxies: BTreeMap::new(),
        system_nameservers: vec!["192.168.1.2".to_string()],
    };
    let dns = DnsResult {
        ok: true,
        duration_ms: 4.0,
        ipv4: vec![IpInfo {
            ip: "198.18.0.15".to_string(),
            family: "IPv4".to_string(),
            class: IpClass::FakeIp,
        }],
        ipv6: vec![IpInfo {
            ip: "2606:2800:220:1:248:1893:25c8:1946".to_string(),
            family: "IPv6".to_string(),
            class: IpClass::Public,
        }],
        error: None,
    };
    let tcp = TcpRaceResult {
        ipv4: Some(TcpAttempt {
            target_ip: "198.18.0.15".to_string(),
            family: "IPv4".to_string(),
            class: IpClass::FakeIp,
            ok: true,
            duration_ms: Some(1.2),
            error: None,
        }),
        ipv6: Some(TcpAttempt {
            target_ip: "2606:2800:220:1:248:1893:25c8:1946".to_string(),
            family: "IPv6".to_string(),
            class: IpClass::Public,
            ok: false,
            duration_ms: None,
            error: Some("timed out".to_string()),
        }),
        chosen_ip: Some("198.18.0.15".to_string()),
        chosen_family: Some("IPv4".to_string()),
        chosen_ms: Some(1.2),
    };
    let tls = TlsResult {
        ok: true,
        duration_ms: 15.0,
        protocol: Some("TLSv1_3".to_string()),
        cipher_suite: Some("TLS13_AES_128_GCM_SHA256".to_string()),
        alpn: Some("h2".to_string()),
        verified: true,
        cert: None,
        error: None,
    };
    let http = HttpResult {
        ok: true,
        protocol: "HTTP/2".to_string(),
        status: Some(200),
        ttfb_ms: 35.0,
        headers: BTreeMap::from([("alt-svc".to_string(), "h3=\":443\"; ma=86400".to_string())]),
        alt_svc_h3: true,
        error: None,
    };
    let quic = QuicResult {
        attempted: true,
        ok: false,
        target_ip: Some("198.18.0.15".to_string()),
        duration_ms: None,
        alpn: None,
        error: Some("QUIC/UDP handshake timed out".to_string()),
    };

    let findings = build_findings(&env, &dns, None, &tcp, Some(&tls), Some(&http), Some(&quic));
    let codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"FAKE_IP_DETECTED"));
    assert!(codes.contains(&"IPV6_BLACKHOLE"));
    assert!(codes.contains(&"HTTP3_BLOCKED"));
}

#[tokio::test]
async fn probes_local_http_server_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 204 No Content\r\nServer: wirelens-test\r\nConnection: close\r\n\r\n")
                .await;
        }
    });

    let opts = ProbeOptions {
        target: format!("http://127.0.0.1:{}/health", addr.port()),
        probe_h3: false,
        ..ProbeOptions::default()
    };

    let report = run_probe(&opts).await.unwrap();
    server.await.unwrap();

    assert!(report.dns.ok);
    assert_eq!(report.http.as_ref().unwrap().status, Some(204));
    assert_eq!(
        report
            .http
            .as_ref()
            .unwrap()
            .headers
            .get("server")
            .map(String::as_str),
        Some("wirelens-test")
    );
    let rendered = render_terminal(&report, true);
    assert!(rendered.contains("HTTP/1.1 204"));
    assert!(rendered.contains("[OK]"));
}

#[tokio::test]
async fn probes_local_tls_server_and_parses_certificate() {
    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert_key.cert.der().to_vec());
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert_key.key_pair.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        if let Ok((sock, _)) = listener.accept().await {
            if let Ok(mut tls) = acceptor.accept(sock).await {
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nServer: wirelens-tls\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        }
    });

    let opts = ProbeOptions {
        target: format!("https://localhost:{}/", addr.port()),
        ipv4_only: true,
        probe_h3: false,
        insecure: true,
        ..ProbeOptions::default()
    };

    let report = run_probe(&opts).await.unwrap();
    server.await.unwrap();

    let tls = report.tls.as_ref().unwrap();
    assert!(tls.ok);
    assert!(tls.cert.is_some());
    assert!(tls
        .cert
        .as_ref()
        .unwrap()
        .sans
        .iter()
        .any(|s| s == "localhost"));
    assert_eq!(report.http.as_ref().unwrap().status, Some(200));
}
