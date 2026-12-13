use crate::env::make_ip_info;
use crate::model::{DirectDnsResult, DnsResult, IpInfo};
use anyhow::{anyhow, Result};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::timeout;

pub async fn resolve_system(host: &str, port: u16, timeout_dur: Duration) -> DnsResult {
    let started = Instant::now();
    if let Ok(ip) = host.parse::<IpAddr>() {
        let info = make_ip_info(ip);
        return DnsResult {
            ok: true,
            duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            ipv4: if ip.is_ipv4() {
                vec![info.clone()]
            } else {
                vec![]
            },
            ipv6: if ip.is_ipv6() { vec![info] } else { vec![] },
            error: None,
        };
    }

    let target = format!("{host}:{port}");
    match timeout(timeout_dur, lookup_host(target)).await {
        Ok(Ok(addrs)) => {
            let mut seen_v4 = BTreeSet::new();
            let mut seen_v6 = BTreeSet::new();
            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            for sock in addrs {
                match sock.ip() {
                    IpAddr::V4(v4) if seen_v4.insert(v4) => ipv4.push(make_ip_info(IpAddr::V4(v4))),
                    IpAddr::V6(v6) if seen_v6.insert(v6) => ipv6.push(make_ip_info(IpAddr::V6(v6))),
                    _ => {}
                }
            }
            DnsResult {
                ok: !ipv4.is_empty() || !ipv6.is_empty(),
                duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                ipv4,
                ipv6,
                error: None,
            }
        }
        Ok(Err(e)) => DnsResult {
            ok: false,
            duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            ipv4: vec![],
            ipv6: vec![],
            error: Some(e.to_string()),
        },
        Err(_) => DnsResult {
            ok: false,
            duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            ipv4: vec![],
            ipv6: vec![],
            error: Some(format!(
                "DNS lookup timed out after {}ms",
                timeout_dur.as_millis()
            )),
        },
    }
}

/// Build an RFC 1035 DNS query packet for `qtype` (1 = A, 28 = AAAA).
pub fn build_dns_query(txid: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("Invalid DNS label in host '{host}'"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(buf)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize> {
    let mut jumps = 0;
    loop {
        if offset >= packet.len() {
            return Err(anyhow!("Truncated DNS name"));
        }
        let len = packet[offset];
        if len == 0 {
            return Ok(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(anyhow!("Truncated DNS pointer"));
            }
            return Ok(offset + 2);
        }
        offset += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return Err(anyhow!("DNS name too long"));
        }
    }
}

/// Parse A and AAAA answer records out of an RFC 1035 response packet.
pub fn parse_dns_answers(packet: &[u8], expected_txid: u16) -> Result<Vec<IpAddr>> {
    if packet.len() < 12 {
        return Err(anyhow!("DNS response shorter than 12 bytes"));
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return Err(anyhow!("DNS transaction ID mismatch"));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 && rcode != 3 {
        return Err(anyhow!("DNS server returned RCODE {rcode}"));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err(anyhow!("Truncated DNS question"));
        }
        offset += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err(anyhow!("Truncated DNS answer header"));
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err(anyhow!("Truncated DNS answer RDATA"));
        }
        if rtype == 1 && rdlength == 4 {
            let v4 = Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            );
            ips.push(IpAddr::V4(v4));
        } else if rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[offset..offset + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        offset += rdlength;
    }

    Ok(ips)
}

async fn udp_query_single(
    server_addr: SocketAddr,
    host: &str,
    qtype: u16,
    txid: u16,
    timeout_dur: Duration,
) -> Result<Vec<IpAddr>> {
    let bind_addr = if server_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(server_addr).await?;
    let packet = build_dns_query(txid, host, qtype)?;
    sock.send(&packet).await?;
    let mut recv_buf = [0u8; 1500];
    let n = timeout(timeout_dur, sock.recv(&mut recv_buf))
        .await
        .map_err(|_| anyhow!("Direct DNS UDP timeout"))??;
    parse_dns_answers(&recv_buf[..n], txid)
}

pub async fn query_direct_dns(
    server_raw: &str,
    host: &str,
    timeout_dur: Duration,
) -> DirectDnsResult {
    let started = Instant::now();
    let server_addr: SocketAddr = if let Ok(sa) = server_raw.parse::<SocketAddr>() {
        sa
    } else if let Ok(ip) = server_raw.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        return DirectDnsResult {
            server: server_raw.to_string(),
            ok: false,
            duration_ms: 0.0,
            ipv4: vec![],
            ipv6: vec![],
            error: Some(format!("Invalid DNS server address: {server_raw}")),
        };
    };

    let (res_a, res_aaaa) = tokio::join!(
        udp_query_single(server_addr, host, 1, 0x4241, timeout_dur),
        udp_query_single(server_addr, host, 28, 0x4242, timeout_dur)
    );

    let mut ipv4: Vec<IpInfo> = Vec::new();
    let mut ipv6: Vec<IpInfo> = Vec::new();
    let mut errors = Vec::new();

    match res_a {
        Ok(ips) => {
            for ip in ips {
                if ip.is_ipv4() {
                    ipv4.push(make_ip_info(ip));
                }
            }
        }
        Err(e) => errors.push(format!("A: {e}")),
    }
    match res_aaaa {
        Ok(ips) => {
            for ip in ips {
                if ip.is_ipv6() {
                    ipv6.push(make_ip_info(ip));
                }
            }
        }
        Err(e) => errors.push(format!("AAAA: {e}")),
    }

    let ok = !ipv4.is_empty() || !ipv6.is_empty();
    DirectDnsResult {
        server: server_addr.to_string(),
        ok,
        duration_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
        ipv4,
        ipv6,
        error: if ok || errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
    }
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
