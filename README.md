# wirelens

**Layer-by-layer network path, DNS, dual-stack TCP, TLS, HTTP/2, and HTTP/3 (QUIC) diagnostic CLI — single Rust binary, zero OpenSSL dependencies.**

Instead of stitching together `dig`, `curl -w`, `openssl s_client`, and guessing why a site feels sluggish or whether HTTP/3 is actually working, `wirelens` probes every layer concurrently and prints an accessible timing waterfall with actionable root-cause findings.

## What wirelens Diagnoses in One Command

1. **Environment & Transparent Proxy Truth**
   - Detects `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` (with embedded credentials redacted) and system `/etc/resolv.conf` nameservers.
   - Automatically tags resolved IPs: `[PUBLIC]`, `[FAKE-IP]` (`198.18.0.0/15` transparent proxy pools), `[CGNAT]` (`100.64.0.0/10` / Tailscale), `[PRIVATE]`, `[LOOPBACK]`.
2. **DNS Resolution & Direct UDP Comparison**
   - Measures system resolver latency and optionally fires a raw RFC 1035 UDP query (`--dns 1.1.1.1`) in parallel to detect DNS interception, geo-split, or Fake-IP substitution.
3. **Dual-Stack IPv4 vs IPv6 Race**
   - Connects IPv4 and IPv6 independently to uncover silent **IPv6 blackholes** (AAAA present but TCP stalls, triggering 250ms+ Happy Eyeballs penalties) and exact IPv4/IPv6 latency deltas.
4. **TLS & Certificate Inspection**
   - Pure-Rust `rustls` handshake timing, protocol version, cipher suite, negotiated ALPN (`h2` / `http/1.1`), leaf certificate Subject/Issuer/SANs, and expiry countdown.
5. **HTTP/1.1, HTTP/2 & Live UDP QUIC / HTTP/3 Probe**
   - Measures real HTTP TTFB and inspects `Server` / `Alt-Svc` / `CF-Ray` / `Via` headers.
   - Simultaneously tests UDP QUIC (ALPN `h3`) so you immediately know whether `HTTP/3` beat `TCP+TLS` or is being blocked/throttled by a firewall or ISP (`HTTP3_BLOCKED`).

## Usage

```bash
# Full layered probe (DNS + IPv4/IPv6 TCP + TLS + HTTP/2 + QUIC/H3)
wirelens https://cloudflare.com

# Compare system DNS against a direct resolver (1.1.1.1)
wirelens https://github.com --dns 1.1.1.1

# Machine-readable JSON for scripts, CI, or AI agents
wirelens https://example.com --json

# Run 3 consecutive probes, IPv4 only, skip QUIC
wirelens https://example.com -4 --no-h3 -c 3

# Probe a local self-signed HTTPS dev server
wirelens https://localhost:8443 -k --no-h3
```

## Example Output

```text
wirelens v0.1.0  Target: https://example.com/  (Total 128.4ms)
Nameservers: 192.168.1.2

1. DNS Resolution
  [OK] System DNS (3.2ms)  IPv4: 93.184.215.14 [PUBLIC]  IPv6: 2606:2800:21f:cb07:6820:80da:af6b:8b2c [PUBLIC]

2. Layer Timing Waterfall
  DNS        [#.....................]     3.2ms  [OK]
  TCP IPv4   [#######...............]    38.4ms  [OK] 93.184.215.14 [PUBLIC]
  TCP IPv6   [......................]     ---   [FAIL] 2606:... (timed out)
  TLS        [########..............]    41.2ms  [OK] TLSv1_3 / ALPN:h2
  HTTP TTFB  [#########.............]    44.8ms  [OK] HTTP/2 200
  QUIC / H3  [###########...........]    54.1ms  [OK] QUIC ALPN:h3

4. Diagnostic Findings
  [WARN] (IPV6_BLACKHOLE) AAAA record exists but IPv6 TCP failed...
  [OK] (HTTP3_FASTER) QUIC/H3 handshake (54.1ms) beat TCP+TLS (79.6ms) by 25.5ms.
```

## Building from Source

```bash
cargo build --release
cargo test
```

## Accessibility

Every status uses explicit text badges (`[OK]`, `[INFO]`, `[WARN]`, `[FAIL]`, `[FAKE-IP]`, `[PUBLIC]`) — never color alone — and honors `NO_COLOR` / `--no-color`.

## License

MIT — see [LICENSE](./LICENSE).
