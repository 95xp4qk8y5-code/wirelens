use clap::Parser;
use std::process::ExitCode;
use wirelens::model::FindingLevel;
use wirelens::render::render_terminal;
use wirelens::{run_probe, ProbeOptions};

#[derive(Debug, Parser)]
#[command(
    name = "wirelens",
    version,
    about = "Layer-by-layer network path, DNS, dual-stack TCP, TLS, HTTP/2, and HTTP/3 (QUIC) diagnostic CLI"
)]
struct Cli {
    /// Target URL or hostname (e.g. https://example.com or example.com)
    target: String,

    /// HTTP method to send (HEAD or GET)
    #[arg(short = 'X', long, default_value = "HEAD")]
    method: String,

    /// Direct UDP DNS server IP (e.g. 1.1.1.1 or 8.8.8.8:53) to compare against system DNS
    #[arg(long)]
    dns: Option<String>,

    /// Probe IPv4 only
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    ipv4: bool,

    /// Probe IPv6 only
    #[arg(short = '6', long, conflicts_with = "ipv4")]
    ipv6: bool,

    /// Skip UDP QUIC / HTTP/3 probe
    #[arg(long)]
    no_h3: bool,

    /// Skip TLS certificate verification (useful for local/self-signed servers)
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Per-layer timeout in milliseconds
    #[arg(long, default_value_t = 4000)]
    timeout_ms: u64,

    /// Output machine-readable JSON
    #[arg(long)]
    json: bool,

    /// Disable ANSI terminal colors
    #[arg(long)]
    no_color: bool,

    /// Number of probe runs to execute
    #[arg(short = 'c', long, default_value_t = 1)]
    count: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let runs = cli.count.max(1);
    let opts = ProbeOptions {
        target: cli.target,
        method: cli.method.to_ascii_uppercase(),
        dns_server: cli.dns,
        ipv4_only: cli.ipv4,
        ipv6_only: cli.ipv6,
        probe_h3: !cli.no_h3,
        insecure: cli.insecure,
        timeout_ms: cli.timeout_ms,
    };

    let mut reports = Vec::with_capacity(runs);
    let mut any_fail = false;

    for idx in 0..runs {
        match run_probe(&opts).await {
            Ok(report) => {
                if report
                    .findings
                    .iter()
                    .any(|f| f.level == FindingLevel::Fail)
                {
                    any_fail = true;
                }
                if !cli.json {
                    if runs > 1 {
                        println!("--- Run {}/{} ---", idx + 1, runs);
                    }
                    println!("{}", render_terminal(&report, cli.no_color));
                    if idx + 1 < runs {
                        println!();
                    }
                }
                reports.push(report);
            }
            Err(err) => {
                eprintln!("[ERROR] {err}");
                return ExitCode::from(2);
            }
        }
    }

    if cli.json {
        let out = if reports.len() == 1 {
            serde_json::to_string_pretty(&reports[0]).unwrap()
        } else {
            serde_json::to_string_pretty(&reports).unwrap()
        };
        println!("{out}");
    }

    if any_fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
