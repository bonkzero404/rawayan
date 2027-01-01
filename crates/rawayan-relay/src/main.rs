//! `rawayan-relay`: the relay, UDP reflector and discovery DNS server of SPEC §12.4 to §12.11.
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "../tests/client/mod.rs"]
mod client;
mod dns_server;
mod limits;
mod metrics;
mod reflector;
mod server;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use rawayan_p2p::wire::domain;

const USAGE: &str = "usage: rawayan-relay --key <file> --listen <ip:port> [--reflector-ports 3478,3479]
                     [--dns <ip:port> --domain <domain>] [--metrics 127.0.0.1:<port> [--metrics-public]]
                     [--<limit> <n>]...
limits: --max-sessions --conns-per-addr --conns-per-48 --pre-auth-total --pre-auth-per-addr
        --pre-auth-per-48 --tls-handshakes-total --tls-handshakes-per-addr --tls-timeout-ms
        --auth-timeout-ms --sig-checks-per-prefix --reflector-per-node --reflector-per-prefix
        --reflector-total
        --dns-per-prefix --dns-total --max-records --records-per-prefix
        --send-rate --send-burst --queue-frames --queued-bytes --read-buffer";

pub(crate) struct Config {
    pub(crate) key: PathBuf,
    pub(crate) listen: SocketAddr,
    pub(crate) reflector_ports: [u16; 2],
    pub(crate) dns: Option<Dns>,
    pub(crate) metrics: Option<SocketAddr>,
    pub(crate) limits: Limits,
}

pub(crate) struct Dns {
    pub(crate) addr: SocketAddr,
    pub(crate) domain: String,
}

/// State built once in [`run`] and shared by the server, reflector, DNS and
/// metrics tasks.
pub(crate) struct Shared {
    pub(crate) config: Config,
    pub(crate) metrics: metrics::Metrics,
    pub(crate) keys: reflector::Keys,
    /// Present with `--dns`.
    pub(crate) records: Option<dns_server::DnsStore>,
    pub(crate) conns: Arc<limits::Conns>,
}

impl Shared {
    fn new(config: Config) -> Self {
        let records = config
            .dns
            .as_ref()
            .map(|dns| dns_server::DnsStore::new(&dns.domain, &config.limits));
        let conns = Arc::new(limits::Conns::new(&config.limits));
        Self {
            config,
            metrics: metrics::Metrics::default(),
            keys: reflector::Keys::new(),
            records,
            conns,
        }
    }
}

/// The configurable limits of SPEC §12.11, rates per second.
#[derive(Debug, PartialEq)]
pub(crate) struct Limits {
    pub(crate) sessions: u64,
    pub(crate) conns_per_addr: u64,
    /// Per IPv6 /48; IPv4 is not counted.
    pub(crate) conns_per_48: u64,
    pub(crate) pre_auth_total: u64,
    pub(crate) pre_auth_per_addr: u64,
    /// Per IPv6 /48; IPv4 is not counted.
    pub(crate) pre_auth_per_48: u64,
    pub(crate) tls_handshakes_total: u64,
    pub(crate) tls_handshakes_per_addr: u64,
    pub(crate) tls_timeout_ms: u64,
    pub(crate) auth_timeout_ms: u64,
    pub(crate) sig_checks_per_prefix: u64,
    pub(crate) reflector_per_node: u64,
    pub(crate) reflector_per_prefix: u64,
    pub(crate) reflector_total: u64,
    pub(crate) dns_per_prefix: u64,
    pub(crate) dns_total: u64,
    pub(crate) records: u64,
    pub(crate) records_per_prefix: u64,
    pub(crate) send_rate: u64,
    pub(crate) send_burst: u64,
    pub(crate) queue_frames: u64,
    pub(crate) queued_bytes: u64,
    /// Bytes per session, on top of rustls' record buffer.
    pub(crate) read_buffer: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: 20_000,
            conns_per_addr: 16,
            conns_per_48: 1024,
            pre_auth_total: 1024,
            pre_auth_per_addr: 8,
            pre_auth_per_48: 64,
            tls_handshakes_total: 64,
            tls_handshakes_per_addr: 4,
            tls_timeout_ms: 2000,
            auth_timeout_ms: 5000,
            sig_checks_per_prefix: 200,
            reflector_per_node: 4,
            reflector_per_prefix: 64,
            reflector_total: 5000,
            dns_per_prefix: 20,
            dns_total: 2000,
            records: 100_000,
            records_per_prefix: 256,
            send_rate: 1 << 20,
            send_burst: 128 << 10,
            queue_frames: 32,
            queued_bytes: 256 << 20,
            read_buffer: 2048,
        }
    }
}

impl Limits {
    fn field(&mut self, flag: &str) -> Option<&mut u64> {
        Some(match flag {
            "--max-sessions" => &mut self.sessions,
            "--conns-per-addr" => &mut self.conns_per_addr,
            "--conns-per-48" => &mut self.conns_per_48,
            "--pre-auth-total" => &mut self.pre_auth_total,
            "--pre-auth-per-addr" => &mut self.pre_auth_per_addr,
            "--pre-auth-per-48" => &mut self.pre_auth_per_48,
            "--tls-handshakes-total" => &mut self.tls_handshakes_total,
            "--tls-handshakes-per-addr" => &mut self.tls_handshakes_per_addr,
            "--tls-timeout-ms" => &mut self.tls_timeout_ms,
            "--auth-timeout-ms" => &mut self.auth_timeout_ms,
            "--sig-checks-per-prefix" => &mut self.sig_checks_per_prefix,
            "--reflector-per-node" => &mut self.reflector_per_node,
            "--reflector-per-prefix" => &mut self.reflector_per_prefix,
            "--reflector-total" => &mut self.reflector_total,
            "--dns-per-prefix" => &mut self.dns_per_prefix,
            "--dns-total" => &mut self.dns_total,
            "--max-records" => &mut self.records,
            "--records-per-prefix" => &mut self.records_per_prefix,
            "--send-rate" => &mut self.send_rate,
            "--send-burst" => &mut self.send_burst,
            "--queue-frames" => &mut self.queue_frames,
            "--queued-bytes" => &mut self.queued_bytes,
            "--read-buffer" => &mut self.read_buffer,
            _ => return None,
        })
    }
}

impl Config {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut args = args.into_iter();
        let mut key = None;
        let mut listen = None;
        let mut reflector_ports = [3478, 3479];
        let mut dns_addr = None;
        let mut domain = None;
        let mut metrics: Option<SocketAddr> = None;
        let mut metrics_public = false;
        let mut limits = Limits::default();
        while let Some(flag) = args.next() {
            if flag == "--metrics-public" {
                metrics_public = true;
                continue;
            }
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            let bad = |what: &str| format!("{flag}: {what}: {value}");
            match flag.as_str() {
                "--key" => key = Some(PathBuf::from(&value)),
                "--listen" => listen = Some(value.parse().map_err(|_| bad("not ip:port"))?),
                "--reflector-ports" => {
                    let (a, b) = value.split_once(',').ok_or_else(|| bad("want a,b"))?;
                    let a = a.parse().map_err(|_| bad("not a port"))?;
                    let b = b.parse().map_err(|_| bad("not a port"))?;
                    // Two distinct ports are what detects an endpoint-dependent mapping.
                    if a == b || a == 0 || b == 0 {
                        return Err(bad("want two different non-zero ports"));
                    }
                    reflector_ports = [a, b];
                }
                "--dns" => dns_addr = Some(value.parse().map_err(|_| bad("not ip:port"))?),
                "--domain" => {
                    if !domain::is_valid(&value) {
                        return Err(bad("want lowercase LDH labels, at most 150 bytes"));
                    }
                    domain = Some(value);
                }
                "--metrics" => metrics = Some(value.parse().map_err(|_| bad("not ip:port"))?),
                _ => {
                    let field = limits
                        .field(&flag)
                        .ok_or_else(|| format!("unknown flag {flag}"))?;
                    *field = value.parse().map_err(|_| bad("not a number"))?;
                }
            }
        }
        if let Some(addr) = metrics {
            if !addr.ip().is_loopback() && !metrics_public {
                return Err(format!(
                    "--metrics {addr} is not loopback; add --metrics-public"
                ));
            }
        }
        let dns = match (dns_addr, domain) {
            (Some(addr), Some(domain)) => Some(Dns { addr, domain }),
            (None, None) => None,
            _ => return Err("--dns and --domain go together".into()),
        };
        Ok(Self {
            key: key.ok_or("--key is required")?,
            listen: listen.ok_or("--listen is required")?,
            reflector_ports,
            dns,
            metrics,
            limits,
        })
    }
}

fn main() -> ExitCode {
    let config = match Config::parse(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("rawayan-relay: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("rawayan-relay: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rawayan-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The flags that bind a UDP server to an unspecified address. Replies take
/// their source from a route lookup, so on a host with more than one address
/// they can leave from an address the client does not accept.
fn wildcard_udp_flags(config: &Config) -> Vec<&'static str> {
    let dns = config.dns.as_ref().map(|dns| dns.addr);
    [("--listen", Some(config.listen)), ("--dns", dns)]
        .into_iter()
        .filter(|(_, addr)| addr.is_some_and(|a| a.ip().is_unspecified()))
        .map(|(flag, _)| flag)
        .collect()
}

async fn run(config: Config) -> io::Result<()> {
    for flag in wildcard_udp_flags(&config) {
        eprintln!(
            "rawayan-relay: warning: {flag} binds an unspecified address; on a host with \
             more than one address, give the address clients use, or UDP replies may come \
             from another one and be dropped"
        );
    }
    let shared = Arc::new(Shared::new(config));
    tokio::try_join!(
        server::run(&shared),
        reflector::run(&shared),
        dns_server::run(&shared),
        metrics::serve(&shared),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &str) -> Result<Config, String> {
        Config::parse(args.split_whitespace().map(String::from))
    }

    #[test]
    fn defaults_and_overrides() -> Result<(), String> {
        let c = parse("--key k --listen 0.0.0.0:443")?;
        assert_eq!(c.reflector_ports, [3478, 3479]);
        assert!(c.dns.is_none() && c.metrics.is_none());
        assert_eq!(c.limits, Limits::default());
        assert!(Shared::new(c).records.is_none());
        let c = parse(
            "--key k --listen [::]:443 --conns-per-addr 20000 --reflector-ports 5000,5001 \
             --read-buffer 4096 --conns-per-48 5 --pre-auth-per-48 6 --dns 0.0.0.0:53 --domain example.org",
        )?;
        assert_eq!(c.limits.conns_per_addr, 20000);
        assert_eq!(c.limits.conns_per_48, 5);
        assert_eq!(c.limits.pre_auth_per_48, 6);
        assert_eq!(c.limits.read_buffer, 4096);
        assert_eq!(c.reflector_ports, [5000, 5001]);
        assert!(Shared::new(c).records.is_some());
        Ok(())
    }

    #[test]
    fn wildcard_udp_binds_are_named() -> Result<(), String> {
        let c = parse("--key k --listen 0.0.0.0:443 --dns 192.0.2.1:53 --domain example.org")?;
        assert_eq!(wildcard_udp_flags(&c), ["--listen"]);
        let c = parse("--key k --listen 192.0.2.1:443 --dns [::]:53 --domain example.org")?;
        assert_eq!(wildcard_udp_flags(&c), ["--dns"]);
        assert!(wildcard_udp_flags(&parse("--key k --listen 192.0.2.1:443")?).is_empty());
        Ok(())
    }

    #[test]
    fn refusals() {
        let base = "--key k --listen 0.0.0.0:443";
        let ok = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(22));
        assert_eq!(ok.len(), domain::MAX_LEN);
        assert!(parse(&format!("{base} --dns 0.0.0.0:53 --domain {ok}")).is_ok());
        for name in [
            format!("{ok}c"),
            "Example.ORG".into(),
            "example.org.".into(),
            "a..b".into(),
            "a_b.org".into(),
            format!("{}.org", "a".repeat(64)),
        ] {
            let bad = format!("{base} --dns 0.0.0.0:53 --domain {name}");
            assert!(parse(&bad).is_err(), "{bad}");
        }
        for bad in [
            format!("{base} --dns 0.0.0.0:53"),
            format!("{base} --domain example.org"),
            format!("{base} --metrics 0.0.0.0:9000"),
            format!("{base} --reflector-ports 3478,3478"),
            format!("{base} --bogus 1"),
            format!("{base} --max-sessions"),
            "--listen 0.0.0.0:443".into(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        assert!(parse(&format!("{base} --metrics 0.0.0.0:9000 --metrics-public")).is_ok());
    }
}
