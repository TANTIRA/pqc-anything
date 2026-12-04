pub mod check;
pub mod list;
pub mod offer;
pub mod posture;
pub mod ssh;
pub mod tls;

use crate::config::Control;
use crate::record::now_utc;
use check::Check;
use serde::Serialize;
use ssh::{SshReading, probe_ssh};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tls::{TlsReading, probe_tls};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Tls,
    Ssh,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    /// As written: "host:port" or "[v6]:port".
    pub address: String,
    pub host: String,
    pub port: u16,
    /// Default: `host`.
    pub server_name: String,
    /// PEM; `None` means the bundled web roots.
    pub ca: Option<Vec<u8>>,
    /// The config asset that lists this address.
    pub asset: Option<String>,
    pub min_category: u8,
    pub protocol: Protocol,
}

/// The CLI's default `--timeout` for each connection step, also used by the MCP tool.
pub const DEFAULT_TIMEOUT_MS: u64 = 5000;
/// The CLI's default `--jobs`, also used by the MCP tool.
pub const DEFAULT_JOBS: usize = 4;

pub struct Options {
    pub jobs: usize,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub endpoint: String,
    pub protocol: Protocol,
    pub asset: Option<String>,
    /// UTC time of the first connection (decision 6).
    pub time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsReading>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshReading>,
    pub checks: Vec<Check>,
}

/// One row per endpoint, in input order, whatever `jobs` is.
pub fn run(endpoints: &[Endpoint], control: &Control, opts: &Options) -> Vec<Row> {
    let next = AtomicUsize::new(0);
    let slots = Mutex::new(vec![None; endpoints.len()]);
    std::thread::scope(|s| {
        for _ in 0..opts.jobs.max(1).min(endpoints.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(ep) = endpoints.get(i) else { break };
                    let row = probe_one(ep, control, opts.timeout);
                    slots.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(row);
                }
            });
        }
    });
    slots
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_iter()
        .map(|r| {
            #[expect(
                clippy::expect_used,
                reason = "the workers claim each index once and fill it; a worker panic ends the scope first"
            )]
            r.expect("every endpoint gets a row")
        })
        .collect()
}

fn probe_one(ep: &Endpoint, control: &Control, timeout: Duration) -> Row {
    let mut row = Row {
        endpoint: ep.address.clone(),
        protocol: ep.protocol,
        asset: ep.asset.clone(),
        time: now_utc(),
        error: None,
        tls: None,
        ssh: None,
        checks: Vec::new(),
    };
    let read = caught(|| match ep.protocol {
        Protocol::Tls => probe_tls(ep, control, timeout).map(|r| (Some(r), None)),
        Protocol::Ssh => probe_ssh(ep, control, timeout).map(|r| (None, Some(r))),
    });
    match read {
        Ok((tls, ssh)) => (row.tls, row.ssh) = (tls, ssh),
        Err(e) => row.error = Some(e),
    }
    row
}

const INTERNAL: &str = "internal error; this is a bug, report it as SECURITY.md says";

/// A panic in one probe becomes that endpoint's error, so it cannot stop the run.
fn caught<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(INTERNAL.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_is_an_internal_error() {
        assert_eq!(caught::<()>(|| panic!("boom")), Err(INTERNAL.to_string()));
        assert_eq!(caught(|| Ok::<_, String>(1)), Ok(1));
    }

    #[test]
    fn no_endpoints_no_rows() {
        let opts = Options {
            jobs: 4,
            timeout: Duration::from_millis(100),
        };
        assert!(run(&[], &Control::defaults(), &opts).is_empty());
    }
}
