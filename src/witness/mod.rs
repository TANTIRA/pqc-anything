//! What a witness read on the head, and the runner that starts it.

pub mod process;

use crate::config::{
    Asset, Control, DEFAULT_WITNESS_TIMEOUT, Witness, WitnessKind, is_loopback, witness_covers,
};
use crate::model::{Dimension, Posture};
use crate::probe::list::parse_target;
use crate::probe::tls::probe_tls;
use crate::probe::{DEFAULT_TIMEOUT_MS, Endpoint, Protocol};
use process::Env;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub enum WitnessResult {
    Read {
        asset: String,
        kind: WitnessKind,
        readings: BTreeMap<Dimension, Posture>,
        notes: Vec<String>,
    },
    /// Could not start, timed out, completed no handshake, or an untrusted certificate (E4).
    Failed {
        asset: String,
        why: String,
    },
    NotRun {
        asset: String,
        why: String,
    },
}

type Readings = (BTreeMap<Dimension, Posture>, Vec<String>);

/// One witness, with one retry on an E4 cause. `min_category` from `Control::min_category_for`.
pub fn run_witness(asset: &Asset, w: &Witness, control: &Control, env: &Env) -> WitnessResult {
    let min_category = control.min_category_for(Some(asset));
    let once = || match w.kind {
        WitnessKind::Handshake => handshake(w, control, min_category, env),
        // A configured witness that cannot run is an error, never a silent pass.
        _ => Err(format!(
            "the {} witness is not built yet",
            format!("{:?}", w.kind).to_lowercase()
        )),
    };
    match once().or_else(|_| once()) {
        Ok((readings, notes)) => WitnessResult::Read {
            asset: asset.name.clone(),
            kind: w.kind.clone(),
            readings,
            notes,
        },
        Err(why) => WitnessResult::Failed {
            asset: asset.name.clone(),
            why,
        },
    }
}

/// Decision 11: start the script, wait until `address` accepts TCP, then probe it as `probe` does.
fn handshake(
    w: &Witness,
    control: &Control,
    min_category: u8,
    env: &Env,
) -> Result<Readings, String> {
    let (Some(address), Some(ca)) = (&w.address, &w.ca) else {
        return Err("a handshake witness needs `address` and `ca`".to_string());
    };
    if !is_loopback(address) {
        return Err(format!("{address} is not a loopback address"));
    }
    let (host, port) = parse_target(address)?;
    let ca_pem = std::fs::read(process::inside(env, ca)?)
        .map_err(|e| format!("cannot read the ca {ca}: {e}"))?;
    process::check_script(env, &w.start)?;
    let limit = Duration::from_secs(w.timeout_seconds.unwrap_or(DEFAULT_WITNESS_TIMEOUT));
    let _server = process::spawn(process::command(env, &w.start, &[]))?;
    wait_listening(address, limit)?;
    let ep = Endpoint {
        address: address.clone(),
        server_name: host.clone(),
        host,
        port,
        ca: Some(ca_pem),
        asset: None,
        min_category,
        protocol: Protocol::Tls,
    };
    // Each handshake has probe's own step limit; `limit` bounds the start-up only.
    let step = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    let r = probe_tls(&ep, control, step).map_err(|e| {
        match e.strip_prefix("untrusted certificate: ") {
            Some(detail) => format!("certificate not trusted by {ca}: {detail}"),
            None => format!("{address}: {e}"),
        }
    })?;
    // A covered dimension with no reading would skip D2 in `decide`, so it is an E4 instead.
    let mut readings = BTreeMap::new();
    for (dim, name, d) in [
        (Dimension::KeyExchange, "key_exchange", &r.key_exchange),
        (Dimension::Signature, "signature", &r.signature),
    ] {
        if !witness_covers(w, dim.clone()) {
            continue;
        }
        let Some(p) = &d.posture else {
            return Err(format!(
                "{address}: {name} could not be read: {}",
                d.notes.join("; ")
            ));
        };
        readings.insert(dim, p.clone());
    }
    Ok((readings, Vec::new()))
}

/// Polls every 100 ms until `address` accepts a TCP connection or `limit` passes.
fn wait_listening(address: &str, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    let step = Duration::from_millis(100);
    loop {
        let up = address
            .to_socket_addrs()
            .into_iter()
            .flatten()
            .any(|a| TcpStream::connect_timeout(&a, step).is_ok());
        if up {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out: nothing answered on {address} within {} s",
                limit.as_secs()
            ));
        }
        std::thread::sleep(step);
    }
}
