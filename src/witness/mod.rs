//! What a witness read on the head, and the runner that starts it.

pub mod file;
pub mod process;
pub mod server;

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
use std::path::Path;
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

/// Decision 3 of Plan 8: Windows has no shebang and no process group to kill.
pub const NOT_ON_WINDOWS: &str =
    "witnesses run only on Linux and macOS; run gate in a Linux CI job";

/// One witness, with one retry on an E4 cause. `min_category` from `Control::min_category_for`.
pub fn run_witness(asset: &Asset, w: &Witness, control: &Control, env: &Env) -> WitnessResult {
    if cfg!(windows) {
        return WitnessResult::Failed {
            asset: asset.name.clone(),
            why: NOT_ON_WINDOWS.to_string(),
        };
    }
    let min_category = control.min_category_for(Some(asset));
    let once = || match w.kind {
        WitnessKind::Handshake => handshake(w, control, min_category, env),
        WitnessKind::Client => client(w, control, min_category, env),
        WitnessKind::File => file_witness(w, control, min_category, env),
        WitnessKind::Command => command_witness(w, env),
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
        return Err(
            "a handshake witness needs `address` and `ca`; add them to the witness in config.yaml"
                .to_string(),
        );
    };
    if !is_loopback(address) {
        return Err(format!(
            "{address} is not a loopback address; use 127.0.0.1:<port>, [::1]:<port> or localhost:<port>"
        ));
    }
    let (host, port) = parse_target(address)?;
    let ca_pem = std::fs::read(process::inside(env, ca)?).map_err(|e| {
        format!("cannot read the ca {ca}: {e}; check that you can read the ca file in the commit")
    })?;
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
        // error-advice: inner
        match e.strip_prefix("untrusted certificate: ") {
            // probe's advice names --ca; a witness has its own `ca`.
            Some(detail) => format!(
                "certificate not trusted by {ca}: {}; make the test server use a certificate {ca} issued",
                detail.split_once("; ").map_or(detail, |(d, _)| d)
            ),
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
                "{address}: {name} could not be read: {}; check the server the witness script starts",
                d.notes.join("; ")
            ));
        };
        readings.insert(dim, p.clone());
    }
    Ok((readings, Vec::new()))
}

/// Decision 12: per covered dimension, the script runs as a client against the built-in server
/// three times (PQC only, classical only, both in the client's order). Only the server's record
/// of a completed handshake counts; the script's exit code does not.
fn client(w: &Witness, control: &Control, min_category: u8, env: &Env) -> Result<Readings, String> {
    use crate::probe::posture::{Seen, read_posture};
    use server::Mode;
    process::check_script(env, &w.start)?;
    let limit = Duration::from_secs(w.timeout_seconds.unwrap_or(DEFAULT_WITNESS_TIMEOUT));
    // Each run gets a fresh home and scratch here, so a script cannot tell its runs apart by
    // what an earlier run left; only the run's `ca.pem` is kept.
    let run = env.scratch.join("client-run");
    let ca = run.join("ca.pem");
    let (mut readings, mut notes) = (BTreeMap::new(), Vec::new());
    for (dim, name) in [
        (Dimension::KeyExchange, "key_exchange"),
        (Dimension::Signature, "signature"),
    ] {
        if !witness_covers(w, dim.clone()) {
            continue;
        }
        let mut seen = [Seen::Refused; 3];
        let mut hello = [false; 3];
        for (i, mode) in [Mode::PqcOnly, Mode::ClassicalOnly, Mode::ClientOrder]
            .into_iter()
            .enumerate()
        {
            let srv = server::start(dim.clone(), mode, control, min_category).map_err(|e| {
                format!("{name}: the test server could not start: {e:#}") // error-advice: inner
            })?;
            let run_env = fresh_run(env, &run)?;
            std::fs::write(&ca, &srv.ca_pem).map_err(|e| {
                format!(
                    "cannot write {}: {e}; check that you can write the temporary directory",
                    ca.display()
                )
            })?;
            let vars = [
                ("PQC_ANYTHING_WITNESS_ADDRESS", srv.addr.to_string()),
                ("PQC_ANYTHING_WITNESS_CA", ca.display().to_string()),
            ];
            let ended = process::run_to_end(process::command(&run_env, &w.start, &vars), limit);
            keep_only_ca(&run)?;
            ended.map_err(|e| format!("{}: {e}", w.start))?; // error-advice: inner
            seen[i] = match srv.first_completed() {
                Some(c) => {
                    let n = if dim == Dimension::KeyExchange {
                        &c.group
                    } else {
                        &c.scheme
                    };
                    if control
                        .ontology
                        .counts_as_pqc(n, &control.policy, min_category)
                    {
                        Seen::Pqc
                    } else {
                        Seen::Classical
                    }
                }
                // A refusal is a ClientHello that offered only PQC kinds. No ClientHello, or one
                // that offered a classical kind (served here or not) and did not finish, is a
                // failure, which never gives the higher posture (as in `probe`).
                None if srv.offered_only_pqc() => Seen::Refused,
                None => Seen::Failed,
            };
            hello[i] = srv.saw_hello();
        }
        let (p, n) = read_posture(seen[0], seen[1], seen[2])
            .map_err(|_| format!("{name}: completed no handshake with the test server; check that the start script connects to PQC_ANYTHING_WITNESS_ADDRESS"))?;
        readings.insert(dim, p);
        // `read_posture` words a failed run as one below TLS; a run that got a ClientHello failed
        // inside TLS, so it gets its own note.
        let n = n.into_iter().map(|n| match n.as_str() {
            "the classical offer failed below TLS" if hello[1] => {
                "the client offered a classical kind and completed no handshake".to_string()
            }
            "the PQC offer failed below TLS" if hello[0] => {
                "the client completed no handshake with the PQC-only server".to_string()
            }
            _ => n,
        });
        notes.extend(n.map(|n| format!("{name}: {n}")));
    }
    Ok((readings, notes))
}

/// Empties `run` and makes a new `home` and `tmp` in it for one client run.
fn fresh_run(env: &Env, run: &Path) -> Result<Env, String> {
    let cannot = |e: std::io::Error| {
        format!(
            "cannot prepare {}: {e}; check that you can write the temporary directory",
            run.display()
        )
    };
    match std::fs::remove_dir_all(run) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(cannot(e)),
        _ => {}
    }
    let (home, scratch) = (run.join("home"), run.join("tmp"));
    std::fs::create_dir_all(&home).map_err(cannot)?;
    std::fs::create_dir_all(&scratch).map_err(cannot)?;
    Ok(Env {
        tree: env.tree.clone(),
        scratch,
        home,
    })
}

/// Removes everything in `run` but `ca.pem`: the run's home, its scratch and anything else.
fn keep_only_ca(run: &Path) -> Result<(), String> {
    let cannot = |e: std::io::Error| {
        format!(
            "cannot clean {}: {e}; check that the witness script leaves its run directory writable",
            run.display()
        )
    };
    // The script can replace `run` itself; never read or empty a directory through a link.
    if !std::fs::symlink_metadata(run).map_err(cannot)?.is_dir() {
        std::fs::remove_file(run).map_err(cannot)?;
        return Err(format!(
            "{} was replaced by a symbolic link or a file during the run; make the witness script leave its run directory in place",
            run.display()
        ));
    }
    for e in std::fs::read_dir(run).map_err(cannot)? {
        let e = e.map_err(cannot)?;
        if e.file_name() == "ca.pem" {
            continue;
        }
        let p = e.path();
        // `file_type` does not follow a symbolic link, so a link is removed, never its target.
        match e.file_type().map_err(cannot)?.is_dir() {
            true => std::fs::remove_dir_all(&p),
            false => std::fs::remove_file(&p),
        }
        .map_err(cannot)?;
    }
    Ok(())
}

/// Runs `start` to its end. Only exit 0 is `Ok`; a time limit or a signal is never a reading.
fn run_script(w: &Witness, env: &Env) -> Result<Option<i32>, String> {
    process::check_script(env, &w.start)?;
    let limit = Duration::from_secs(w.timeout_seconds.unwrap_or(DEFAULT_WITNESS_TIMEOUT));
    let status = process::run_to_end(process::command(env, &w.start, &[]), limit)
        .map_err(|e| format!("{}: {e}", w.start))?; // error-advice: inner
    match status.code() {
        Some(0) => Ok(None),
        Some(code) => Ok(Some(code)),
        None => Err(format!(
            "{}: killed by a signal ({status}); run the script by hand to see why",
            w.start
        )),
    }
}

/// Decision 11: run the build to its end, then read the certificate it produced (decision 13).
fn file_witness(
    w: &Witness,
    control: &Control,
    min_category: u8,
    env: &Env,
) -> Result<Readings, String> {
    let Some(rel) = &w.file else {
        return Err(
            "a file witness needs `file`; add it to the witness in config.yaml".to_string(),
        );
    };
    // Only what this run writes counts: not a file committed in the head, not a retry's leftover.
    file::clear_output(env, rel)?;
    // A build that fails produced nothing it vouches for: the witness did not run (E4).
    if let Some(code) = run_script(w, env)? {
        return Err(format!(
            "{}: exited with code {code}; run the script by hand to see why",
            w.start
        ));
    }
    let sig = Dimension::Signature;
    let (posture, notes) = match process::inside(env, rel) {
        Ok(path) => {
            let cert = file::read_capped(&path, rel)?;
            let issuer = match &w.ca {
                Some(ca) => Some(file::read_capped(&process::inside(env, ca)?, ca)?),
                None => None,
            };
            file::read_certificate(&cert, issuer.as_deref(), control, min_category)
        }
        Err(_) if file::absent(env, rel) => (
            Posture::Classical,
            vec![format!("the build did not produce {rel}")],
        ),
        Err(e) => return Err(e),
    };
    Ok((BTreeMap::from([(sig, posture)]), notes))
}

/// Decision 11: the exit code is the whole observation, for the one dimension it names.
fn command_witness(w: &Witness, env: &Env) -> Result<Readings, String> {
    let Some(dim) = w.dimension.clone().filter(|d| witness_covers(w, d.clone())) else {
        return Err(
            "a command witness needs `dimension`; add it to the witness in config.yaml".to_string(),
        );
    };
    let (posture, notes) = match run_script(w, env)? {
        None => (Posture::PqPreferred, Vec::new()),
        Some(code) => (
            Posture::Classical,
            vec![format!("{}: exited with code {code}", w.start)],
        ),
    };
    Ok((BTreeMap::from([(dim, posture)]), notes))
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
                "timed out: nothing answered on {address} within {} s; check that the script starts a server there, or raise timeout_seconds",
                limit.as_secs()
            ));
        }
        std::thread::sleep(step);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_witness_on_windows_is_e4_with_the_reason() {
        let env = Env {
            tree: "tree".into(),
            scratch: "scratch".into(),
            home: "home".into(),
        };
        for kind in [
            WitnessKind::Handshake,
            WitnessKind::Client,
            WitnessKind::File,
            WitnessKind::Command,
        ] {
            let w = Witness {
                kind,
                start: "scripts/pqc/witness.sh".to_string(),
                address: None,
                ca: None,
                file: None,
                dimension: None,
                timeout_seconds: None,
            };
            match run_witness(&Asset::new("api"), &w, &Control::defaults(), &env) {
                WitnessResult::Failed { asset, why } => {
                    assert_eq!(asset, "api");
                    assert_eq!(why, NOT_ON_WINDOWS);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
