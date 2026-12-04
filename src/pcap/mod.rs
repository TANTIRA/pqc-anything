//! Reads TLS and SSH handshakes from a packet capture and reports what each one negotiated.

pub mod file;
pub mod flow;
pub mod net;
pub mod ssh;
pub mod tls;

use crate::ontology::Ontology;
use crate::probe::Protocol;
use file::{FileError, packets};
use flow::{Connection, Flows, Verdict};
use net::{Decoded, decode};
use serde::Serialize;
use ssh::{SshHandshake, read_ssh};
use std::collections::HashMap;
use tls::{TlsHandshake, read_tls};

#[derive(Debug, PartialEq, Serialize)]
pub struct Negotiated {
    pub name: String,
    pub kind: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Session {
    pub first_packet: u64,
    pub client: String,
    pub server: String,
    pub protocol: Protocol,
    pub server_name: Option<String>,
    pub version: Option<String>,
    /// TLS group, or SSH key-exchange method.
    pub key_exchange: Option<Negotiated>,
    /// TLS 1.2 ServerKeyExchange scheme, or SSH host key algorithm.
    pub signature: Option<Negotiated>,
    /// TLS client groups, or the SSH client's key-exchange methods, in the client's order.
    pub offered: Vec<String>,
    pub not_assessed: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Counts {
    pub packets: u64,
    pub not_tcp: u64,
    pub fragments: u64,
    pub malformed: u64,
    pub link_not_read: u64,
    pub not_a_handshake: u64,
    /// Connections whose first bytes are missing: a hole, a cut packet or the buffer limit.
    pub unreadable: u64,
    pub connections_dropped: u64,
    pub bytes_dropped: u64,
    pub streams_capped: u64,
    /// Streams the buffer limit refused: the capture has more open connections than it holds.
    /// It counts only streams that kept some bytes; one that kept none is in `unreadable`.
    pub streams_refused: u64,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Analysis {
    pub sessions: Vec<Session>,
    pub counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Kind of a negotiated algorithm (decision 7). Pre-standard wins over hybrid.
pub fn kind(ont: &Ontology, name: &str) -> &'static str {
    match ont.algorithm_exact(name) {
        None => "unknown",
        Some(a) if a.pre_standard => "pre-standard",
        Some(a) if a.hybrid => "hybrid",
        Some(a) if a.quantum_vulnerable => "classical",
        Some(_) => "pqc",
    }
}

enum Handshake {
    Tls(TlsHandshake),
    Ssh(SshHandshake),
}

impl Handshake {
    fn complete(&self) -> bool {
        match self {
            Handshake::Tls(h) => h.complete,
            Handshake::Ssh(h) => h.complete,
        }
    }
}

/// The handshake of a connection and whether `a` is the client; `None` when it is not one.
fn read(c: &Connection) -> Option<(bool, Handshake)> {
    let (a, b) = (&c.a_to_b[..], &c.b_to_a[..]);
    let tls = match c.syn_from_a {
        Some(true) => read_tls(a, b).map(|h| (true, h)),
        Some(false) => read_tls(b, a).map(|h| (false, h)),
        None => read_tls(a, b)
            .map(|h| (true, h))
            .or_else(|| read_tls(b, a).map(|h| (false, h))),
    };
    if let Some((a_is_client, h)) = tls {
        return Some((a_is_client, Handshake::Tls(h)));
    }
    let h = read_ssh(a, b, c.syn_from_a)?;
    Some((h.a_is_client, Handshake::Ssh(h)))
}

/// Parses again only when the connection's bytes have at least doubled, so the cost stays
/// O(n log n) per connection.
fn judge(parsed: &mut HashMap<u64, usize>, c: &Connection) -> Verdict {
    let total = c.a_to_b.len() + c.b_to_a.len();
    let last = parsed.entry(c.first_packet).or_insert(0);
    if *last > 0 && total < last.saturating_mul(2) {
        return Verdict::NeedMore;
    }
    *last = total;
    match read(c) {
        Some((_, h)) if h.complete() => Verdict::Done,
        _ => Verdict::NeedMore,
    }
}

/// Turns a finished connection into a session, or counts it as unreadable or not a handshake.
fn keep(c: Connection, ont: &Ontology, sessions: &mut Vec<Session>, counts: &mut Counts) {
    let Some((a_is_client, h)) = read(&c) else {
        // Bytes that were not kept say nothing about the protocol.
        let looks = |d: &[u8]| d.starts_with(&[0x16, 0x03]) || d.starts_with(b"SSH-");
        if c.gap || c.cut || c.capped || c.refused || looks(&c.a_to_b) || looks(&c.b_to_a) {
            counts.unreadable += 1;
        } else {
            counts.not_a_handshake += 1;
        }
        return;
    };
    let (client, server) = if a_is_client { (c.a, c.b) } else { (c.b, c.a) };
    let neg = |n: Option<String>| {
        n.map(|name| Negotiated {
            kind: kind(ont, &name).to_string(),
            name,
        })
    };
    let complete = h.complete();
    let mut s = Session {
        first_packet: c.first_packet,
        client: client.to_string(),
        server: server.to_string(),
        protocol: Protocol::Tls,
        server_name: None,
        version: None,
        key_exchange: None,
        signature: None,
        offered: Vec::new(),
        not_assessed: Vec::new(),
        notes: Vec::new(),
    };
    match h {
        Handshake::Tls(h) => {
            s.server_name = h.server_name;
            s.version = h.version;
            s.key_exchange = neg(h.group);
            s.signature = neg(h.signature);
            s.offered = h.offered_groups;
            s.not_assessed = h.not_assessed;
        }
        Handshake::Ssh(h) => {
            s.protocol = Protocol::Ssh;
            s.key_exchange = neg(h.kex);
            s.signature = neg(h.host_key);
            s.offered = h.client_kex;
            s.not_assessed = h.not_assessed;
            s.notes = h.notes;
        }
    }
    // A hole after a handshake read in full changes nothing.
    if !complete {
        let capped = format!(
            "the handshake is longer than the {} KiB kept per direction",
            flow::STREAM_CAP / 1024
        );
        let refused = format!(
            "the capture has more open connections than the {} MiB buffer limit holds",
            flow::MAX_BUFFERED / (1024 * 1024)
        );
        for (hit, reason) in [
            (c.gap, "gap in the capture"),
            (c.cut, "packet cut by the capture's snapshot length"),
            (c.capped, capped.as_str()),
            (c.refused, refused.as_str()),
        ] {
            if hit {
                s.not_assessed.push(reason.to_string());
            }
        }
        counts.streams_capped += u64::from(c.capped);
        counts.streams_refused += u64::from(c.refused);
    }
    sessions.push(s);
}

fn message(e: FileError) -> String {
    match e {
        FileError::NotCapture => {
            "not a pcap or pcapng file; save the capture as .pcap or .pcapng".to_string()
        }
        FileError::CutOff { at } => format!(
            "capture cut off at byte {at}: the file is incomplete; take the capture again or use the part read"
        ),
        FileError::Malformed { at, what } => format!(
            "malformed capture at byte {at}: {what}; take the capture again, since the file is damaged"
        ),
        FileError::Io(e) => {
            format!("cannot read the capture: {e}; check that you can read the file")
        }
    }
}

/// Reads a whole capture. A file error ends the reading; what was read before it is kept.
pub fn analyze(r: impl std::io::Read, ont: &Ontology) -> Analysis {
    let mut counts = Counts::default();
    let mut sessions = Vec::new();
    let mut flows = Flows::new();
    let mut parsed = HashMap::new();
    let mut error = None;
    for p in packets(r) {
        let p = match p {
            Ok(p) => p,
            Err(e) => {
                error = Some(message(e));
                break;
            }
        };
        counts.packets += 1;
        match decode(p.link, &p.data, p.orig_len) {
            Decoded::Tcp(seg) => {
                for c in flows.add(p.number, seg, &mut |c| judge(&mut parsed, c)) {
                    parsed.remove(&c.first_packet);
                    keep(c, ont, &mut sessions, &mut counts);
                }
            }
            Decoded::NotTcp => counts.not_tcp += 1,
            Decoded::Fragment => counts.fragments += 1,
            Decoded::LinkNotRead(_) => counts.link_not_read += 1,
            Decoded::Malformed(_) => counts.malformed += 1,
        }
    }
    let (open, overflow) = flows.finish();
    for c in open {
        keep(c, ont, &mut sessions, &mut counts);
    }
    counts.connections_dropped = overflow.connections_dropped;
    counts.bytes_dropped = overflow.bytes_dropped;
    sessions.sort_by(|x, y| {
        (x.first_packet, &x.client, &x.server).cmp(&(y.first_packet, &y.client, &y.server))
    });
    Analysis {
        sessions,
        counts,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use std::sync::Arc;

    /// The client's first flight: a real ClientHello record.
    fn client_hello() -> Vec<u8> {
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
        let name = ServerName::try_from("example.test").unwrap();
        let mut conn = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    fn connection(refused: bool, capped: bool) -> Connection {
        Connection {
            first_packet: 1,
            a: "10.0.0.1:40000".parse().unwrap(),
            b: "10.0.0.2:443".parse().unwrap(),
            syn_from_a: Some(true),
            a_to_b: client_hello(),
            b_to_a: Vec::new(),
            gap: false,
            capped,
            refused,
            cut: false,
        }
    }

    fn kept(c: Connection) -> (Vec<Session>, Counts) {
        let (mut sessions, mut counts) = (Vec::new(), Counts::default());
        keep(c, &Ontology::embedded(), &mut sessions, &mut counts);
        (sessions, counts)
    }

    #[test]
    fn a_refused_stream_names_the_buffer_limit() {
        let (sessions, counts) = kept(connection(true, false));
        assert_eq!(sessions.len(), 1);
        let why = &sessions[0].not_assessed;
        assert!(
            why.iter().any(|r| r
                == "the capture has more open connections than the 256 MiB buffer limit holds"),
            "{why:?}"
        );
        assert!(!why.iter().any(|r| r.contains("longer than")), "{why:?}");
        assert_eq!((counts.streams_refused, counts.streams_capped), (1, 0));
    }

    #[test]
    fn a_stream_over_64_kib_keeps_the_old_reason() {
        let (sessions, counts) = kept(connection(false, true));
        let why = &sessions[0].not_assessed;
        assert!(
            why.iter()
                .any(|r| r == "the handshake is longer than the 64 KiB kept per direction"),
            "{why:?}"
        );
        assert!(!why.iter().any(|r| r.contains("buffer limit")), "{why:?}");
        assert_eq!((counts.streams_refused, counts.streams_capped), (0, 1));
    }
}
