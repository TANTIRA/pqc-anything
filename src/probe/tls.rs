//! One TLS handshake: connect, offer exactly what an `Offer` says, and report what happened.
//! All TLS work is done by rustls with the aws-lc-rs provider.

use super::Endpoint;
use super::offer::{Group, Offer, groups, offers, scheme_of, schemes};
use super::posture::{Seen, read_posture};
use crate::config::Control;
use crate::model::Posture;
use crate::ontology::Ontology;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, HandshakeKind,
    ProtocolVersion, RootCertStore, SignatureScheme, version,
};
use serde::Serialize;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const CA_ADVICE: &str = "give a PEM file that holds the CA certificate";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub group: String,
    pub scheme: Option<String>,
    pub version: String,
    /// Signature algorithm OIDs of the served certificates, leaf first.
    pub chain: Vec<String>,
    pub hello_retry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done(Done),
    Refused(String),
    NoReply,
    Untrusted(String),
    ClientCertDemanded,
    /// No TCP connection was made.
    NoConnection(String),
    /// The name did not resolve within the time limit. It is not tried again.
    ResolveTimeout(String),
    Failed(String),
}

/// The trust roots: the certificates of a PEM file, or the bundled web roots.
pub fn roots(ca_pem: Option<&[u8]>) -> Result<Arc<RootCertStore>, String> {
    let Some(pem) = ca_pem else {
        return Ok(Arc::new(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }));
    };
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|e| format!("bad CA file: {e}; {CA_ADVICE}"))?;
        store
            .add(cert)
            .map_err(|e| format!("bad CA certificate: {e}; {CA_ADVICE}"))?;
    }
    if store.is_empty() {
        return Err(format!("the CA file holds no certificate; {CA_ADVICE}"));
    }
    Ok(Arc::new(store))
}

pub fn handshake(
    ep: &Endpoint,
    offer: &Offer,
    roots: Arc<RootCertStore>,
    timeout: Duration,
) -> Outcome {
    handshake_with(ep, offer, roots, timeout, &AtomicBool::new(false))
}

/// `accepts_empty` is the endpoint's memory (decision 13b): set once a handshake shows that the
/// server asks for a client certificate and accepts none; later handshakes then skip the wait.
fn handshake_with(
    ep: &Endpoint,
    offer: &Offer,
    roots: Arc<RootCertStore>,
    timeout: Duration,
    accepts_empty: &AtomicBool,
) -> Outcome {
    let deadline = Instant::now() + timeout;
    let provider = Arc::new(CryptoProvider {
        kx_groups: offer.groups.iter().map(|g| g.kx).collect(),
        ..aws_lc_rs::default_provider()
    });
    let versions: &[&rustls::SupportedProtocolVersion] = match (offer.tls13, offer.tls12) {
        (true, true) => &[&version::TLS13, &version::TLS12],
        (true, false) => &[&version::TLS13],
        (false, _) => &[&version::TLS12],
    };
    let inner = match WebPkiServerVerifier::builder_with_provider(roots, provider.clone()).build() {
        Ok(v) => v,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let verifier = Arc::new(Narrowed {
        inner,
        schemes: offer.schemes.iter().map(|s| s.scheme).collect(),
        seen: Mutex::default(),
    });
    let asked = Arc::new(NoClientCert::default());
    let config =
        match ClientConfig::builder_with_provider(provider).with_protocol_versions(versions) {
            Ok(b) => b
                .dangerous()
                .with_custom_certificate_verifier(verifier.clone())
                .with_client_cert_resolver(asked.clone()),
            Err(e) => return Outcome::Failed(e.to_string()),
        };
    let name = match ServerName::try_from(ep.server_name.clone()) {
        Ok(n) => n,
        Err(e) => return Outcome::Failed(format!("bad server name: {e}")),
    };
    let mut conn = match ClientConnection::new(Arc::new(config), name) {
        Ok(c) => c,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let sock = match connect(ep, deadline, timeout) {
        Ok(s) => s,
        Err(e) if is_resolve_timeout(&e) => {
            return Outcome::ResolveTimeout(format!("cannot connect: {e}"));
        }
        Err(e) => {
            return Outcome::NoConnection(format!(
                "cannot connect: {e}; check the host, the port and the network"
            ));
        }
    };
    let mut io = Timed {
        sock,
        deadline,
        read: 0,
    };
    let mut result = Ok(());
    while conn.is_handshaking() && result.is_ok() {
        result = conn.complete_io(&mut io).map(|_| ());
    }
    let asked = asked.0.load(Ordering::Relaxed);
    if let Err(e) = result {
        if asked && refuses_client(&e) {
            return Outcome::ClientCertDemanded;
        }
        return classify(e, io.read);
    }
    if asked && !accepts_empty.load(Ordering::Relaxed) {
        if refused_empty_certificate(&mut conn, &mut io) {
            return Outcome::ClientCertDemanded;
        }
        accepts_empty.store(true, Ordering::Relaxed);
    }

    let group = conn.negotiated_key_exchange_group().map(|k| {
        offer
            .groups
            .iter()
            .find(|g| g.kx.name() == k.name())
            .map_or_else(|| format!("{:?}", k.name()), |g| g.tls_name.to_string())
    });
    let scheme = verifier
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map(|s| scheme_of(s).map_or_else(|| format!("{s:?}"), |x| x.tls_name.to_string()));
    let version = match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        v => format!("{v:?}"),
    };
    let chain = conn
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            x509_parser::parse_x509_certificate(c).map_or_else(
                |_| "unparsed".to_string(),
                |(_, x)| x.signature_algorithm.algorithm.to_id_string(),
            )
        })
        .collect();
    Outcome::Done(Done {
        group: group.unwrap_or_default(),
        scheme,
        version,
        chain,
        hello_retry: conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest),
    })
}

/// No reply, no connection and a failure below TLS are tried once more (decision 5). A lookup
/// that timed out is not: it would leave a second stuck resolver thread and wait again.
fn worth_a_second_try(out: &Outcome) -> bool {
    matches!(
        out,
        Outcome::NoReply | Outcome::NoConnection(_) | Outcome::Failed(_)
    )
}

/// In TLS 1.3 the client's handshake ends before the server judges the empty certificate.
/// A refusal is an alert, whenever it comes. Any other record (a server that accepted sends
/// a NewSessionTicket at once), the end of the stream or the deadline means it accepted.
fn refused_empty_certificate(conn: &mut ClientConnection, io: &mut Timed) -> bool {
    // The whole record, whatever the size of the pieces it arrives in.
    let mut header = [0u8; 5];
    if io.read_exact(&mut header).is_err() {
        return false;
    }
    let mut record = header.to_vec();
    record.resize(
        5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
        0,
    );
    if io.read_exact(&mut record[5..]).is_err() {
        return false;
    }
    let mut rest = &record[..];
    while !rest.is_empty() {
        if !matches!(conn.read_tls(&mut rest), Ok(1..)) {
            return false;
        }
    }
    conn.process_new_packets()
        .err()
        .is_some_and(|e| refuses_client(&io::Error::other(e)))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DimReading {
    /// `None`: not assessed (see notes).
    pub posture: Option<Posture>,
    /// Group or scheme of the both-kinds handshake with PQC first, TLS spelling.
    pub negotiated: Option<String>,
    /// Its ontology name.
    pub algorithm: Option<String>,
    pub category: Option<u8>,
    /// The PQC offer, then the classical offer.
    pub offered: Vec<String>,
    /// PQC only, classical only, both with PQC first, both with classical first:
    /// "pqc", "classical", "refused", "no-reply" or "failed".
    pub handshakes: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsReading {
    pub key_exchange: DimReading,
    pub signature: DimReading,
    pub lowest_version: Option<String>,
    /// Ontology names of the served certificates' signature algorithms, leaf first, repeats removed.
    pub chain: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Dim {
    Kx,
    Sig,
}

/// The posture of an endpoint for key exchange and signatures, from up to nine handshakes.
pub fn probe_tls(
    ep: &Endpoint,
    control: &Control,
    timeout: Duration,
) -> Result<TlsReading, String> {
    let o = &control.ontology;
    let trust = roots(ep.ca.as_deref())?;
    let set = offers(o, &control.policy, ep.min_category);
    let (mut first, mut first_chain) = (true, None::<Vec<String>>);
    let accepts_empty = AtomicBool::new(false);
    // One handshake, tried once more after no reply or a failure below TLS (decision 5).
    let mut run = |offer: &Offer| -> Result<Outcome, String> {
        let mut out = handshake_with(ep, offer, trust.clone(), timeout, &accepts_empty);
        if worth_a_second_try(&out) {
            out = handshake_with(ep, offer, trust.clone(), timeout, &accepts_empty);
        }
        match &out {
            Outcome::NoConnection(e) | Outcome::ResolveTimeout(e) if first => {
                return Err(e.clone());
            }
            Outcome::Untrusted(e) => {
                return Err(format!(
                    "untrusted certificate: {e}; give the CA that issued it with --ca, or with `ca` in config.yaml"
                ));
            }
            Outcome::ClientCertDemanded => {
                return Err(
                    "not probed: the server demands a client certificate; probe sends none, so read this endpoint another way, such as a capture"
                        .to_string(),
                );
            }
            Outcome::Done(d) if first_chain.is_none() => first_chain = Some(d.chain.clone()),
            _ => {}
        }
        first = false;
        Ok(out)
    };
    let (key_exchange, _) = dimension(&mut run, o, control, ep.min_category, set.kx, Dim::Kx)?;
    let (signature, sig_both) =
        dimension(&mut run, o, control, ep.min_category, set.sig, Dim::Sig)?;
    let mut notes = vec!["versions below TLS 1.2 are not tested".to_string()];
    let lowest_version = match run(&set.tls12_only)? {
        Outcome::Done(d) => Some(d.version),
        Outcome::Refused(_) => Some("TLSv1.3".to_string()),
        other => {
            let why = if other == Outcome::NoReply {
                "no reply"
            } else {
                "failed"
            };
            notes.push(format!("the TLS 1.2 handshake did not complete: {why}"));
            None
        }
    };
    let Some(chain) = sig_both.or(first_chain) else {
        return Err(
            "no handshake succeeded; check that the endpoint serves TLS on this port".to_string(),
        );
    };
    let mut names: Vec<String> = Vec::new();
    for oid in chain {
        let n = o.algorithm_by_oid(&oid).map_or(oid, |a| a.name.clone());
        if !names.contains(&n) {
            names.push(n);
        }
    }
    Ok(TlsReading {
        key_exchange,
        signature,
        lowest_version,
        chain: names,
        notes,
    })
}

/// Runs the four handshakes of one dimension. Also returns the chain of the both-kinds
/// handshake with PQC first, when it succeeded.
fn dimension(
    run: &mut impl FnMut(&Offer) -> Result<Outcome, String>,
    o: &Ontology,
    control: &Control,
    min_category: u8,
    set: Option<[Offer; 3]>,
    dim: Dim,
) -> Result<(DimReading, Option<Vec<String>>), String> {
    let mut r = DimReading {
        posture: None,
        negotiated: None,
        algorithm: None,
        category: None,
        offered: Vec::new(),
        handshakes: Vec::new(),
        notes: Vec::new(),
    };
    let Some([pqc, classical, both]) = set else {
        r.notes.push(
            match dim {
                Dim::Kx => "no group the client supports counts as PQC under this policy",
                Dim::Sig => {
                    "no signature scheme the client supports counts as PQC under this policy"
                }
            }
            .to_string(),
        );
        return Ok((r, None));
    };
    let counts = |name: &str| o.counts_as_pqc(name, &control.policy, min_category);
    let names = |offer: &Offer| match dim {
        Dim::Kx => offer.group_names(),
        Dim::Sig => offer.scheme_names(),
    };
    // The both-kinds offer with its classical part first.
    let mut reversed = both.clone();
    let classical_names = names(&classical);
    match dim {
        Dim::Kx => reversed
            .groups
            .sort_by_key(|g| !classical_names.iter().any(|n| n == g.tls_name)),
        Dim::Sig => reversed
            .schemes
            .sort_by_key(|s| !classical_names.iter().any(|n| n == s.tls_name)),
    }
    r.offered = [names(&pqc), classical_names].concat();
    // The ontology name of what a handshake negotiated in this dimension.
    let algorithm = |d: &Done| -> Option<&'static str> {
        match dim {
            Dim::Kx => groups()
                .into_iter()
                .find(|g| g.tls_name == d.group)
                .map(|g| g.ontology_name),
            Dim::Sig => schemes()
                .into_iter()
                .find(|s| Some(s.tls_name) == d.scheme.as_deref())
                .map(|s| s.ontology_name),
        }
    };
    let seen = |out: &Outcome| match out {
        Outcome::Done(d) => {
            let pq = algorithm(d).is_some_and(counts)
                && match dim {
                    Dim::Kx => d.version == "TLSv1.3",
                    Dim::Sig => {
                        !d.chain.is_empty()
                            && d.chain
                                .iter()
                                .all(|oid| o.algorithm_by_oid(oid).is_some_and(|a| counts(&a.name)))
                    }
                };
            if pq { Seen::Pqc } else { Seen::Classical }
        }
        Outcome::Refused(_) => Seen::Refused,
        Outcome::NoReply => Seen::NoReply,
        _ => Seen::Failed,
    };
    let mut four = [pqc, classical, both, reversed];
    if dim == Dim::Sig {
        // A classical group first keeps the hello small: a middlebox that drops large hellos
        // then does not hide the signature reading. A PQC-only server answers with a retry.
        let is_classical = |g: &Group| {
            o.algorithm(g.ontology_name)
                .is_some_and(|a| a.quantum_vulnerable)
        };
        for offer in &mut four {
            offer.groups.sort_by_key(|g| !is_classical(g));
        }
    }
    let mut outs = Vec::new();
    for offer in &four {
        outs.push(run(offer)?);
        // Silent to both single-kind key-exchange hellos: the host does not answer at all.
        if dim == Dim::Kx && outs.len() == 2 && outs.iter().all(|x| *x == Outcome::NoReply) {
            return Err("no reply; check that the endpoint serves TLS on this port".to_string());
        }
    }
    let s: Vec<Seen> = outs.iter().map(seen).collect();
    r.handshakes = s.iter().map(|x| label(*x).to_string()).collect();
    let (posture, notes) = assess(&s, dim);
    r.posture = posture;
    r.notes.extend(notes);
    let first_is_pure = four[2]
        .groups
        .first()
        .and_then(|g| o.algorithm(g.ontology_name))
        .is_some_and(|a| !a.hybrid);
    if dim == Dim::Kx && first_is_pure {
        r.notes
            .push("one key share sent: the server's choice may follow the share".to_string());
    }
    let mut chain = None;
    if let Outcome::Done(d) = &outs[2] {
        r.negotiated = match dim {
            Dim::Kx => Some(d.group.clone()),
            Dim::Sig => d.scheme.clone(),
        };
        r.algorithm = algorithm(d).map(str::to_string);
        r.category = algorithm(d)
            .and_then(|n| o.algorithm(n))
            .and_then(|a| a.category);
        chain = Some(d.chain.clone());
    }
    Ok((r, chain))
}

/// Combines the two both-kinds runs and reads the posture from the four results
/// (PQC only, classical only, both with PQC first, both with classical first).
fn assess(s: &[Seen], dim: Dim) -> (Option<Posture>, Vec<String>) {
    let mut notes = Vec::new();
    // The server's own preference shows only if both orders give the same kind.
    let combined = match (s[2], s[3]) {
        (a, b) if a == b => a,
        (Seen::Pqc, Seen::Classical) => {
            notes.push(
                match dim {
                    Dim::Kx => "the server follows the client's order of groups",
                    Dim::Sig => "the server follows the client's order of signature schemes",
                }
                .to_string(),
            );
            Seen::Classical
        }
        (a, b) => {
            notes.push(format!(
                "the reversed handshake gave a different result: {}",
                label(b)
            ));
            // An unconfirmed preference for PQC must not read pq-preferred.
            if a == Seen::Pqc { Seen::Classical } else { a }
        }
    };
    match read_posture(s[0], s[1], combined) {
        Ok((p, more)) => {
            notes.extend(more);
            (Some(p), notes)
        }
        // A handshake completed and none read PQC: classical is all that was observed.
        Err(_) if s.contains(&Seen::Classical) && !s.contains(&Seen::Pqc) => {
            notes.push(
                "no single-kind handshake succeeded; only classical was observed".to_string(),
            );
            (Some(Posture::Classical), notes)
        }
        Err(e) => {
            notes.push(e);
            (None, notes)
        }
    }
}

fn label(s: Seen) -> &'static str {
    match s {
        Seen::Pqc => "pqc",
        Seen::Classical => "classical",
        Seen::Refused => "refused",
        Seen::NoReply => "no-reply",
        Seen::Failed => "failed",
    }
}

fn rustls_error(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
}

/// The alerts a server sends when it refuses a client without a certificate.
fn refuses_client(e: &io::Error) -> bool {
    use rustls::AlertDescription as A;
    matches!(
        rustls_error(e),
        Some(rustls::Error::AlertReceived(
            A::CertificateRequired | A::HandshakeFailure | A::BadCertificate
        ))
    )
}

fn classify(e: io::Error, bytes_read: usize) -> Outcome {
    if let Some(err) = rustls_error(&e) {
        return match err {
            rustls::Error::InvalidCertificate(_) => Outcome::Untrusted(err.to_string()),
            rustls::Error::AlertReceived(a) => Outcome::Refused(format!("{a:?}")),
            rustls::Error::PeerIncompatible(p) => Outcome::Refused(format!("{p:?}")),
            rustls::Error::PeerMisbehaved(
                p @ rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ) => Outcome::Refused(format!("{p:?}")),
            _ => Outcome::Failed(err.to_string()),
        };
    }
    if bytes_read == 0 {
        Outcome::NoReply
    } else {
        Outcome::Failed(e.to_string())
    }
}

fn left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

pub(super) fn connect(
    ep: &Endpoint,
    deadline: Instant,
    timeout: Duration,
) -> io::Result<TcpStream> {
    connect_with(ep, deadline, timeout, |host, port| {
        Ok((host, port).to_socket_addrs()?.collect())
    })
}

/// The error of a lookup that did not end in time. Its text names the configured `timeout`.
#[derive(Debug)]
struct ResolveTimeout(String);

impl std::fmt::Display for ResolveTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ResolveTimeout {}

fn is_resolve_timeout(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|i| i.is::<ResolveTimeout>())
}

/// Resolves the name on a helper thread and waits for it until the deadline. A thread stuck in
/// the system resolver is left to end with the process.
pub(super) fn connect_with(
    ep: &Endpoint,
    deadline: Instant,
    timeout: Duration,
    resolve: impl FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
) -> io::Result<TcpStream> {
    let wait = left(deadline)?;
    let (tx, rx) = mpsc::channel();
    let (host, port) = (ep.host.clone(), ep.port);
    std::thread::spawn(move || {
        let _ = tx.send(resolve(&host, port));
    });
    let addrs = match rx.recv_timeout(wait) {
        Ok(found) => found?,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                ResolveTimeout(format!(
                    "cannot resolve {} within {} ms; check the name and your DNS, or raise --timeout",
                    ep.host,
                    timeout.as_millis()
                )),
            ));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(io::Error::other(format!(
                "the name lookup for {} stopped without an answer; this is a bug, report it as SECURITY.md says",
                ep.host
            )));
        }
    };
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, left(deadline)?) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A socket whose every read and write ends at the deadline. It counts the bytes read.
pub(super) struct Timed {
    pub(super) sock: TcpStream,
    pub(super) deadline: Instant,
    pub(super) read: usize,
}

fn timed_out(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => e,
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sock.set_read_timeout(Some(left(self.deadline)?))?;
        let n = self.sock.read(buf).map_err(timed_out)?;
        self.read += n;
        Ok(n)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.set_write_timeout(Some(left(self.deadline)?))?;
        self.sock.write(buf).map_err(timed_out)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// rustls's own verifier, naming only the offer's schemes. Every check is delegated;
/// it records the scheme of the signature it verified.
#[derive(Debug)]
struct Narrowed {
    inner: Arc<WebPkiServerVerifier>,
    schemes: Vec<SignatureScheme>,
    seen: Mutex<Option<SignatureScheme>>,
}

impl Narrowed {
    /// rustls does not check that the server signed with a scheme the client named.
    fn advertised(&self, scheme: SignatureScheme) -> Result<(), rustls::Error> {
        if self.schemes.contains(&scheme) {
            Ok(())
        } else {
            Err(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
        }
    }
}

impl ServerCertVerifier for Narrowed {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.advertised(dss.scheme)?;
        let ok = self.inner.verify_tls12_signature(message, cert, dss)?;
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(dss.scheme);
        Ok(ok)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.advertised(dss.scheme)?;
        let ok = self.inner.verify_tls13_signature(message, cert, dss)?;
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(dss.scheme);
        Ok(ok)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Has no client certificate; records that the server asked for one.
#[derive(Debug, Default)]
struct NoClientCert(AtomicBool);

impl ResolvesClientCert for NoClientCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.store(true, Ordering::Relaxed);
        None
    }
    fn has_certs(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flaky_endpoint_that_read_pqc_is_not_assessed() {
        use Seen::*;
        let (p, notes) = assess(&[Failed, Failed, Pqc, Pqc], Dim::Kx);
        assert_eq!(p, None);
        assert_eq!(notes, ["no handshake succeeded"]);
    }

    #[test]
    fn only_classical_observed_reads_classical_with_a_note() {
        use Seen::*;
        let (p, notes) = assess(&[Classical, Refused, Classical, Classical], Dim::Sig);
        assert_eq!(p, Some(Posture::Classical));
        assert_eq!(
            notes,
            ["no single-kind handshake succeeded; only classical was observed"]
        );
    }

    #[test]
    fn an_unconfirmed_pqc_preference_is_not_pq_preferred() {
        use Seen::*;
        for rev in [Refused, Failed, NoReply] {
            let (p, notes) = assess(&[Pqc, Classical, Pqc, rev], Dim::Kx);
            assert_eq!(p, Some(Posture::PqOffered), "{rev:?}");
            assert_eq!(
                notes,
                [format!(
                    "the reversed handshake gave a different result: {}",
                    label(rev)
                )]
            );
        }
        // Confirmed in both orders: pq-preferred.
        assert_eq!(
            assess(&[Pqc, Classical, Pqc, Pqc], Dim::Kx).0,
            Some(Posture::PqPreferred)
        );
    }

    #[test]
    fn a_signature_with_an_unadvertised_scheme_is_refused() {
        let v = Narrowed {
            inner: WebPkiServerVerifier::builder(roots(None).unwrap())
                .build()
                .unwrap(),
            schemes: vec![SignatureScheme::ML_DSA_65],
            seen: Mutex::default(),
        };
        let err = v
            .advertised(SignatureScheme::ECDSA_NISTP256_SHA256)
            .unwrap_err();
        assert_eq!(
            err,
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into()
        );
        assert!(v.advertised(SignatureScheme::ML_DSA_65).is_ok());
        let e = io::Error::new(io::ErrorKind::InvalidData, err);
        assert!(matches!(classify(e, 1), Outcome::Refused(_)));
    }

    #[test]
    fn a_stuck_resolver_ends_at_the_deadline_and_names_the_host() {
        let ep = Endpoint {
            address: "slow.example.test:443".into(),
            host: "slow.example.test".into(),
            port: 443,
            server_name: "slow.example.test".into(),
            ca: None,
            asset: None,
            min_category: 1,
            protocol: crate::probe::Protocol::Tls,
        };
        let start = Instant::now();
        let timeout = Duration::from_millis(200);
        let err = connect_with(&ep, start + timeout, timeout, |_, _| {
            std::thread::sleep(Duration::from_secs(5));
            Ok(Vec::new())
        })
        .unwrap_err();
        assert!(is_resolve_timeout(&err));
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let text = err.to_string();
        assert!(
            text.contains("cannot resolve slow.example.test within "),
            "{text}"
        );
        assert!(text.ends_with("or raise --timeout"), "{text}");
    }

    #[test]
    fn a_lookup_that_timed_out_is_not_tried_again() {
        let timed_out = Outcome::ResolveTimeout("x".into());
        assert!(!worth_a_second_try(&timed_out));
        assert!(worth_a_second_try(&Outcome::NoConnection("x".into())));
        assert!(worth_a_second_try(&Outcome::NoReply));
    }

    #[test]
    fn a_resolver_that_panics_is_not_a_timeout() {
        let ep = Endpoint {
            address: "a.example.test:443".into(),
            host: "a.example.test".into(),
            port: 443,
            server_name: "a.example.test".into(),
            ca: None,
            asset: None,
            min_category: 1,
            protocol: crate::probe::Protocol::Tls,
        };
        let timeout = Duration::from_secs(5);
        let err = connect_with(&ep, Instant::now() + timeout, timeout, |_, _| {
            panic!("resolver bug")
        })
        .unwrap_err();
        assert!(!is_resolve_timeout(&err), "{err}");
        assert_ne!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("; "), "{err}");
    }

    #[test]
    fn roots_default_to_the_web_roots_and_refuse_junk() {
        assert!(!roots(None).unwrap().is_empty());
        assert!(roots(Some(b"not a certificate")).is_err());
    }
}
