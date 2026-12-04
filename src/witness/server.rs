//! The client witness's own TLS test server (decision 12). It binds `127.0.0.1:0`, makes its CA
//! and leaf keys in memory, and records the first handshake a client completes. Its thread stops
//! when the `TestServer` is dropped.
//!
//! The PQC chain is ML-DSA at the lowest parameter set that counts at the minimum category. Under
//! the default policy (minimum category 1) that is ML-DSA-44 only, so a client that accepts only
//! ML-DSA-65 or ML-DSA-87 completes no PQC handshake.

use crate::config::Control;
use crate::model::Dimension;
use crate::probe::DEFAULT_TIMEOUT_MS;
use crate::probe::offer::{Group, groups, offers, scheme_of, schemes};
use anyhow::anyhow;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SignatureScheme};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// What the server accepts for the dimension under test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    PqcOnly,
    ClassicalOnly,
    ClientOrder,
}

/// A completed handshake: the group and the scheme, by ontology name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed {
    pub group: String,
    pub scheme: String,
}

pub struct TestServer {
    pub addr: SocketAddr,
    /// The PEM of both roots (the ML-DSA CA and the ECDSA CA). No private key.
    pub ca_pem: String,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    stop: AtomicBool,
    /// Accept polls that found no connection waiting.
    idle: AtomicU64,
    first: Mutex<Option<Completed>>,
    /// A whole ClientHello arrived on some connection.
    hello: AtomicBool,
    /// Some whole ClientHello offered, for the dimension under test, a kind that does not count
    /// as PQC (or nothing at all).
    classical: AtomicBool,
    /// The dimension under test is key exchange (else signature).
    kx: bool,
    /// The wire values that count as PQC at the minimum category: (groups, schemes).
    pqc: (Vec<u16>, Vec<u16>),
}

/// The group and scheme wire values that count as PQC under the policy, at `min_category`.
fn pqc_kinds(control: &Control, min_category: u8) -> (Vec<u16>, Vec<u16>) {
    let counts = |n: &str| {
        control
            .ontology
            .counts_as_pqc(n, &control.policy, min_category)
    };
    (
        groups()
            .into_iter()
            .filter(|g| counts(g.ontology_name))
            .map(|g| u16::from(g.kx.name()))
            .collect(),
        schemes()
            .into_iter()
            .filter(|s| counts(s.ontology_name))
            .map(|s| u16::from(s.scheme))
            .collect(),
    )
}

/// Whether an offer list holds only PQC kinds. GREASE values (RFC 8701) are ignored; a value
/// outside `pqc` counts as classical; an empty list is not PQC only.
fn only_pqc(offered: &[u16], pqc: &[u16]) -> bool {
    let grease = |v: u16| v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff;
    let mut real = offered.iter().filter(|v| !grease(**v)).peekable();
    real.peek().is_some() && real.all(|v| pqc.contains(v))
}

/// One CA and its leaf for `localhost` and `127.0.0.1`.
struct Chain {
    scheme: SignatureScheme,
    key: Arc<CertifiedKey>,
    ca_pem: String,
}

/// Binds 127.0.0.1:0; keys live in memory only. `dim` is the dimension under test (decision 12).
pub fn start(
    dim: Dimension,
    mode: Mode,
    control: &Control,
    min_category: u8,
) -> anyhow::Result<TestServer> {
    let o = offers(&control.ontology, &control.policy, min_category);
    let provider = Arc::new(aws_lc_rs::default_provider());
    // Index 0 is PQC only, 1 classical only, 2 both in the client's order.
    let at = match mode {
        Mode::PqcOnly => 0,
        Mode::ClassicalOnly => 1,
        Mode::ClientOrder => 2,
    };
    let (kx, key_dim) = (dim == Dimension::KeyExchange, dim == Dimension::Signature);
    if !kx && !key_dim {
        return Err(anyhow!(
            "the client witness does not read {dim:?}; set `dimension` to key_exchange or signature"
        ));
    }
    let no_pqc = |what: &str| {
        anyhow!(
            "no {what} counts as PQC at category {min_category}; lower min_category for this asset"
        )
    };

    // The other dimension is left open: both kinds, in the client's order.
    let group_list: Vec<Group> = match &o.kx {
        Some(three) => three[if kx { at } else { 2 }].groups.clone(),
        None if kx => return Err(no_pqc("key-exchange group")),
        None => o.tls12_only.groups.clone(),
    };
    // Decision 12: ML-DSA at the lowest parameter set that counts, and ECDSA P-256.
    let pqc_scheme = o
        .sig
        .as_ref()
        .and_then(|three| three[0].schemes.first())
        .map(|s| s.scheme);
    let mut chains = Vec::new();
    if let Some(s) = pqc_scheme {
        chains.push(chain(s, &provider)?);
    } else if key_dim {
        return Err(no_pqc("signature scheme"));
    }
    chains.push(chain(SignatureScheme::ECDSA_NISTP256_SHA256, &provider)?);
    let ca_pem = chains.iter().map(|c| c.ca_pem.as_str()).collect();
    let offered: Vec<&Chain> = chains
        .iter()
        .filter(|c| {
            let pqc = Some(c.scheme) == pqc_scheme;
            !key_dim || mode == Mode::ClientOrder || pqc == (mode == Mode::PqcOnly)
        })
        .collect();

    let resolver = Arc::new(Resolver {
        keys: offered.iter().map(|c| (c.scheme, c.key.clone())).collect(),
        chose: Mutex::new(None),
    });
    let kx_groups: Vec<&'static dyn SupportedKxGroup> = group_list.iter().map(|g| g.kx).collect();
    let config = ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    }))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_cert_resolver(resolver.clone());

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        anyhow!("cannot bind 127.0.0.1:0: {e}; check that this machine allows local TCP servers")
    })?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        idle: AtomicU64::new(0),
        first: Mutex::new(None),
        hello: AtomicBool::new(false),
        classical: AtomicBool::new(false),
        kx,
        pqc: pqc_kinds(control, min_category),
    });
    let s = shared.clone();
    let thread = std::thread::Builder::new()
        .name("client-witness-server".to_string())
        .spawn(move || serve(listener, Arc::new(config), &resolver, &s))?;
    Ok(TestServer {
        addr,
        ca_pem,
        shared,
        thread: Some(thread),
    })
}

impl TestServer {
    /// The first handshake a client completed. Call it after the client ended: it waits until
    /// the server has handled every connection made before the call.
    pub fn first_completed(&self) -> Option<Completed> {
        let first = || self.shared.first.lock().ok().and_then(|g| g.clone());
        let seen = self.shared.idle.load(Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_millis(DEFAULT_TIMEOUT_MS + 1000);
        loop {
            if let Some(c) = first() {
                return Some(c);
            }
            // Two idle polls after `seen`: the second began after this call, so the backlog
            // held nothing older.
            let idle = self.shared.idle.load(Ordering::SeqCst) >= seen + 2;
            let gone = self.thread.as_ref().is_none_or(|t| t.is_finished());
            if idle || gone || Instant::now() >= deadline {
                return first();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl TestServer {
    /// Whether a whole ClientHello reached the server. Read it after `first_completed`, which
    /// waits for the connections made before it. No ClientHello is a failure below TLS, never a
    /// refusal.
    pub fn saw_hello(&self) -> bool {
        self.shared.hello.load(Ordering::SeqCst)
    }

    /// Whether every ClientHello offered, for the dimension under test, only kinds that count as
    /// PQC. A client that offers a classical kind accepts it, whether or not this mode serves it,
    /// so only such a hello without a handshake is a refusal of the classical kind.
    pub fn offered_only_pqc(&self) -> bool {
        self.saw_hello() && !self.shared.classical.load(Ordering::SeqCst)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn chain(scheme: SignatureScheme, provider: &CryptoProvider) -> anyhow::Result<Chain> {
    let alg = match scheme {
        SignatureScheme::ML_DSA_44 => &PKCS_ML_DSA_44,
        SignatureScheme::ML_DSA_65 => &PKCS_ML_DSA_65,
        SignatureScheme::ML_DSA_87 => &PKCS_ML_DSA_87,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &PKCS_ECDSA_P256_SHA256,
        other => {
            return Err(anyhow!(
                "no test chain for {other:?}; this is a bug, report it as SECURITY.md says"
            ));
        }
    };
    let name = scheme_of(scheme).map_or("?", |s| s.ontology_name);
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(
        DnType::CommonName,
        format!("pqc-anything client witness {name}"),
    );
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(alg)?)?;
    let key = KeyPair::generate_for(alg)?;
    let leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])?
        .signed_by(&key, &ca)?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let signing = provider.key_provider.load_private_key(der)?;
    Ok(Chain {
        scheme,
        key: Arc::new(CertifiedKey::new(
            vec![leaf.der().clone(), ca.der().clone()],
            signing,
        )),
        ca_pem: ca.pem(),
    })
}

/// Takes the first scheme in the client's list that one of its keys can make.
#[derive(Debug)]
struct Resolver {
    keys: Vec<(SignatureScheme, Arc<CertifiedKey>)>,
    /// The scheme of the last key handed out; connections are served one at a time.
    chose: Mutex<Option<SignatureScheme>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let (scheme, key) = hello
            .signature_schemes()
            .iter()
            .find_map(|s| self.keys.iter().find(|(k, _)| k == s))?;
        if let Ok(mut c) = self.chose.lock() {
            *c = Some(*scheme);
        }
        Some(key.clone())
    }
}

fn serve(listener: TcpListener, config: Arc<ServerConfig>, resolver: &Resolver, shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(c) = handshake(stream, &config, resolver, shared)
                    && let Ok(mut first) = shared.first.lock()
                {
                    first.get_or_insert(c);
                }
            }
            Err(_) => {
                shared.idle.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

/// One connection, up to the probe's step limit. `Some` only when the client's Finished arrived.
fn handshake(
    mut stream: TcpStream,
    config: &Arc<ServerConfig>,
    resolver: &Resolver,
    shared: &Shared,
) -> Option<Completed> {
    // An accepted socket may inherit the listener's non-blocking mode.
    stream.set_nonblocking(false).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .ok()?;
    if let Ok(mut c) = resolver.chose.lock() {
        *c = None;
    }
    let deadline = Instant::now() + Duration::from_millis(DEFAULT_TIMEOUT_MS);
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        if shared.stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return None;
        }
        match acceptor.read_tls(&mut stream) {
            Ok(0) => return None, // the client closed
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => return None,
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((_, mut alert)) => {
                let _ = alert.write_all(&mut stream);
                return None;
            }
        }
    };
    shared.hello.store(true, Ordering::SeqCst);
    let hello = accepted.client_hello();
    let offered: Vec<u16> = if shared.kx {
        let groups = hello.named_groups().unwrap_or_default();
        groups.iter().map(|g| u16::from(*g)).collect()
    } else {
        let schemes = hello.signature_schemes();
        schemes.iter().map(|s| u16::from(*s)).collect()
    };
    let pqc = if shared.kx {
        &shared.pqc.0
    } else {
        &shared.pqc.1
    };
    if !only_pqc(&offered, pqc) {
        shared.classical.store(true, Ordering::SeqCst);
    }
    let mut conn = match accepted.into_connection(config.clone()) {
        Ok(conn) => conn,
        Err((_, mut alert)) => {
            let _ = alert.write_all(&mut stream);
            return None;
        }
    };
    // A server leaves the handshake only after it has checked the client's Finished.
    while conn.is_handshaking() {
        if shared.stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return None;
        }
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) if conn.is_handshaking() => return None, // the client closed
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return None,
        }
    }
    let name = conn.negotiated_key_exchange_group()?.name();
    let group = groups()
        .into_iter()
        .find(|g| g.kx.name() == name)
        .map_or_else(|| format!("{name:?}"), |g| g.ontology_name.to_string());
    let scheme = (*resolver.chose.lock().ok()?)?;
    let scheme =
        scheme_of(scheme).map_or_else(|| format!("{scheme:?}"), |s| s.ontology_name.to_string());
    Some(Completed { group, scheme })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use std::io::Write;

    fn server() -> TestServer {
        let mut control = Control::defaults();
        control.min_category = 3;
        start(Dimension::KeyExchange, Mode::ClientOrder, &control, 3).unwrap()
    }

    #[test]
    fn a_silent_tcp_connection_is_no_client_hello() {
        let s = server();
        drop(TcpStream::connect(s.addr).unwrap());
        assert_eq!(s.first_completed(), None);
        assert!(!s.saw_hello());
    }

    #[test]
    fn bytes_that_are_not_a_client_hello_are_no_client_hello() {
        let s = server();
        let mut t = TcpStream::connect(s.addr).unwrap();
        t.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        drop(t);
        assert_eq!(s.first_completed(), None);
        assert!(!s.saw_hello());
    }

    #[test]
    fn a_client_hello_is_seen_even_when_the_client_refuses_the_chain() {
        let s = server();
        let config =
            rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        let name = "127.0.0.1".try_into().unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut sock = TcpStream::connect(s.addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(conn.complete_io(&mut sock).is_err());
        drop(sock);
        assert_eq!(s.first_completed(), None);
        assert!(s.saw_hello());
    }

    #[test]
    fn a_truncated_client_hello_is_no_client_hello() {
        let s = server();
        let config =
            rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        let name = "127.0.0.1".try_into().unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut hello = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        let mut t = TcpStream::connect(s.addr).unwrap();
        t.write_all(&hello[..hello.len() / 2]).unwrap();
        drop(t);
        assert_eq!(s.first_completed(), None);
        assert!(!s.saw_hello());
    }

    #[test]
    fn an_offer_is_pqc_only_when_every_value_counts_as_pqc() {
        let control = Control::defaults();
        let (groups, schemes) = pqc_kinds(&control, 1);
        let g = |n: NamedGroup| u16::from(n);
        let s = |n: SignatureScheme| u16::from(n);
        // Key exchange: a classical group the server does not serve still counts as classical.
        assert!(only_pqc(&[g(NamedGroup::X25519MLKEM768)], &groups));
        for other in [
            NamedGroup::secp521r1,
            NamedGroup::X448,
            NamedGroup::FFDHE2048,
            NamedGroup::X25519,
        ] {
            assert!(
                !only_pqc(&[g(NamedGroup::X25519MLKEM768), g(other)], &groups),
                "{other:?}"
            );
        }
        // Signature, the same rule.
        assert!(only_pqc(&[s(SignatureScheme::ML_DSA_44)], &schemes));
        for other in [
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
        ] {
            assert!(
                !only_pqc(&[s(SignatureScheme::ML_DSA_44), s(other)], &schemes),
                "{other:?}"
            );
        }
        // GREASE is ignored; an unknown value counts as classical; nothing offered is no refusal.
        assert!(only_pqc(
            &[0x0a0a, g(NamedGroup::X25519MLKEM768), 0xfafa],
            &groups
        ));
        assert!(only_pqc(&[0x2a2a, s(SignatureScheme::ML_DSA_44)], &schemes));
        assert!(!only_pqc(&[g(NamedGroup::X25519MLKEM768), 0x1234], &groups));
        assert!(!only_pqc(&[], &groups));
        assert!(!only_pqc(&[0x0a0a], &groups));
        // The category counts: ML-DSA-44 is not PQC at category 3.
        let (_, schemes3) = pqc_kinds(&control, 3);
        assert!(!only_pqc(&[s(SignatureScheme::ML_DSA_44)], &schemes3));
    }
}
