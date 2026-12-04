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
use crate::probe::offer::{Group, groups, offers, scheme_of};
use anyhow::{Context, anyhow};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, ServerConfig, SignatureScheme};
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
    /// Some whole ClientHello offered a group (or scheme) that this mode serves for the dimension
    /// under test.
    offered: AtomicBool,
    served: Served,
}

/// What the mode serves for the dimension under test.
enum Served {
    Groups(Vec<NamedGroup>),
    Schemes(Vec<SignatureScheme>),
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
        return Err(anyhow!("the client witness does not read {dim:?}"));
    }
    let no_pqc = |what: &str| anyhow!("no {what} counts as PQC at category {min_category}");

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

    let listener = TcpListener::bind("127.0.0.1:0").context("cannot bind 127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        idle: AtomicU64::new(0),
        first: Mutex::new(None),
        hello: AtomicBool::new(false),
        offered: AtomicBool::new(false),
        served: if kx {
            Served::Groups(group_list.iter().map(|g| g.kx.name()).collect())
        } else {
            Served::Schemes(offered.iter().map(|c| c.scheme).collect())
        },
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

    /// Whether some ClientHello offered what this mode serves for the dimension under test. An
    /// offer of a kind is accepting it, so such a hello without a handshake is not a refusal.
    pub fn offered_what_it_serves(&self) -> bool {
        self.shared.offered.load(Ordering::SeqCst)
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
        other => return Err(anyhow!("no test chain for {other:?}")),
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
    let offers = match &shared.served {
        Served::Groups(g) => hello
            .named_groups()
            .is_some_and(|n| n.iter().any(|n| g.contains(n))),
        Served::Schemes(s) => hello.signature_schemes().iter().any(|x| s.contains(x)),
    };
    if offers {
        shared.offered.store(true, Ordering::SeqCst);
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
}
