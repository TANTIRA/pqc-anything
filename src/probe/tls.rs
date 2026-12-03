//! One TLS handshake: connect, offer exactly what an `Offer` says, and report what happened.
//! All TLS work is done by rustls with the aws-lc-rs provider.

use super::Endpoint;
use super::offer::{Offer, scheme_of};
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
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
        let cert = cert.map_err(|e| format!("bad CA file: {e}"))?;
        store
            .add(cert)
            .map_err(|e| format!("bad CA certificate: {e}"))?;
    }
    if store.is_empty() {
        return Err("the CA file holds no certificate".to_string());
    }
    Ok(Arc::new(store))
}

pub fn handshake(
    ep: &Endpoint,
    offer: &Offer,
    roots: Arc<RootCertStore>,
    timeout: Duration,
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
    let sock = match connect(ep, deadline) {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(e.to_string()),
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
    if asked.0.load(Ordering::Relaxed) {
        if result.is_err() {
            return Outcome::ClientCertDemanded;
        }
        // In TLS 1.3 the client's handshake ends before the server judges the empty
        // certificate; its refusal comes on the first read. A timeout means it accepted.
        let mut b = [0u8; 1];
        if let Err(e) = rustls::Stream::new(&mut conn, &mut io).read(&mut b)
            && e.kind() != io::ErrorKind::TimedOut
        {
            return Outcome::ClientCertDemanded;
        }
    }
    if let Err(e) = result {
        return classify(e, io.read);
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
        .unwrap()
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

fn classify(e: io::Error, bytes_read: usize) -> Outcome {
    if let Some(err) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return match err {
            rustls::Error::InvalidCertificate(_) => Outcome::Untrusted(err.to_string()),
            rustls::Error::AlertReceived(a) => Outcome::Refused(format!("{a:?}")),
            rustls::Error::PeerIncompatible(p) => Outcome::Refused(format!("{p:?}")),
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

fn connect(ep: &Endpoint, deadline: Instant) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in (ep.host.as_str(), ep.port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, left(deadline)?) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A socket whose every read and write ends at the deadline. It counts the bytes read.
struct Timed {
    sock: TcpStream,
    deadline: Instant,
    read: usize,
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
        let ok = self.inner.verify_tls12_signature(message, cert, dss)?;
        *self.seen.lock().unwrap() = Some(dss.scheme);
        Ok(ok)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let ok = self.inner.verify_tls13_signature(message, cert, dss)?;
        *self.seen.lock().unwrap() = Some(dss.scheme);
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
    use super::roots;

    #[test]
    fn roots_default_to_the_web_roots_and_refuse_junk() {
        assert!(!roots(None).unwrap().is_empty());
        assert!(roots(Some(b"not a certificate")).is_err());
    }
}
