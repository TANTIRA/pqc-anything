//! A TLS peer for the gate tests. Built by `cargo test`, never shipped.
//!
//! `tls_peer serve --listen <addr> --cert <pem> --key <pem> --groups <a,b> [--client-order]`
//! serves TLS 1.3 until killed. It picks the first of its own groups that the client names,
//! unless `--client-order` is given, and then it takes the client's first group.
//!
//! `tls_peer connect [--groups <a,b>] [--schemes <a,b>]` reads `PQC_ANYTHING_WITNESS_ADDRESS`
//! (host:port) and `PQC_ANYTHING_WITNESS_CA` (a path to a PEM file), completes one handshake
//! and exits 0. It refuses a chain with a signature scheme that is not in `--schemes`, and every
//! chain with `--reject-chains` (it still offers its groups and schemes, then aborts after the
//! ServerHello).
//!
//! Group and scheme names are the spellings of `probe::offer`: the TLS name or the ontology name.

use clap::{Parser, Subcommand};
use pqc_anything::probe::offer::{Group, Scheme, groups, schemes};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::Acceptor;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, ProtocolVersion, RootCertStore,
    ServerConfig, SignatureScheme, StreamOwned,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Serve {
        #[arg(long)]
        listen: String,
        #[arg(long)]
        cert: String,
        #[arg(long)]
        key: String,
        #[arg(long, value_delimiter = ',')]
        groups: Vec<String>,
        #[arg(long)]
        client_order: bool,
    },
    Connect {
        #[arg(long, value_delimiter = ',')]
        groups: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        schemes: Vec<String>,
        #[arg(long)]
        reject_chains: bool,
    },
}

fn main() {
    let result = match Cli::parse().cmd {
        Cmd::Serve {
            listen,
            cert,
            key,
            groups,
            client_order,
        } => serve(&listen, &cert, &key, &groups, client_order),
        Cmd::Connect {
            groups,
            schemes,
            reject_chains,
        } => connect(&groups, &schemes, reject_chains),
    };
    if let Err(e) = result {
        eprintln!("tls_peer: {e}");
        std::process::exit(1);
    }
}

fn pick_groups(names: &[String]) -> Result<Vec<Group>, String> {
    let all = groups();
    if names.is_empty() {
        return Ok(all);
    }
    names
        .iter()
        .map(|n| {
            all.iter()
                .find(|g| g.tls_name == n || g.ontology_name == n)
                .cloned()
                .ok_or(format!("unknown group {n}"))
        })
        .collect()
}

fn pick_schemes(names: &[String]) -> Result<Vec<Scheme>, String> {
    let all = schemes();
    if names.is_empty() {
        return Ok(all);
    }
    let mut picked = Vec::new();
    for n in names {
        let before = picked.len();
        picked.extend(
            all.iter()
                .filter(|s| s.tls_name == n || s.ontology_name == n)
                .cloned(),
        );
        if picked.len() == before {
            return Err(format!("unknown scheme {n}"));
        }
    }
    Ok(picked)
}

fn provider(kx_groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    })
}

fn serve(
    listen: &str,
    cert: &str,
    key: &str,
    names: &[String],
    client_order: bool,
) -> Result<(), String> {
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{cert}: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{cert}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e}"))?;
    let own: Vec<&'static dyn SupportedKxGroup> =
        pick_groups(names)?.iter().map(|g| g.kx).collect();
    let config = |kx: Vec<&'static dyn SupportedKxGroup>| -> Result<Arc<ServerConfig>, String> {
        let mut c = ServerConfig::builder_with_provider(provider(kx))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key.clone_key())
            .map_err(|e| e.to_string())?;
        c.ignore_client_order = true;
        Ok(Arc::new(c))
    };
    // A stock rustls server takes the first group in the client's list. To follow the server's
    // own order, read the ClientHello and finish with a config that holds only the chosen group.
    let per_group: Arc<Vec<_>> = Arc::new(if client_order {
        Vec::new()
    } else {
        own.iter()
            .map(|g| Ok((*g, config(vec![*g])?)))
            .collect::<Result<_, String>>()?
    });
    let fallback = config(own)?;

    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    println!("listening {}", listener.local_addr().unwrap());
    std::io::stdout().flush().unwrap();
    for stream in listener.incoming().flatten() {
        let (per_group, fallback) = (per_group.clone(), fallback.clone());
        thread::spawn(move || serve_tls(stream, &per_group, fallback));
    }
    Ok(())
}

fn serve_tls(
    mut stream: TcpStream,
    per_group: &[(&'static dyn SupportedKxGroup, Arc<ServerConfig>)],
    fallback: Arc<ServerConfig>,
) {
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        match acceptor.read_tls(&mut stream) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((_, mut alert)) => {
                let _ = alert.write_all(&mut stream);
                return;
            }
        }
    };
    let named = accepted.client_hello().named_groups().unwrap_or_default();
    let config = per_group
        .iter()
        .find(|(g, _)| g.usable_for_version(ProtocolVersion::TLSv1_3) && named.contains(&g.name()))
        .map_or(fallback, |(_, c)| c.clone());
    let conn = match accepted.into_connection(config) {
        Ok(conn) => conn,
        Err((_, mut alert)) => {
            let _ = alert.write_all(&mut stream);
            return;
        }
    };
    let mut tls = StreamOwned::new(conn, stream);
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = tls.read(&mut buf) {
        if tls.write_all(&buf[..n]).is_err() {
            return;
        }
    }
}

/// The platform verifier, plus a check that every certificate in the chain was signed with an
/// allowed scheme. The handshake signature is limited to the allowed schemes too.
#[derive(Debug)]
struct SchemeVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// TLS names of the allowed schemes.
    allowed: Vec<&'static str>,
    reject: bool,
}

/// The TLS names of the schemes a certificate signature algorithm OID can stand for.
fn oid_schemes(oid: &str) -> &'static [&'static str] {
    match oid {
        "1.2.840.10045.4.3.2" => &["ecdsa_secp256r1_sha256"],
        "1.2.840.10045.4.3.3" => &["ecdsa_secp384r1_sha384"],
        "1.2.840.10045.4.3.4" => &["ecdsa_secp521r1_sha512"],
        "1.3.101.112" => &["ed25519"],
        "2.16.840.1.101.3.4.3.17" => &["mldsa44"],
        "2.16.840.1.101.3.4.3.18" => &["mldsa65"],
        "2.16.840.1.101.3.4.3.19" => &["mldsa87"],
        "1.2.840.113549.1.1.10" => &[
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha512",
        ],
        "1.2.840.113549.1.1.11" => &["rsa_pkcs1_sha256"],
        "1.2.840.113549.1.1.12" => &["rsa_pkcs1_sha384"],
        "1.2.840.113549.1.1.13" => &["rsa_pkcs1_sha512"],
        _ => &[],
    }
}

impl ServerCertVerifier for SchemeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.reject {
            return Err(Error::General("every chain is rejected".to_string()));
        }
        for der in std::iter::once(end_entity).chain(intermediates) {
            let (_, cert) = x509_parser::parse_x509_certificate(der)
                .map_err(|e| Error::General(format!("unreadable certificate: {e}")))?;
            let oid = cert.signature_algorithm.algorithm.to_id_string();
            if !oid_schemes(&oid).iter().any(|s| self.allowed.contains(s)) {
                return Err(Error::General(format!(
                    "certificate signature algorithm {oid} is not allowed"
                )));
            }
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    /// In the order of `--schemes`, so the client's preference is the one given.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let supported = self.inner.supported_verify_schemes();
        self.allowed
            .iter()
            .filter_map(|n| schemes().into_iter().find(|a| a.tls_name == *n))
            .map(|a| a.scheme)
            .filter(|s| supported.contains(s))
            .collect()
    }
}

fn connect(group_names: &[String], scheme_names: &[String], reject: bool) -> Result<(), String> {
    let var = |n: &str| std::env::var(n).map_err(|_| format!("{n} is not set"));
    let address = var("PQC_ANYTHING_WITNESS_ADDRESS")?;
    let ca = var("PQC_ANYTHING_WITNESS_CA")?;
    let kx: Vec<&'static dyn SupportedKxGroup> =
        pick_groups(group_names)?.iter().map(|g| g.kx).collect();
    let allowed = pick_schemes(scheme_names)?
        .iter()
        .map(|s| s.tls_name)
        .collect();
    let provider = provider(kx);
    let mut roots = RootCertStore::empty();
    for der in CertificateDer::pem_file_iter(&ca).map_err(|e| format!("{ca}: {e}"))? {
        roots
            .add(der.map_err(|e| format!("{ca}: {e}"))?)
            .map_err(|e| e.to_string())?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SchemeVerifier {
            inner,
            allowed,
            reject,
        }))
        .with_no_client_auth();
    let host = address
        .rsplit_once(':')
        .map_or(address.as_str(), |(h, _)| h)
        .trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut sock = TcpStream::connect(&address).map_err(|e| format!("{address}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    conn.complete_io(&mut sock)
        .map_err(|e| format!("handshake failed: {e}"))?;
    Ok(())
}
