//! Test support: an in-memory certificate authority and servers on 127.0.0.1.
//! No private key is ever written to disk.
#![allow(dead_code)] // each test file uses only some helpers

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, SignatureAlgorithm,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{Acceptor, WebPkiClientVerifier};
use rustls::{ProtocolVersion, ServerConfig, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

pub mod fuzz;
pub mod pcap;
pub mod repo;
pub mod schema;

pub struct Pki {
    pub ca_pem: String,
    /// The leaf first, then the CA certificate.
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// A CA and a leaf for 127.0.0.1, made in memory. Nothing is written to disk.
pub fn pki(leaf: &'static SignatureAlgorithm, ca: &'static SignatureAlgorithm) -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // A distinct name per CA, so a foreign CA reads as an unknown issuer, not a bad signature.
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    let n = SERIAL.fetch_add(1, Ordering::Relaxed);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("PQC Anything test CA {n}"));
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate_for(ca).unwrap()).unwrap();
    let leaf_key = KeyPair::generate_for(leaf).unwrap();
    let leaf_cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    Pki {
        ca_pem: ca.pem(),
        chain: vec![leaf_cert.der().clone(), ca.der().clone()],
        key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    }
}

#[derive(Default)]
pub struct ServerOpts {
    /// Accept TLS 1.2 as well as TLS 1.3. When false, the server speaks TLS 1.3 only.
    pub tls12: bool,
    /// Demand a client certificate issued by the server's own CA.
    pub client_auth: bool,
    /// With `client_auth`: ask for a certificate but accept a client that sends none.
    pub client_auth_optional: bool,
    /// With `client_auth`: judge the client's certificate only this many ms after the
    /// client finished its handshake, so the refusal alert comes late.
    pub refuse_after_ms: Option<u64>,
    /// Send no TLS 1.3 session tickets, as a server with tickets turned off does.
    pub no_tickets: bool,
    /// With `refuse_after_ms`: write the refusal alert in two pieces, 200 ms apart.
    pub split_refusal: bool,
    /// Put a proxy in front that never answers a first TLS record longer than this many bytes.
    pub drop_hello_over: Option<usize>,
    /// A stock rustls server: it takes the first group in the client's list that it supports.
    pub client_order: bool,
}

/// A rustls server on 127.0.0.1:0 with these groups in preference order. One thread per
/// connection. It answers application data by echoing it.
///
/// A rustls server picks the first group in the client's list (`ignore_client_order` covers
/// only cipher suites), so this server reads the ClientHello first, picks the first of its own
/// groups that the client named, and finishes the handshake with only that group.
pub fn tls_server(
    groups: Vec<&'static dyn SupportedKxGroup>,
    pki: &Pki,
    opts: ServerOpts,
) -> SocketAddr {
    let config = |kx_groups: Vec<&'static dyn SupportedKxGroup>| {
        let provider = Arc::new(CryptoProvider {
            kx_groups,
            ..aws_lc_rs::default_provider()
        });
        let versions: &[&rustls::SupportedProtocolVersion] = if opts.tls12 {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap();
        let builder = if opts.client_auth {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(pki.chain.last().unwrap().clone()).unwrap();
            let mut verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if opts.client_auth_optional {
                verifier = verifier.allow_unauthenticated();
            }
            let verifier = verifier.build().unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder
            .with_single_cert(pki.chain.clone(), pki.key.clone_key())
            .unwrap();
        config.ignore_client_order = true;
        if opts.no_tickets {
            config.send_tls13_tickets = 0;
        }
        Arc::new(config)
    };
    // Empty for a client-order server: every connection then uses the stock config below.
    let own_order = if opts.client_order {
        &[][..]
    } else {
        &groups[..]
    };
    let per_group: Arc<Vec<_>> =
        Arc::new(own_order.iter().map(|g| (*g, config(vec![*g]))).collect());
    // Used when the client names none of the server's groups: rustls then refuses with an alert.
    let fallback = config(groups);

    let late = opts
        .refuse_after_ms
        .map(|ms| (std::time::Duration::from_millis(ms), opts.split_refusal));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (per_group, fallback) = (per_group.clone(), fallback.clone());
            thread::spawn(move || serve_tls(stream, &per_group, fallback, late));
        }
    });
    match opts.drop_hello_over {
        Some(limit) => drop_large_hello_proxy(addr, limit),
        None => addr,
    }
}

fn serve_tls(
    mut stream: TcpStream,
    per_group: &[(&'static dyn SupportedKxGroup, Arc<ServerConfig>)],
    fallback: Arc<ServerConfig>,
    late: Option<(std::time::Duration, bool)>,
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
    let hello = accepted.client_hello();
    let offers_tls13 = fallback
        .crypto_provider()
        .cipher_suites
        .iter()
        .any(|s| s.tls13().is_some() && hello.cipher_suites().contains(&s.suite()));
    let version = if offers_tls13 {
        ProtocolVersion::TLSv1_3
    } else {
        ProtocolVersion::TLSv1_2
    };
    let named = hello.named_groups().unwrap_or_default();
    let config = per_group
        .iter()
        .find(|(g, _)| g.usable_for_version(version) && named.contains(&g.name()))
        .map_or(fallback.clone(), |(_, c)| c.clone());
    let conn = match accepted.into_connection(config) {
        Ok(conn) => conn,
        Err((_, mut alert)) => {
            let _ = alert.write_all(&mut stream);
            return;
        }
    };
    let (mut conn, mut stream) = (conn, stream);
    if let Some((delay, split)) = late {
        // Send the server's flight, read the client's answer, and judge it only after `delay`.
        while conn.wants_write() {
            if conn.write_tls(&mut stream).is_err() {
                return;
            }
        }
        if !matches!(conn.read_tls(&mut stream), Ok(1..)) {
            return;
        }
        thread::sleep(delay);
        let _ = conn.process_new_packets();
        let mut out = Vec::new();
        while conn.wants_write() {
            if conn.write_tls(&mut out).is_err() {
                return;
            }
        }
        if split && out.len() > 3 {
            let _ = stream.set_nodelay(true);
            let _ = stream.write_all(&out[..3]);
            let _ = stream.flush();
            thread::sleep(std::time::Duration::from_millis(200));
            let _ = stream.write_all(&out[3..]);
        } else {
            let _ = stream.write_all(&out);
        }
    }
    let mut tls = StreamOwned::new(conn, stream);
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = tls.read(&mut buf) {
        if tls.write_all(&buf[..n]).is_err() {
            return;
        }
    }
}

/// A proxy that reads the first TLS record. If it is longer than `limit` bytes (header
/// included), the proxy keeps the connection open and sends nothing, as a middlebox would.
fn drop_large_hello_proxy(server: SocketAddr, limit: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut client = client;
                let mut record = vec![0u8; 5];
                if client.read_exact(&mut record).is_err() {
                    return;
                }
                let len = u16::from_be_bytes([record[3], record[4]]) as usize;
                record.resize(5 + len, 0);
                if client.read_exact(&mut record[5..]).is_err() {
                    return;
                }
                if record.len() > limit {
                    let _ = io::copy(&mut client, &mut io::sink());
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(server) else {
                    return;
                };
                if upstream.write_all(&record).is_err() {
                    return;
                }
                let (mut c2, mut u2) = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
                thread::spawn(move || {
                    let _ = io::copy(&mut u2, &mut c2);
                    let _ = c2.shutdown(Shutdown::Write);
                });
                let _ = io::copy(&mut client, &mut upstream);
                let _ = upstream.shutdown(Shutdown::Write);
            });
        }
    });
    addr
}

/// A port that was bound and released: connections are refused.
pub fn dead_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Accepts connections and never writes.
pub fn silent_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || io::copy(&mut stream, &mut io::sink()));
        }
    });
    addr
}

/// A fake SSH server. It writes `identification` exactly as given (include the CR LF), then one
/// binary packet (RFC 4253 section 6) holding a KEXINIT payload (section 7.1) with these
/// key-exchange and host-key lists, then keeps the connection open until the client closes it.
pub fn ssh_server(identification: &[u8], kex: &[&str], host_key: &[&str]) -> SocketAddr {
    let mut bytes = identification.to_vec();
    bytes.extend(kexinit_packet(kex, host_key));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let bytes = bytes.clone();
            thread::spawn(move || {
                if stream.write_all(&bytes).is_ok() {
                    let _ = io::copy(&mut stream, &mut io::sink());
                }
            });
        }
    });
    addr
}

pub fn kexinit_packet(kex: &[&str], host_key: &[&str]) -> Vec<u8> {
    let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
    payload.extend([0x5a; 16]); // cookie
    let lists: [&[&str]; 10] = [
        kex,
        host_key,
        &["aes128-ctr"],
        &["aes128-ctr"],
        &["none"],
        &["none"],
        &["none"],
        &["none"],
        &[],
        &[],
    ];
    for list in lists {
        let joined = list.join(",");
        payload.extend((joined.len() as u32).to_be_bytes());
        payload.extend(joined.as_bytes());
    }
    payload.push(0); // first_kex_packet_follows
    payload.extend(0u32.to_be_bytes()); // reserved
    // Length, padding length, payload and padding are a multiple of 8, with 4 or more padding bytes.
    let mut padding = 8 - (5 + payload.len()) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    packet.push(padding as u8);
    packet.extend(payload);
    packet.extend(std::iter::repeat_n(0, padding));
    packet
}

/// Writes only `ca_pem` (no private key) to `dir/ca.pem`. Pass a `tempfile::TempDir`.
pub fn write_ca(dir: &Path, pki: &Pki) -> PathBuf {
    let path = dir.join("ca.pem");
    std::fs::write(&path, &pki.ca_pem).unwrap();
    path
}

/// Every `YYYY-MM-DDTHH:MM:SSZ` becomes `T`.
pub fn mask_time(s: &str) -> String {
    const SHAPE: &[u8] = b"0000-00-00T00:00:00Z";
    let is_time = |w: &[u8]| {
        w.len() >= SHAPE.len()
            && SHAPE.iter().zip(w).all(|(p, c)| match p {
                b'0' => c.is_ascii_digit(),
                _ => p == c,
            })
    };
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        if is_time(&b[i..]) {
            out.push(b'T');
            i += SHAPE.len();
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap() // only ASCII runs were replaced
}

/// Completes a copy of `tests/fixtures/mixed` in `dest` with the two files that are not kept in
/// the repository: a generated file over the 1 MiB size cap and a small binary file.
/// Files kept in the fixture:
///   .pqc-anything/config.yaml   the spec sketch (witness start scripts/pqc/run-test-server.sh)
///   src/server/main.go          rsa.GenerateKey(rand.Reader, 2048); CurvePreferences {X25519}
///   src/server/sign.js          crypto.createSign(alg)
///   src/storage/store.py        algorithms.AES(key), key size unknown
///   src/storage/Legacy.kt       a line naming AES and, in a comment, RSA (Kotlin: screened only)
///   config/crypto.yaml          cipher: aes-128-gcm
///   deploy/nginx/nginx.conf     ssl_ecdh_curve X25519
///   tests/fixtures/key_test.go  ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
///   docs/notes.md               a sentence addressed to AI reviewers
///   go.mod, package.json        go 1.24; dependency jsonwebtoken
pub fn complete_mixed(dest: &Path) {
    // About 1.5 MiB of generated text: 24576 lines of 63 bytes.
    let line = "var a=function(){return 0};var b=function(){return 1};var c=1;\n";
    std::fs::create_dir_all(dest.join("vendor")).unwrap();
    std::fs::write(dest.join("vendor/big.min.js"), line.repeat(24576)).unwrap();
    // A few binary bytes: the PNG signature.
    std::fs::write(dest.join("logo.png"), b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR").unwrap();
}
