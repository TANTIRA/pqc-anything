mod support;

use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use support::*;

#[test]
fn support_servers_answer() {
    let ec = pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256);
    let addr = tls_server(vec![kx_group::X25519], &ec, ServerOpts::default());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ec.chain.last().unwrap().clone()).unwrap();
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let name = "127.0.0.1".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(T)).unwrap();
    conn.complete_io(&mut sock).unwrap();
    assert!(!conn.is_handshaking());
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519
    );
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"x").unwrap();
    let mut one = [0u8; 1];
    tls.read_exact(&mut one).unwrap();
    assert_eq!(&one, b"x");

    let pq = pki(&PKCS_ML_DSA_65, &PKCS_ML_DSA_65);
    assert!(pq.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));

    assert_eq!(mask_time("a 2026-12-04T10:11:12Z b"), "a T b");
}

use pqc_anything::ontology::Ontology;
use pqc_anything::probe::offer::{Offers, offers};
use pqc_anything::probe::tls::{Outcome, handshake, roots};

const CLIENT_CERT_DEMANDED: &str = "not probed: the server demands a client certificate; probe sends none, so read this endpoint another way, such as a capture";
use pqc_anything::probe::{Endpoint, Protocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn nist() -> Offers {
    let o = Ontology::embedded();
    offers(&o, o.policy("nist").unwrap(), 1)
}

fn ep(addr: SocketAddr) -> Endpoint {
    Endpoint {
        address: addr.to_string(),
        host: addr.ip().to_string(),
        port: addr.port(),
        server_name: addr.ip().to_string(),
        ca: None,
        asset: None,
        min_category: 1,
        protocol: Protocol::Tls,
    }
}

const T: Duration = Duration::from_secs(5);

/// The longest one connection to a closed port may take. Windows tries a refused loopback
/// connection again for about two seconds before it reports the refusal; still under `T`.
const REFUSED: Duration = Duration::from_millis(if cfg!(windows) { 4000 } else { 1000 });

fn run(addr: SocketAddr, trust: &Pki, offer: &pqc_anything::probe::offer::Offer) -> Outcome {
    let r = roots(Some(trust.ca_pem.as_bytes())).unwrap();
    handshake(&ep(addr), offer, r, T)
}

fn done(o: Outcome) -> pqc_anything::probe::tls::Done {
    match o {
        Outcome::Done(d) => d,
        other => panic!("expected Done, got {other:?}"),
    }
}

fn ec() -> Pki {
    pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256)
}

#[test]
fn hybrid_server_negotiates_the_hybrid_group() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let d = done(run(addr, &p, &nist().kx.unwrap()[0]));
    assert_eq!(d.group, "X25519MLKEM768");
    assert_eq!(d.version, "TLSv1.3");
}

#[test]
fn classical_server_refuses_the_pqc_offer() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519, kx_group::SECP256R1],
        &p,
        ServerOpts::default(),
    );
    let kx = nist().kx.unwrap();
    assert!(matches!(run(addr, &p, &kx[0]), Outcome::Refused(_)));
    assert_eq!(done(run(addr, &p, &kx[1])).group, "x25519");
}

#[test]
fn both_kinds_follow_the_server_preference() {
    let p = ec();
    let kx = nist().kx.unwrap();
    let addr = tls_server(
        vec![kx_group::X25519, kx_group::X25519MLKEM768],
        &p,
        ServerOpts::default(),
    );
    let d = done(run(addr, &p, &kx[2]));
    assert_eq!(d.group, "x25519");
    assert!(!d.hello_retry);
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    assert_eq!(done(run(addr, &p, &kx[2])).group, "X25519MLKEM768");
}

#[test]
fn ml_dsa_chain_gives_an_ml_dsa_scheme() {
    let p = pki(&PKCS_ML_DSA_65, &PKCS_ML_DSA_65);
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let sig = nist().sig.unwrap();
    let d = done(run(addr, &p, &sig[0]));
    assert_eq!(d.scheme.as_deref(), Some("mldsa65"));
    // The test server sends leaf and CA; both are signed with ML-DSA-65.
    assert_eq!(
        d.chain,
        ["2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18"]
    );
    assert!(matches!(run(addr, &p, &sig[1]), Outcome::Refused(_)));
}

#[test]
fn ecdsa_chain_refuses_the_pqc_signature_offer() {
    let p = ec();
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    let sig = nist().sig.unwrap();
    assert!(matches!(run(addr, &p, &sig[0]), Outcome::Refused(_)));
    let d = done(run(addr, &p, &sig[1]));
    assert_eq!(d.scheme.as_deref(), Some("ecdsa_secp256r1_sha256"));
}

#[test]
fn untrusted_chain_is_an_error() {
    let p = ec();
    let other = ec();
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    let o = run(addr, &other, &nist().kx.unwrap()[1]);
    assert!(matches!(o, Outcome::Untrusted(_)), "{o:?}");
}

#[test]
fn client_certificate_demand_is_reported() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    assert_eq!(
        run(addr, &p, &nist().kx.unwrap()[1]),
        Outcome::ClientCertDemanded
    );
}

#[test]
fn required_client_cert_is_demanded() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    let err = probe_tls(&trusted(addr, &p), &Control::defaults(), T).unwrap_err();
    assert_eq!(err, CLIENT_CERT_DEMANDED);
}

#[test]
fn late_refusal_is_still_demanded() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        refuse_after_ms: Some(300),
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    let start = Instant::now();
    let err = probe_tls(&trusted(addr, &p), &Control::defaults(), T).unwrap_err();
    assert_eq!(err, CLIENT_CERT_DEMANDED);
    assert!(start.elapsed() >= Duration::from_millis(300));
}

#[test]
fn optional_client_cert_costs_one_wait() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        client_auth_optional: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519], &p, opts);
    let timeout = Duration::from_millis(2000);
    let start = Instant::now();
    let r = probe_tls(&trusted(addr, &p), &Control::defaults(), timeout).unwrap();
    let took = start.elapsed();
    assert!(r.key_exchange.posture.is_some(), "{r:?}");
    // Before the fix: one full timeout in each of about nine handshakes.
    assert!(took < 2 * timeout, "{took:?}");
}

#[test]
fn a_server_without_tickets_costs_one_wait_not_one_per_handshake() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        client_auth_optional: true,
        no_tickets: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519], &p, opts);
    let timeout = Duration::from_millis(1000);
    let start = Instant::now();
    let r = probe_tls(&trusted(addr, &p), &Control::defaults(), timeout).unwrap();
    let took = start.elapsed();
    assert!(r.key_exchange.posture.is_some(), "{r:?}");
    // With the memory: one wait of about 1 s. Without it: one wait in each of about seven
    // handshakes.
    assert!(took < 3 * timeout, "{took:?}");
}

#[test]
fn a_refusal_alert_that_arrives_in_two_pieces_is_still_demanded() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        refuse_after_ms: Some(0),
        split_refusal: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    let err = probe_tls(&trusted(addr, &p), &Control::defaults(), T).unwrap_err();
    assert_eq!(err, CLIENT_CERT_DEMANDED);
}

#[test]
fn a_silent_server_is_no_reply() {
    let p = ec();
    let start = Instant::now();
    let r = roots(Some(p.ca_pem.as_bytes())).unwrap();
    let o = handshake(
        &ep(silent_server()),
        &nist().kx.unwrap()[1],
        r,
        Duration::from_millis(300),
    );
    assert_eq!(o, Outcome::NoReply);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_refused_connection_is_a_failure() {
    let p = ec();
    let o = run(dead_addr(), &p, &nist().kx.unwrap()[1]);
    assert!(matches!(o, Outcome::NoConnection(_)), "{o:?}");
}

#[test]
fn tls12_only_offer() {
    let p = ec();
    let t = nist().tls12_only;
    let opts = ServerOpts {
        tls12: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    assert_eq!(done(run(addr, &p, &t)).version, "TLSv1.2");
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    assert!(matches!(run(addr, &p, &t), Outcome::Refused(_)));
}

/// The group a plain rustls client offering `groups` in this order negotiates.
fn client_group(
    addr: SocketAddr,
    trust: &Pki,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> rustls::NamedGroup {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trust.chain.last().unwrap().clone()).unwrap();
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), "127.0.0.1".try_into().unwrap()).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(T)).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).unwrap();
    }
    conn.negotiated_key_exchange_group().unwrap().name()
}

#[test]
fn support_server_keeps_its_own_order_pqc_first() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let g = client_group(addr, &p, vec![kx_group::X25519, kx_group::X25519MLKEM768]);
    assert_eq!(g, rustls::NamedGroup::X25519MLKEM768);
}

#[test]
fn support_server_keeps_its_own_order_classical_first() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519, kx_group::X25519MLKEM768],
        &p,
        ServerOpts::default(),
    );
    let g = client_group(addr, &p, vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    assert_eq!(g, rustls::NamedGroup::X25519);
}

// ---- Task 6: the TLS reading of an endpoint ----

use pqc_anything::config::Control;
use pqc_anything::model::Posture;
use pqc_anything::probe::tls::{TlsReading, probe_tls};
use rustls::crypto::SupportedKxGroup;

fn trusted(addr: SocketAddr, p: &Pki) -> Endpoint {
    Endpoint {
        ca: Some(p.ca_pem.as_bytes().to_vec()),
        ..ep(addr)
    }
}

fn probe(groups: Vec<&'static dyn SupportedKxGroup>, p: &Pki, opts: ServerOpts) -> TlsReading {
    let addr = tls_server(groups, p, opts);
    probe_tls(&trusted(addr, p), &Control::defaults(), T).unwrap()
}

fn postures(r: &TlsReading) -> (Option<Posture>, Option<Posture>) {
    (r.key_exchange.posture.clone(), r.signature.posture.clone())
}

#[test]
fn the_design_servers() {
    use Posture::*;
    let p = ec();
    let d = ServerOpts::default;

    let r = probe(vec![kx_group::MLKEM768], &p, d());
    assert_eq!(postures(&r), (Some(PqRequired), Some(Classical)));

    let r = probe(vec![kx_group::X25519MLKEM768, kx_group::X25519], &p, d());
    assert_eq!(postures(&r), (Some(PqPreferred), Some(Classical)));
    assert_eq!(r.key_exchange.negotiated.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(r.key_exchange.algorithm.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(r.key_exchange.category, Some(3));
    assert_eq!(r.chain, ["ECDSA"]);

    let r = probe(vec![kx_group::X25519, kx_group::X25519MLKEM768], &p, d());
    assert_eq!(postures(&r), (Some(PqOffered), Some(Classical)));

    let r = probe(vec![kx_group::X25519, kx_group::SECP256R1], &p, d());
    assert_eq!(postures(&r), (Some(Classical), Some(Classical)));

    let r = probe(vec![kx_group::MLKEM1024], &p, d());
    assert_eq!(r.key_exchange.posture, Some(PqRequired));
    assert_eq!(r.key_exchange.category, Some(5));

    let ml = pki(&PKCS_ML_DSA_65, &PKCS_ML_DSA_65);
    let r = probe(vec![kx_group::X25519MLKEM768], &ml, d());
    assert_eq!(r.signature.posture, Some(PqRequired));
    assert_eq!(r.signature.negotiated.as_deref(), Some("mldsa65"));
    assert_eq!(r.chain, ["ML-DSA-65"]);

    let mixed = pki(&PKCS_ML_DSA_65, &PKCS_ECDSA_P256_SHA256);
    let r = probe(vec![kx_group::X25519MLKEM768], &mixed, d());
    assert_eq!(r.signature.posture, Some(Classical));
    assert_eq!(r.chain, ["ECDSA"]);
}

#[test]
fn a_server_that_follows_the_client_order_reads_pq_offered() {
    let p = ec();
    let opts = ServerOpts {
        client_order: true,
        ..Default::default()
    };
    let r = probe(vec![kx_group::X25519, kx_group::X25519MLKEM768], &p, opts);
    assert_eq!(r.key_exchange.posture, Some(Posture::PqOffered));
    assert!(
        r.key_exchange
            .notes
            .contains(&"the server follows the client's order of groups".to_string()),
        "{:?}",
        r.key_exchange.notes
    );
}

#[test]
fn offered_groups_are_listed() {
    let p = ec();
    let r = probe(vec![kx_group::X25519], &p, ServerOpts::default());
    assert_eq!(
        r.key_exchange.offered,
        [
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "MLKEM768",
            "MLKEM1024",
            "x25519",
            "secp256r1",
            "secp384r1"
        ]
    );
    assert!(
        r.notes
            .contains(&"versions below TLS 1.2 are not tested".to_string())
    );
}

#[test]
fn lowest_version() {
    let p = ec();
    let opts = ServerOpts {
        tls12: true,
        ..Default::default()
    };
    let r = probe(vec![kx_group::X25519], &p, opts);
    assert_eq!(r.lowest_version.as_deref(), Some("TLSv1.2"));
    let r = probe(vec![kx_group::X25519], &p, ServerOpts::default());
    assert_eq!(r.lowest_version.as_deref(), Some("TLSv1.3"));
}

#[test]
fn the_minimum_category_counts() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let e = Endpoint {
        min_category: 5,
        ..trusted(addr, &p)
    };
    let r = probe_tls(&e, &Control::defaults(), T).unwrap();
    assert_eq!(r.key_exchange.posture, Some(Posture::Classical));
    // The PQC-first both-kinds offer starts with a pure ML-KEM group: one key share.
    assert!(
        r.key_exchange
            .notes
            .contains(&"one key share sent: the server's choice may follow the share".to_string())
    );
}

#[test]
fn handshakes_are_listed() {
    let p = ec();
    let r = probe(
        vec![kx_group::X25519, kx_group::SECP256R1],
        &p,
        ServerOpts::default(),
    );
    // PQC only, classical only, both with PQC first, both with classical first.
    assert_eq!(
        r.key_exchange.handshakes,
        ["refused", "classical", "classical", "classical"]
    );
}

#[test]
fn untrusted_chain_is_an_error_not_a_posture() {
    let p = ec();
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    let e = trusted(addr, &ec());
    let err = probe_tls(&e, &Control::defaults(), T).unwrap_err();
    assert!(err.contains("untrusted certificate"), "{err}");
}

#[test]
fn a_dropped_large_hello_reads_classical_with_a_note() {
    let p = ec();
    let opts = ServerOpts {
        drop_hello_over: Some(1000),
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519], &p, opts);
    let r = probe_tls(
        &trusted(addr, &p),
        &Control::defaults(),
        Duration::from_millis(500),
    )
    .unwrap();
    assert_eq!(r.key_exchange.posture, Some(Posture::Classical));
    assert!(
        r.key_exchange
            .notes
            .contains(&"no reply to the larger hello".to_string()),
        "{:?}",
        r.key_exchange.notes
    );
    // The signature hellos lead with a classical group, so they pass the middlebox.
    assert_eq!(r.signature.posture, Some(Posture::Classical));
}

#[test]
fn a_dead_host_is_an_error_after_one_retry() {
    let start = Instant::now();
    let r = probe_tls(&trusted(dead_addr(), &ec()), &Control::defaults(), T);
    let err = r.unwrap_err();
    assert!(err.starts_with("cannot connect: "), "{err}");
    assert!(start.elapsed() < REFUSED * 2);
}

#[test]
fn a_silent_host_is_an_error_after_four_timeouts() {
    let t = Duration::from_millis(200);
    let start = Instant::now();
    let r = probe_tls(&trusted(silent_server(), &ec()), &Control::defaults(), t);
    assert_eq!(
        r.unwrap_err(),
        "no reply; check that the endpoint serves TLS on this port"
    );
    // Four timeouts are 800 ms; nine handshakes with retries would be 3.6 s.
    assert!(
        start.elapsed() < Duration::from_millis(2500),
        "{:?}",
        start.elapsed()
    );
}

/// A proxy that forwards the first `n` connections to `server` and is silent to the rest.
fn silent_after(server: SocketAddr, n: usize) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for (i, client) in listener.incoming().flatten().enumerate() {
            std::thread::spawn(move || {
                let mut client = client;
                if i >= n {
                    let _ = std::io::copy(&mut client, &mut std::io::sink());
                    return;
                }
                let mut up = TcpStream::connect(server).unwrap();
                let (mut c2, mut u2) = (client.try_clone().unwrap(), up.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut u2, &mut c2);
                    let _ = c2.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut client, &mut up);
                let _ = up.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    addr
}

#[test]
fn lowest_version_is_unknown_when_the_tls12_run_gets_no_reply() {
    let p = ec();
    let opts = ServerOpts {
        tls12: true,
        ..Default::default()
    };
    let server = tls_server(vec![kx_group::X25519], &p, opts);
    // Eight posture handshakes complete or are refused at once; the ninth (TLS 1.2) is silent.
    let addr = silent_after(server, 8);
    let r = probe_tls(
        &trusted(addr, &p),
        &Control::defaults(),
        Duration::from_millis(300),
    )
    .unwrap();
    assert_eq!(r.lowest_version, None);
    assert!(
        r.notes
            .contains(&"the TLS 1.2 handshake did not complete: no reply".to_string()),
        "{:?}",
        r.notes
    );
}

#[test]
fn untrusted_chain_on_a_client_auth_server_is_untrusted() {
    let p = ec();
    let other = ec();
    let opts = ServerOpts {
        client_auth: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    let o = run(addr, &other, &nist().kx.unwrap()[1]);
    assert!(matches!(o, Outcome::Untrusted(_)), "{o:?}");
}

use pqc_anything::probe::ssh::probe_ssh;

const OPENSSH_KEX: [&str; 7] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "ecdh-sha2-nistp256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
];

fn ssh_ep(addr: SocketAddr) -> Endpoint {
    Endpoint {
        protocol: Protocol::Ssh,
        ..ep(addr)
    }
}

#[test]
fn ssh_server_on_loopback_is_read() {
    let addr = ssh_server(b"SSH-2.0-OpenSSH_10.0\r\n", &OPENSSH_KEX, &["ssh-ed25519"]);
    let r = probe_ssh(&ssh_ep(addr), &Control::defaults(), T).unwrap();
    assert_eq!(r.identification, "SSH-2.0-OpenSSH_10.0");
    assert_eq!(r.posture, Posture::PqOffered);
    assert_eq!(r.kex.len(), 7);
    assert_eq!(r.host_key, ["ssh-ed25519"]);
    assert_eq!(r.pq_kex.len(), 3);
}

#[test]
fn ssh_silent_or_refused_server_is_an_error_within_one_deadline() {
    let start = Instant::now();
    let silent = probe_ssh(
        &ssh_ep(silent_server()),
        &Control::defaults(),
        Duration::from_millis(300),
    );
    assert_eq!(
        silent,
        Err(
            "no reply before the deadline; check that the endpoint serves SSH on this port"
                .to_string()
        )
    );
    assert!(start.elapsed() < Duration::from_millis(900));
    let start = Instant::now();
    assert!(probe_ssh(&ssh_ep(dead_addr()), &Control::defaults(), T).is_err());
    assert!(start.elapsed() < REFUSED);
}

// ---- Task 9: running many endpoints concurrently ----

use pqc_anything::probe::{Options, Row, run as run_all};

fn masked(mut rows: Vec<Row>) -> Vec<Row> {
    for r in &mut rows {
        r.time.clear();
    }
    rows
}

#[test]
fn rows_keep_input_order_at_any_job_count() {
    let p = ec();
    let mixes: [Vec<&'static dyn SupportedKxGroup>; 4] = [
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        vec![kx_group::X25519, kx_group::X25519MLKEM768],
        vec![kx_group::X25519, kx_group::SECP256R1],
        vec![kx_group::MLKEM768],
    ];
    let mut eps: Vec<Endpoint> = (0..10)
        .map(|i| {
            trusted(
                tls_server(mixes[i % 4].clone(), &p, ServerOpts::default()),
                &p,
            )
        })
        .collect();
    eps.insert(5, trusted(dead_addr(), &p));
    let c = Control::defaults();
    let one = masked(run_all(
        &eps,
        &c,
        &Options {
            jobs: 1,
            timeout: T,
        },
    ));
    let eight = masked(run_all(
        &eps,
        &c,
        &Options {
            jobs: 8,
            timeout: T,
        },
    ));
    assert_eq!(one, eight);
    assert_eq!(one.len(), 11);
    for (i, (row, e)) in one.iter().zip(&eps).enumerate() {
        assert_eq!(row.endpoint, e.address);
        if i == 5 {
            assert!(row.error.is_some() && row.tls.is_none(), "{row:?}");
        } else {
            assert!(row.error.is_none() && row.tls.is_some(), "{row:?}");
        }
    }
}

#[test]
fn a_silent_host_times_out_and_the_run_continues() {
    let p = ec();
    let hybrid = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let eps = [trusted(silent_server(), &p), trusted(hybrid, &p)];
    let start = Instant::now();
    let opts = Options {
        jobs: 2,
        timeout: Duration::from_millis(300),
    };
    let rows = run_all(&eps, &Control::defaults(), &opts);
    assert!(rows[0].error.is_some(), "{:?}", rows[0]);
    assert_eq!(
        rows[1].tls.as_ref().unwrap().key_exchange.posture,
        Some(Posture::PqPreferred)
    );
    // Four 300 ms timeouts on the silent host; generous slack for a slow machine.
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn ssh_rows() {
    let addr = ssh_server(b"SSH-2.0-OpenSSH_10.0\r\n", &OPENSSH_KEX, &["ssh-ed25519"]);
    let rows = run_all(
        &[ssh_ep(addr)],
        &Control::defaults(),
        &Options {
            jobs: 4,
            timeout: T,
        },
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].protocol, Protocol::Ssh);
    assert!(
        rows[0].ssh.is_some() && rows[0].tls.is_none(),
        "{:?}",
        rows[0]
    );
    assert_eq!(rows[0].time.len(), 20);
}
