//! Test support for `pcap`: real rustls handshakes in memory and capture-file writers.
//! No sockets and no key on disk.
#![allow(dead_code)]

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs, aws_lc_rs::kx_group};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::net::SocketAddrV4;
use std::sync::Arc;

/// A P-256 CA and a leaf for `example.test`, both in memory.
fn ecdsa_pki() -> (Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "PQC Anything pcap test CA");
    let ca = CertifiedIssuer::self_signed(
        ca_params,
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
    )
    .unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["example.test".to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    (
        vec![leaf.der().clone(), ca.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    )
}

fn configs(
    client_groups: &[&'static dyn SupportedKxGroup],
    server_groups: &[&'static dyn SupportedKxGroup],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (ClientConfig, ServerConfig) {
    let (chain, key) = ecdsa_pki();
    let mut roots = RootCertStore::empty();
    roots.add(chain.last().unwrap().clone()).unwrap();
    let provider = |kx_groups: &[&'static dyn SupportedKxGroup]| {
        Arc::new(CryptoProvider {
            kx_groups: kx_groups.to_vec(),
            ..aws_lc_rs::default_provider()
        })
    };
    let client = ClientConfig::builder_with_provider(provider(client_groups))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider(server_groups))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key.into())
        .unwrap();
    (client, server)
}

/// TLS 1.3 only, ECDSA P-256 certificate, these key-exchange groups in preference order.
pub fn tls13_config(
    client_groups: &[&'static dyn SupportedKxGroup],
    server_groups: &[&'static dyn SupportedKxGroup],
) -> (ClientConfig, ServerConfig) {
    configs(client_groups, server_groups, &[&rustls::version::TLS13])
}

/// TLS 1.2 only: ECDHE with secp256r1 and an ECDSA P-256 certificate.
pub fn tls12_ecdhe_p256_config() -> (ClientConfig, ServerConfig) {
    configs(
        &[kx_group::SECP256R1],
        &[kx_group::SECP256R1],
        &[&rustls::version::TLS12],
    )
}

/// Runs a real rustls handshake in memory and returns what the client sent and what the
/// server sent, in that order.
pub fn handshake(client: ClientConfig, server: ServerConfig, sni: &str) -> (Vec<u8>, Vec<u8>) {
    let name = ServerName::try_from(sni.to_string()).unwrap();
    let mut c = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    let (mut c_all, mut s_all) = (Vec::new(), Vec::new());
    for _ in 0..64 {
        if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
            return (c_all, s_all);
        }
        let mut c_out = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut c_out).unwrap();
        }
        let mut cur = &c_out[..];
        while !cur.is_empty() {
            s.read_tls(&mut cur).unwrap();
            s.process_new_packets().unwrap();
        }
        let mut s_out = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut s_out).unwrap();
        }
        let mut cur = &s_out[..];
        while !cur.is_empty() {
            c.read_tls(&mut cur).unwrap();
            c.process_new_packets().unwrap();
        }
        c_all.extend(c_out);
        s_all.extend(s_out);
    }
    panic!("in-memory TLS handshake did not finish in 64 rounds");
}

/// One TCP connection: its two byte streams and the segment size.
pub struct Conn {
    pub client: SocketAddrV4,
    pub server: SocketAddrV4,
    pub to_server: Vec<u8>,
    pub to_client: Vec<u8>,
    pub mss: usize,
}

const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const ACK: u8 = 0x10;

fn frame(
    from: SocketAddrV4,
    to: SocketAddrV4,
    (seq, ack, flags): (u32, u32, u8),
    id: u16,
    data: &[u8],
    macs: ([u8; 6], [u8; 6]),
) -> Vec<u8> {
    let total = 20 + 20 + data.len();
    let mut f = Vec::with_capacity(14 + total);
    f.extend(macs.1); // destination
    f.extend(macs.0); // source
    f.extend([0x08, 0x00]);
    let ip_start = f.len();
    f.extend([0x45, 0]);
    f.extend((total as u16).to_be_bytes());
    f.extend(id.to_be_bytes());
    f.extend([0x40, 0, 64, 6, 0, 0]); // DF, TTL, TCP, checksum placeholder
    f.extend(from.ip().octets());
    f.extend(to.ip().octets());
    let sum = f[ip_start..]
        .chunks(2)
        .fold(0u32, |a, w| a + u16::from_be_bytes([w[0], w[1]]) as u32);
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    f[ip_start + 10..ip_start + 12].copy_from_slice(&sum.to_be_bytes());
    f.extend(from.port().to_be_bytes());
    f.extend(to.port().to_be_bytes());
    f.extend(seq.to_be_bytes());
    f.extend(ack.to_be_bytes());
    f.extend([0x50, flags]);
    f.extend(65535u16.to_be_bytes());
    f.extend([0, 0, 0, 0]); // TCP checksum 0 (tcpdump accepts it), urgent pointer
    f.extend(data);
    f
}

/// Ethernet II + IPv4 + TCP frames for each connection: SYN, SYN-ACK, ACK, the whole client
/// stream, the whole server stream (in `mss`-sized segments), then FIN from both sides.
/// Connections are interleaved one packet at a time. Sequence numbers are fixed per connection.
pub fn packets(conns: &[Conn]) -> Vec<Vec<u8>> {
    const C_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    const S_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
    let per_conn: Vec<Vec<Vec<u8>>> = conns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            assert!(c.mss > 0, "mss must be positive");
            let (mut cs, mut ss) = (1000 + 0x1_0000 * i as u32, 5000 + 0x1_0000 * i as u32);
            let mut id = 1u16;
            let mut out = Vec::new();
            let mut send = |from_client: bool, seq: &mut u32, ack: u32, flags: u8, data: &[u8]| {
                let (f, t, macs) = if from_client {
                    (c.client, c.server, (C_MAC, S_MAC))
                } else {
                    (c.server, c.client, (S_MAC, C_MAC))
                };
                out.push(frame(f, t, (*seq, ack, flags), id, data, macs));
                id += 1;
                *seq = seq.wrapping_add(data.len() as u32 + (flags & (SYN | FIN) != 0) as u32);
            };
            send(true, &mut cs, 0, SYN, &[]);
            send(false, &mut ss, cs, SYN | ACK, &[]);
            send(true, &mut cs, ss, ACK, &[]);
            for seg in c.to_server.chunks(c.mss) {
                send(true, &mut cs, ss, ACK, seg);
            }
            for seg in c.to_client.chunks(c.mss) {
                send(false, &mut ss, cs, ACK, seg);
            }
            send(true, &mut cs, ss, FIN | ACK, &[]);
            send(false, &mut ss, cs, FIN | ACK, &[]);
            out
        })
        .collect();
    let longest = per_conn.iter().map(Vec::len).max().unwrap_or(0);
    (0..longest)
        .flat_map(|n| per_conn.iter().filter_map(move |p| p.get(n).cloned()))
        .collect()
}

/// Packet `i` is at 1 ms steps from a fixed start.
fn stamp(i: usize) -> (u32, u32) {
    (1_700_000_000 + (i / 1000) as u32, (i % 1000) as u32 * 1000)
}

/// Classic pcap, little-endian, microsecond timestamps, version 2.4, snaplen 262144.
pub fn write_pcap(frames: &[Vec<u8>], link: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2_c3d4u32.to_le_bytes());
    out.extend(2u16.to_le_bytes());
    out.extend(4u16.to_le_bytes());
    out.extend([0u8; 8]); // thiszone, sigfigs
    out.extend(262_144u32.to_le_bytes());
    out.extend(link.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        let (sec, usec) = stamp(i);
        out.extend(sec.to_le_bytes());
        out.extend(usec.to_le_bytes());
        out.extend((f.len() as u32).to_le_bytes());
        out.extend((f.len() as u32).to_le_bytes());
        out.extend(f);
    }
    out
}

/// pcapng, little-endian: one Section Header, one Interface Description, one Enhanced Packet
/// per frame (microsecond timestamps).
pub fn write_pcapng(frames: &[Vec<u8>], link: u16) -> Vec<u8> {
    fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
        let len = (12 + body.len().next_multiple_of(4)) as u32;
        out.extend(kind.to_le_bytes());
        out.extend(len.to_le_bytes());
        out.extend(body);
        out.resize(out.len() + body.len().next_multiple_of(4) - body.len(), 0);
        out.extend(len.to_le_bytes());
    }
    let mut out = Vec::new();
    let mut shb = Vec::new();
    shb.extend(0x1a2b_3c4du32.to_le_bytes());
    shb.extend([1, 0, 0, 0]); // version 1.0
    shb.extend((-1i64).to_le_bytes()); // section length unknown
    block(&mut out, 0x0a0d_0d0a, &shb);
    let mut idb = Vec::new();
    idb.extend(link.to_le_bytes());
    idb.extend([0, 0]);
    idb.extend(262_144u32.to_le_bytes());
    block(&mut out, 1, &idb);
    for (i, f) in frames.iter().enumerate() {
        let (sec, usec) = stamp(i);
        let micros = sec as u64 * 1_000_000 + usec as u64;
        let mut epb = Vec::new();
        epb.extend(0u32.to_le_bytes()); // interface 0
        epb.extend(((micros >> 32) as u32).to_le_bytes());
        epb.extend((micros as u32).to_le_bytes());
        epb.extend((f.len() as u32).to_le_bytes());
        epb.extend((f.len() as u32).to_le_bytes());
        epb.extend(f);
        block(&mut out, 6, &epb);
    }
    out
}

// Hand-built messages.
pub fn v8(b: &[u8]) -> Vec<u8> {
    [&[b.len() as u8][..], b].concat()
}
pub fn v16(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}
pub fn v24(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[1..], b].concat()
}
pub fn rec(t: u8, body: &[u8]) -> Vec<u8> {
    [&[t, 3, 3][..], &v16(body)].concat()
}
pub fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    [&[t][..], &v24(body)].concat()
}
pub fn client_hello(sni: &str, groups: &[u16]) -> Vec<u8> {
    let groups: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
    let sni_ext = [
        &[0, 0][..],
        &v16(&v16(&[&[0][..], &v16(sni.as_bytes())].concat())),
    ]
    .concat();
    let groups_ext = [&[0, 0x0a][..], &v16(&v16(&groups))].concat();
    let body = [
        &[3, 3][..],
        &[1; 32],
        &v8(&[]),
        &v16(&[0x00, 0x9e, 0xc0, 0x2b]),
        &[1, 0],
        &v16(&[sni_ext, groups_ext].concat()),
    ]
    .concat();
    hs(1, &body)
}
pub fn server_hello_12(suite: u16, session_id: &[u8]) -> Vec<u8> {
    let body = [
        &[3, 3][..],
        &[7; 32],
        &v8(session_id),
        &suite.to_be_bytes(),
        &[0],
        &v16(&[]),
    ]
    .concat();
    hs(2, &body)
}
pub fn dhe_messages() -> Vec<Vec<u8>> {
    let ske = [
        &v16(&[0xff; 256])[..],
        &v16(&[2]),
        &v16(&[0x55; 256]),
        &[0x04, 0x01], // rsa_pkcs1_sha256
        &v16(&[0x99; 256]),
    ]
    .concat();
    vec![
        server_hello_12(0x009e, &[]), // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
        hs(11, &v24(&v24(&[0x30; 100]))),
        hs(12, &ske),
        hs(14, &[]),
    ]
}
