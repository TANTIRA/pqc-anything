//! Reads the key exchange and signature of a TLS handshake from the two rebuilt byte streams
//! of one connection. Every length is checked against the bytes present; nothing here panics.

use crate::probe::offer::scheme_of;
use rustls::SignatureScheme;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TlsHandshake {
    pub version: Option<String>,
    pub server_name: Option<String>,
    /// Ontology names, or "0x<hex>" for an unknown code point.
    pub offered_groups: Vec<String>,
    /// The negotiated key exchange.
    pub group: Option<String>,
    /// The TLS 1.2 ServerKeyExchange signature only.
    pub signature: Option<String>,
    /// Why group or signature is None. Never empty when one of them is None.
    pub not_assessed: Vec<String>,
    /// The parser reached the point where it has what it needs.
    pub complete: bool,
}

/// IANA TLS Supported Groups code point to ontology name.
pub fn group_name(code: u16) -> String {
    match code {
        23 => "P-256",
        24 => "P-384",
        25 => "P-521",
        29 => "X25519",
        30 => "X448",
        256..=260 => "DH",
        512 => "ML-KEM-512",
        513 => "ML-KEM-768",
        514 => "ML-KEM-1024",
        4587 => "SecP256r1MLKEM768",
        4588 => "X25519MLKEM768",
        4589 => "SecP384r1MLKEM1024",
        25497 => "X25519Kyber768Draft00",
        _ => return hex(code),
    }
    .to_string()
}

/// TLS signature scheme (or TLS 1.2 hash and signature pair) to ontology name.
pub fn scheme_name(code: u16) -> String {
    if let Some(s) = scheme_of(SignatureScheme::from(code)) {
        return s.ontology_name.to_string();
    }
    let [hash, sig] = code.to_be_bytes();
    match (code, hash, sig) {
        (0x0807, ..) => "Ed25519",
        (0x0808, ..) => "Ed448",
        (0x0809..=0x080b, ..) => "RSA",
        // A TLS 1.2 HashAlgorithm (none to sha512) and SignatureAlgorithm.
        (_, 0..=6, 1) => "RSA",
        (_, 0..=6, 2) => "DSA",
        (_, 0..=6, 3) => "ECDSA",
        _ => return hex(code),
    }
    .to_string()
}

fn hex(code: u16) -> String {
    format!("0x{code:04x}")
}

const MAX_RECORD: usize = (1 << 14) + 2048;
const MAX_MESSAGE: usize = 64 * 1024;
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// `None` when `client` does not start with a ClientHello.
pub fn read_tls(client: &[u8], server: &[u8]) -> Option<TlsHandshake> {
    if client.get(..2) != Some(&[22, 3][..]) || client.get(5) != Some(&1) {
        return None;
    }
    let mut h = TlsHandshake::default();
    // Without a whole ClientHello the server's answer has nothing to be read against.
    if read_client(client, &mut h) {
        read_server(server, &mut h);
    }
    if (h.group.is_none() || h.signature.is_none()) && h.not_assessed.is_empty() {
        h.note("the handshake could not be read");
    }
    Some(h)
}

impl TlsHandshake {
    fn note(&mut self, reason: &str) {
        self.not_assessed.push(reason.to_string());
    }
}

/// A bounds-checked cursor.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn v8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n.into())
    }
    fn v16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n.into())
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

enum Item {
    Handshake(u8, Vec<u8>),
    ChangeCipherSpec,
    ApplicationData,
    Alert,
    Bad(&'static str),
}

/// The records of one direction, with handshake messages put back together across records.
/// Ends at the end of the bytes or after a `Bad` item.
fn items(stream: &[u8]) -> Vec<Item> {
    let (mut out, mut pending, mut r) = (Vec::new(), Vec::<u8>::new(), Reader(stream));
    while let (Some(t), Some(_), Some(len)) = (r.u8(), r.u16(), r.u16()) {
        let len = usize::from(len);
        if len > MAX_RECORD {
            out.push(Item::Bad("a TLS record is too long"));
            return out;
        }
        let Some(body) = r.take(len) else {
            return out;
        };
        match t {
            20 => out.push(Item::ChangeCipherSpec),
            21 => out.push(Item::Alert),
            22 => {
                pending.extend_from_slice(body);
                let mut at = 0;
                while let Some(&[kind, a, b, c]) = pending.get(at..at + 4) {
                    let n = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
                    if n > MAX_MESSAGE {
                        out.push(Item::Bad("a TLS handshake message is too long"));
                        return out;
                    }
                    let Some(msg) = pending.get(at + 4..at + 4 + n) else {
                        break;
                    };
                    out.push(Item::Handshake(kind, msg.to_vec()));
                    at += 4 + n;
                }
                pending.drain(..at);
            }
            23 => out.push(Item::ApplicationData),
            _ => {
                out.push(Item::Bad("an unknown TLS record type"));
                return out;
            }
        }
    }
    out
}

fn is_grease(g: u16) -> bool {
    let [a, b] = g.to_be_bytes();
    a == b && b & 0x0f == 0x0a
}

/// True when the ClientHello was read whole.
fn read_client(client: &[u8], h: &mut TlsHandshake) -> bool {
    let first = items(client)
        .into_iter()
        .find(|i| !matches!(i, Item::ChangeCipherSpec));
    match first {
        Some(Item::Handshake(1, body)) => {
            if client_hello(&body, h).is_some() {
                return true;
            }
            h.note("the ClientHello is malformed");
        }
        Some(Item::Bad(reason)) => h.note(reason),
        _ => h.note("the client stream ends inside the ClientHello"),
    }
    false
}

fn client_hello(body: &[u8], h: &mut TlsHandshake) -> Option<()> {
    let mut r = Reader(body);
    r.take(2 + 32)?;
    r.v8()?;
    r.v16()?;
    r.v8()?;
    if r.is_empty() {
        return Some(());
    }
    let mut ext = Reader(r.v16()?);
    while !ext.is_empty() {
        let (kind, mut data) = (ext.u16()?, Reader(ext.v16()?));
        match kind {
            0x0000 => {
                let mut names = Reader(data.v16()?);
                while !names.is_empty() {
                    let (t, name) = (names.u8()?, names.v16()?);
                    if t == 0 && h.server_name.is_none() {
                        h.server_name = Some(String::from_utf8_lossy(name).into_owned());
                    }
                }
            }
            0x000a => {
                let mut list = Reader(data.v16()?);
                while !list.is_empty() {
                    let g = list.u16()?;
                    if !is_grease(g) {
                        h.offered_groups.push(group_name(g));
                    }
                }
            }
            _ => {}
        }
    }
    Some(())
}

struct ServerHello {
    version: u16,
    suite: u16,
    key_share: Option<u16>,
    retry: bool,
}

fn server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut r = Reader(body);
    let mut version = r.u16()?;
    let retry = r.take(32)? == HRR_RANDOM;
    r.v8()?;
    let suite = r.u16()?;
    r.u8()?;
    let mut key_share = None;
    if !r.is_empty() {
        let mut ext = Reader(r.v16()?);
        while !ext.is_empty() {
            let (kind, mut data) = (ext.u16()?, Reader(ext.v16()?));
            match kind {
                0x002b => version = data.u16()?,
                0x0033 => key_share = Some(data.u16()?),
                _ => {}
            }
        }
    }
    Some(ServerHello {
        version,
        suite,
        key_share,
        retry,
    })
}

fn version_name(v: u16) -> String {
    match v {
        0x0304 => "1.3".to_string(),
        0x0303 => "1.2".to_string(),
        0x0302 => "1.1".to_string(),
        0x0301 => "1.0".to_string(),
        _ => hex(v),
    }
}

#[derive(Clone, Copy)]
enum Kx {
    Ecdhe,
    Dhe,
    Rsa,
    Unknown,
}

/// The key-exchange class of a TLS 1.2-or-lower cipher suite (IANA TLS Cipher Suites).
#[rustfmt::skip]
fn kx_class(suite: u16) -> Kx {
    match suite {
        0xc006..=0xc00a | 0xc010..=0xc014 | 0xc023 | 0xc024 | 0xc027 | 0xc028 | 0xc02b
        | 0xc02c | 0xc02f | 0xc030 | 0xc072 | 0xc073 | 0xc076 | 0xc077 | 0xc086 | 0xc087
        | 0xc08a | 0xc08b | 0xc0ac..=0xc0af | 0xcca8 | 0xcca9 => Kx::Ecdhe,
        0x0011..=0x0016 | 0x0032 | 0x0033 | 0x0038 | 0x0039 | 0x0040 | 0x0044 | 0x0045
        | 0x0067 | 0x006a | 0x006b | 0x0087 | 0x0088 | 0x009e | 0x009f | 0x00a2 | 0x00a3
        | 0x00bd | 0x00be | 0x00c3 | 0x00c4 | 0xc09e | 0xc09f | 0xc0a2 | 0xc0a3 | 0xccaa => {
            Kx::Dhe
        }
        0x0001..=0x000a | 0x002f | 0x0035 | 0x003b..=0x003d | 0x0041 | 0x0084 | 0x0096
        | 0x009c | 0x009d | 0x00ba | 0x00c0 | 0xc09c | 0xc09d | 0xc0a0 | 0xc0a1 => Kx::Rsa,
        _ => Kx::Unknown,
    }
}

fn read_server(server: &[u8], h: &mut TlsHandshake) {
    // Set by a TLS 1.2-or-lower ServerHello: the key-exchange class and whether a signature
    // scheme field exists (TLS 1.2).
    let mut kx: Option<(Kx, bool)> = None;
    let mut certificate = false;
    let mut stop = None;
    for item in items(server) {
        match item {
            Item::ChangeCipherSpec if kx.is_some() && !certificate => {
                // A resumed session has no key exchange of its own: an unknown suite's code is no group.
                h.group = None;
                h.note("resumed session");
                h.complete = true;
                return;
            }
            Item::ChangeCipherSpec if kx.is_some() => {
                stop = Some("the server changes cipher before ServerHelloDone");
                break;
            }
            Item::ChangeCipherSpec => {}
            Item::ApplicationData => {
                stop = Some("application data comes before the server handshake");
                break;
            }
            Item::Alert => {
                stop = Some("the server sent an alert");
                break;
            }
            Item::Bad(reason) => {
                stop = Some(reason);
                break;
            }
            Item::Handshake(2, body) => {
                let Some(sh) = server_hello(&body) else {
                    stop = Some("the ServerHello is malformed");
                    break;
                };
                h.version = Some(version_name(sh.version));
                if sh.retry {
                    continue; // the group that counts is in the next ServerHello
                }
                if sh.version == 0x0304 {
                    h.note("TLS 1.3 encrypts the certificate");
                    match sh.key_share {
                        Some(g) => h.group = Some(group_name(g)),
                        None => h.note("the ServerHello has no key share"),
                    }
                    h.complete = true;
                    return;
                }
                let class = kx_class(sh.suite);
                if let Kx::Unknown = class {
                    h.group = Some(hex(sh.suite));
                    h.note("the cipher suite's key exchange is not known");
                }
                kx = Some((class, sh.version >= 0x0303));
            }
            Item::Handshake(11, _) => certificate = true,
            Item::Handshake(12, body) => {
                if let Some((class, tls12)) = kx
                    && server_key_exchange(&body, class, tls12, h).is_none()
                {
                    stop = Some("the ServerKeyExchange is malformed");
                    break;
                }
            }
            Item::Handshake(14, _) => {
                if let Some((class, _)) = kx {
                    match class {
                        Kx::Rsa if certificate => {
                            h.group = Some("RSA".to_string());
                            h.note("RSA key exchange has no ServerKeyExchange signature");
                        }
                        Kx::Rsa => h.note("RSA key exchange without a Certificate"),
                        Kx::Ecdhe | Kx::Dhe if h.group.is_none() && h.not_assessed.is_empty() => {
                            h.note("no ServerKeyExchange before ServerHelloDone")
                        }
                        _ => {}
                    }
                    h.complete = true;
                    return;
                }
            }
            Item::Handshake(..) => {}
        }
    }
    if h.group.is_none() || h.signature.is_none() {
        h.note(stop.unwrap_or(if kx.is_none() {
            "the server stream ends before the ServerHello"
        } else {
            "the server stream ends before ServerHelloDone"
        }));
    }
}

fn server_key_exchange(body: &[u8], class: Kx, tls12: bool, h: &mut TlsHandshake) -> Option<()> {
    let mut r = Reader(body);
    match class {
        Kx::Ecdhe => {
            if r.u8()? != 3 {
                h.note("the ServerKeyExchange does not use a named curve");
                return Some(());
            }
            let curve = r.u16()?;
            r.v8()?;
            h.group = Some(group_name(curve));
        }
        Kx::Dhe => {
            r.v16()?;
            r.v16()?;
            r.v16()?;
            h.group = Some("DH".to_string());
        }
        Kx::Rsa | Kx::Unknown => return Some(()),
    }
    if tls12 {
        let scheme = r.u16()?;
        r.v16()?;
        h.signature = Some(scheme_name(scheme));
    } else {
        h.note("TLS 1.0 and 1.1 have no signature-scheme field");
    }
    Some(())
}
