//! The key-exchange offer of an SSH server, read from its cleartext identification line and
//! its first binary packet, SSH_MSG_KEXINIT (RFC 4253 sections 4.2, 6 and 7.1).
//! No key exchange is performed: the client sends its identification line and closes.

use super::Endpoint;
use super::tls::{Timed, connect};
use crate::config::Control;
use crate::model::{Posture, Primitive};
use crate::ontology::{Ontology, Policy};
use serde::Serialize;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshReading {
    /// As the server sent it, without CR LF. Untrusted: text output escapes it.
    pub identification: String,
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    /// Names the ontology knows as post-quantum key exchange, counted by the policy or not.
    pub pq_kex: Vec<String>,
    pub posture: Posture,
    pub notes: Vec<String>,
}

/// Protocol markers in the key-exchange list (decision 9). They are not key-exchange methods.
pub(crate) const MARKERS: [&str; 4] = [
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
];

/// Reads lines until one starts with "SSH-": at most 32 lines, 255 bytes each, 8 KiB in all.
/// Accepts "SSH-2.0-" and "SSH-1.99-". Returns the line without CR LF, lossily decoded.
pub fn read_identification(r: &mut impl BufRead) -> Result<String, String> {
    // 32 lines of 255 bytes are 8160 bytes, so the 8 KiB total holds by construction.
    for _ in 0..32 {
        let mut line = Vec::new();
        (&mut *r)
            .take(255)
            .read_until(b'\n', &mut line)
            .map_err(io_text)?;
        if line.last() != Some(&b'\n') {
            return Err(if line.len() == 255 {
                "a line before the key exchange is longer than 255 bytes"
            } else {
                "the connection closed before the identification line"
            }
            .to_string());
        }
        if !line.starts_with(b"SSH-") {
            continue;
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if !line.starts_with(b"SSH-2.0-") && !line.starts_with(b"SSH-1.99-") {
            return Err("the server does not speak SSH 2.0".to_string());
        }
        return Ok(String::from_utf8_lossy(&line).into_owned());
    }
    Err("no identification line in the first 32 lines".to_string())
}

/// One binary packet: uint32 packet_length (16 to 35000), byte padding_length (4 or more,
/// less than packet_length), payload starting with byte 20 (SSH_MSG_KEXINIT), 16 cookie bytes,
/// then ten name-lists. Names are printable ASCII from 0x21 to 0x7e without ','.
pub fn read_kexinit(r: &mut impl Read) -> Result<KexInit, String> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).map_err(io_text)?;
    let len = u32::from_be_bytes(len);
    if !(16..=35000).contains(&len) {
        return Err(format!("packet length {len} is outside 16 to 35000"));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).map_err(io_text)?;
    let padding = body[0] as usize;
    // The payload needs one byte at least: the message number.
    if padding < 4 || padding + 1 >= body.len() {
        return Err(format!(
            "padding length {padding} does not fit packet length {len}"
        ));
    }
    let mut p = &body[1..body.len() - padding];
    if split(&mut p, 1)? != [20] {
        return Err("the first packet is not SSH_MSG_KEXINIT".to_string());
    }
    split(&mut p, 16)?; // cookie
    let kex = name_list(&mut p)?;
    let host_key = name_list(&mut p)?;
    for _ in 2..10 {
        name_list(&mut p)?;
    }
    Ok(KexInit { kex, host_key })
}

/// The next `n` bytes of `p`, or an error when `p` is shorter.
fn split<'a>(p: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    let (head, rest) = p
        .split_at_checked(n)
        .ok_or("a field runs past the end of the packet")?;
    *p = rest;
    Ok(head)
}

fn name_list(p: &mut &[u8]) -> Result<Vec<String>, String> {
    let len = u32::from_be_bytes(
        split(p, 4)?
            .try_into()
            .map_err(|_| "a length field is not four bytes")?,
    );
    let list = split(p, len as usize)?;
    if list.is_empty() {
        return Ok(Vec::new());
    }
    list.split(|&b| b == b',')
        .map(|name| {
            if !name.is_empty() && name.iter().all(|b| (0x21..=0x7e).contains(b)) {
                Ok(String::from_utf8_lossy(name).into_owned())
            } else {
                Err("an algorithm name is empty or not printable ASCII".to_string())
            }
        })
        .collect()
}

fn io_text(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::TimedOut => "no reply before the deadline".to_string(),
        io::ErrorKind::UnexpectedEof => "the connection closed early".to_string(),
        _ => e.to_string(),
    }
}

/// The posture, the post-quantum key-exchange names and the notes of one key-exchange list.
pub fn ssh_posture(
    kex: &[String],
    ontology: &Ontology,
    policy: &Policy,
    min_category: u8,
) -> (Posture, Vec<String>, Vec<String>) {
    let methods: Vec<&String> = kex
        .iter()
        .filter(|k| !MARKERS.contains(&k.as_str()))
        .collect();
    // SSH names are case-sensitive; the ontology lookup is not, so the match must be exact.
    let pq_kex: Vec<String> = methods
        .iter()
        .filter(|k| {
            ontology.algorithm_exact(k).is_some_and(|a| {
                a.primitive == Primitive::KeyEstablishment && !a.quantum_vulnerable
            })
        })
        .map(|k| (*k).clone())
        .collect();
    let mut notes = Vec::new();
    let mut counted = 0;
    for k in &pq_kex {
        if ontology.counts_as_pqc(k, policy, min_category) {
            counted += 1;
        } else {
            notes.push(format!(
                "offers {k}, which policy {} does not count",
                policy.name
            ));
        }
    }
    // The client chooses, so a server is never pq-preferred (decision 9).
    let posture = if counted == 0 {
        Posture::Classical
    } else if counted == methods.len() {
        Posture::PqRequired
    } else {
        Posture::PqOffered
    };
    if methods.is_empty() {
        notes.push("the server offers no key-exchange method".to_string());
    }
    (posture, pq_kex, notes)
}

/// Connects, sends the client identification, reads the server's identification and KEXINIT,
/// and closes. One deadline covers the whole connection.
pub fn probe_ssh(
    ep: &Endpoint,
    control: &Control,
    timeout: Duration,
) -> Result<SshReading, String> {
    let deadline = Instant::now() + timeout;
    let sock = connect(ep, deadline, timeout).map_err(|e| {
        format!(
            "cannot connect: {}; check the host, the port and the network",
            io_text(e)
        )
    })?;
    let mut s = BufReader::new(Timed {
        sock,
        deadline,
        read: 0,
    });
    let hello = format!("SSH-2.0-pqc-anything_{}\r\n", env!("CARGO_PKG_VERSION"));
    s.get_mut().write_all(hello.as_bytes()).map_err(|e| {
        format!(
            "cannot send the identification: {}; check that the endpoint serves SSH on this port",
            io_text(e)
        )
    })?;
    // The readers' texts are reasons that `pcap` shows too; here they are the endpoint's error.
    let not_ssh = |e: String| format!("{e}; check that the endpoint serves SSH on this port");
    let identification = read_identification(&mut s).map_err(not_ssh)?;
    let KexInit { kex, host_key } = read_kexinit(&mut s).map_err(not_ssh)?;
    let (posture, pq_kex, notes) =
        ssh_posture(&kex, &control.ontology, &control.policy, ep.min_category);
    Ok(SshReading {
        identification,
        kex,
        host_key,
        pq_kex,
        posture,
        notes,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// A KEXINIT payload with these first two name-lists; the other eight hold "none".
    pub(crate) fn payload(kex: &[&str], host_key: &[&str]) -> Vec<u8> {
        let mut p = vec![20u8];
        p.extend([7u8; 16]);
        for list in [kex, host_key].into_iter().chain([&["none"][..]; 8]) {
            let joined = list.join(",");
            p.extend((joined.len() as u32).to_be_bytes());
            p.extend(joined.as_bytes());
        }
        p.extend([0, 0, 0, 0, 0]);
        p
    }

    /// A binary packet around `payload`, with `padding` padding bytes.
    pub(crate) fn packet(payload: &[u8], padding: u8) -> Vec<u8> {
        let len = (1 + payload.len() + padding as usize) as u32;
        let mut b = len.to_be_bytes().to_vec();
        b.push(padding);
        b.extend(payload);
        b.extend(std::iter::repeat_n(0, padding as usize));
        b
    }

    fn kexinit(bytes: &[u8]) -> Result<KexInit, String> {
        read_kexinit(&mut &bytes[..])
    }

    fn ident(bytes: &[u8]) -> Result<String, String> {
        read_identification(&mut &bytes[..])
    }

    const OPENSSH: [&str; 7] = [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
        "ext-info-s",
        "kex-strict-s-v00@openssh.com",
    ];

    fn posture(policy: &str, min: u8, kex: &[&str]) -> (Posture, Vec<String>, Vec<String>) {
        let o = Ontology::embedded();
        ssh_posture(&s(kex), &o, o.policy(policy).unwrap(), min)
    }

    #[test]
    fn openssh_default_offer() {
        let k = kexinit(&packet(
            &payload(&OPENSSH, &["ssh-ed25519", "rsa-sha2-512"]),
            8,
        ))
        .unwrap();
        assert_eq!(k.kex, s(&OPENSSH));
        assert_eq!(k.host_key, s(&["ssh-ed25519", "rsa-sha2-512"]));
        let (p, pq, notes) = posture("nist", 1, &OPENSSH);
        assert_eq!(p, Posture::PqOffered);
        assert_eq!(pq, s(&OPENSSH[..3]));
        assert!(
            notes.contains(
                &"offers sntrup761x25519-sha512, which policy nist does not count".to_string()
            ),
            "{notes:?}"
        );
        assert!(!notes.iter().any(|n| n.contains("mlkem768x25519")));
    }

    #[test]
    fn pq_only_server_is_pq_required() {
        let (p, pq, _) = posture("nist", 1, &["mlkem768x25519-sha256", "ext-info-s"]);
        assert_eq!(p, Posture::PqRequired);
        assert_eq!(pq, s(&["mlkem768x25519-sha256"]));
    }

    #[test]
    fn classical_server() {
        let (p, pq, _) = posture("nist", 1, &["curve25519-sha256"]);
        assert_eq!(p, Posture::Classical);
        assert!(pq.is_empty());
        // Only markers: nothing is offered, so nothing is claimed.
        let (p, _, notes) = posture("nist", 1, &["ext-info-s"]);
        assert_eq!(p, Posture::Classical);
        assert_eq!(notes, s(&["the server offers no key-exchange method"]));
        // SSH names are case-sensitive: a name in other case is not the ontology's name.
        let (p, pq, _) = posture("nist", 1, &["MLKEM768X25519-SHA256"]);
        assert_eq!((p, pq.len()), (Posture::Classical, 0));
    }

    #[test]
    fn cnsa_counts_no_ssh_hybrid() {
        let (p, pq, notes) = posture("cnsa-2.0", 5, &["mlkem768x25519-sha256"]);
        assert_eq!(p, Posture::Classical);
        assert_eq!(pq, s(&["mlkem768x25519-sha256"]));
        assert_eq!(
            notes,
            s(&["offers mlkem768x25519-sha256, which policy cnsa-2.0 does not count"])
        );
    }

    #[test]
    fn lines_before_the_identification_are_skipped() {
        assert_eq!(
            ident(b"hello\r\nSSH-2.0-OpenSSH_10.0\r\n").unwrap(),
            "SSH-2.0-OpenSSH_10.0"
        );
        assert_eq!(ident(b"SSH-1.99-x\n").unwrap(), "SSH-1.99-x");
        // The identification may be line 32, not line 33.
        let mut ok = b"x\r\n".repeat(31);
        ok.extend(b"SSH-2.0-y\r\n");
        assert_eq!(ident(&ok).unwrap(), "SSH-2.0-y");
        // The reader stops at the end of the line: the packet stays unread.
        let mut both = b"SSH-2.0-y\r\n".to_vec();
        both.extend(packet(&payload(&["a"], &["b"]), 4));
        let mut r = BufReader::new(&both[..]);
        assert_eq!(read_identification(&mut r).unwrap(), "SSH-2.0-y");
        assert_eq!(read_kexinit(&mut r).unwrap().kex, s(&["a"]));
    }

    #[test]
    fn hostile_input_is_refused() {
        let mut many = b"x\r\n".repeat(33);
        many.extend(b"SSH-2.0-y\r\n");
        assert!(ident(&many).is_err());
        let mut long = vec![b'a'; 300];
        long.extend(b"\r\n");
        assert!(ident(&long).is_err());
        let mut long_id = b"SSH-2.0-".to_vec();
        long_id.extend(vec![b'a'; 300]);
        long_id.extend(b"\r\n");
        assert!(ident(&long_id).is_err());
        assert!(ident(b"SSH-1.5-old\r\n").is_err());
        assert!(ident(b"").is_err());
        assert!(ident(b"SSH-2.0-no line end").is_err());
        // An endless stream of short lines stops after 32 lines.
        let mut endless = io::repeat(b'\n');
        assert!(read_identification(&mut BufReader::new(&mut endless)).is_err());

        // A huge length is refused before any buffer is sized: the stream holds 4 bytes only.
        assert!(kexinit(&[0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(kexinit(&35001u32.to_be_bytes()).is_err());
        assert!(kexinit(&packet(&[20], 6)[..]).is_err()); // packet_length 10
        let mut big_pad = 64u32.to_be_bytes().to_vec();
        big_pad.push(255);
        big_pad.extend([0u8; 63]);
        assert!(kexinit(&big_pad).is_err());
        assert!(kexinit(&packet(&payload(&["a"], &["b"]), 3)).is_err());
        let mut not_kexinit = payload(&["a"], &["b"]);
        not_kexinit[0] = 21;
        assert!(kexinit(&packet(&not_kexinit, 8)).is_err());
        // A name-list length past the packet end.
        let mut past = vec![20u8];
        past.extend([0u8; 16]);
        past.extend(1000u32.to_be_bytes());
        past.extend(b"abc");
        assert!(kexinit(&packet(&past, 8)).is_err());
        let mut past_max = vec![20u8];
        past_max.extend([0u8; 16]);
        past_max.extend(u32::MAX.to_be_bytes());
        assert!(kexinit(&packet(&past_max, 8)).is_err());
        // A payload that ends inside the cookie.
        assert!(kexinit(&packet(&[20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11], 8)).is_err());
        for bad in ["a\x1bb", "a\u{c3}b", "a b", "a,", ",a", "a,,b"] {
            let p = payload(&[bad], &["b"]);
            assert!(kexinit(&packet(&p, 8)).is_err(), "{bad:?}");
        }
        let mut raw_c3 = payload(&["abc"], &["b"]);
        raw_c3[22] = 0xc3; // the byte itself, not its UTF-8 encoding
        assert!(kexinit(&packet(&raw_c3, 8)).is_err());
        let p = packet(&payload(&OPENSSH, &["ssh-ed25519"]), 8);
        for end in 0..p.len() {
            assert!(kexinit(&p[..end]).is_err(), "cut at {end}");
        }
    }

    #[test]
    fn identification_keeps_odd_text_for_escaping() {
        assert_eq!(
            ident("SSH-2.0-x\u{202e}y\r\n".as_bytes()).unwrap(),
            "SSH-2.0-x\u{202e}y"
        );
        assert_eq!(
            ident(b"SSH-2.0-a\x1b[31mb\r\n").unwrap(),
            "SSH-2.0-a\x1b[31mb"
        );
        assert_eq!(ident(b"SSH-2.0-\xff\r\n").unwrap(), "SSH-2.0-\u{fffd}");
    }
}
