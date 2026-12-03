//! Reads the identification lines and the cleartext KEXINIT messages of an SSH connection from
//! its two rebuilt byte streams, and works out the method the two sides negotiate
//! (RFC 4253 section 7.1). Nothing here panics: the probe readers check every length.

use crate::probe::ssh::{KexInit, MARKERS, read_identification, read_kexinit};
use std::collections::HashSet;
use std::io::Cursor;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshHandshake {
    /// As sent, without CR LF. Untrusted: renderers escape it.
    pub client_identification: Option<String>,
    pub server_identification: Option<String>,
    /// The client's key-exchange names in its order, without marker names. Empty when its KEXINIT
    /// was not read.
    pub client_kex: Vec<String>,
    /// The negotiated key-exchange method.
    pub kex: Option<String>,
    /// The negotiated host key algorithm.
    pub host_key: Option<String>,
    /// Why kex or host_key is None. Never empty when one of them is None.
    pub not_assessed: Vec<String>,
    pub notes: Vec<String>,
    /// Both KEXINIT messages were read.
    pub complete: bool,
    /// `read_ssh` took its first stream, `a`, as the client's.
    pub a_is_client: bool,
}

/// What a KEXINIT says about the side that sent it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
    Unknown,
}

/// The identification line and the KEXINIT of one stream.
fn read_side(stream: &[u8]) -> (Option<String>, Result<KexInit, String>) {
    let mut r = Cursor::new(stream);
    match read_identification(&mut r) {
        Ok(id) => (Some(id), read_kexinit(&mut r)),
        Err(e) => (None, Err(e)),
    }
}

fn role(k: &Result<KexInit, String>) -> Role {
    let Ok(k) = k else { return Role::Unknown };
    let has = |names: [&str; 2]| k.kex.iter().any(|n| names.contains(&n.as_str()));
    match (
        has(["ext-info-c", "kex-strict-c-v00@openssh.com"]),
        has(["ext-info-s", "kex-strict-s-v00@openssh.com"]),
    ) {
        (true, false) => Role::Client,
        (false, true) => Role::Server,
        _ => Role::Unknown,
    }
}

/// The first client name that the server also lists. Markers are not methods.
fn negotiate(client: &[String], server: &[String]) -> Option<String> {
    // A KEXINIT holds thousands of names: a set keeps this linear.
    let server: HashSet<&str> = server.iter().map(String::as_str).collect();
    client
        .iter()
        .find(|n| !MARKERS.contains(&n.as_str()) && server.contains(n.as_str()))
        .cloned()
}

fn methods(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| !MARKERS.contains(&n.as_str()))
        .cloned()
        .collect()
}

/// The probe readers word some errors for a server; here the side can be either.
fn reason(side: &str, e: &str) -> String {
    let e = if e == "the server does not speak SSH 2.0" {
        "the peer does not speak SSH 2.0"
    } else {
        e
    };
    format!("{side}: {e}")
}

/// `None` when neither stream starts with "SSH-". `a_is_client`: Some from the SYN, None to
/// decide by the markers in the KEXINIT lists. With no decisive marker, `a` is the client.
pub fn read_ssh(a: &[u8], b: &[u8], a_is_client: Option<bool>) -> Option<SshHandshake> {
    if !a.starts_with(b"SSH-") && !b.starts_with(b"SSH-") {
        return None;
    }
    let (a_id, a_kex) = read_side(a);
    let (b_id, b_kex) = read_side(b);
    let mut h = SshHandshake::default();
    let a_client = a_is_client.unwrap_or_else(|| {
        let (ra, rb) = (role(&a_kex), role(&b_kex));
        let for_a = usize::from(ra == Role::Client) + usize::from(rb == Role::Server);
        let for_b = usize::from(ra == Role::Server) + usize::from(rb == Role::Client);
        match (for_a > 0, for_b > 0) {
            (true, false) => true,
            (false, true) => false,
            _ => {
                h.notes.push("client side guessed".to_string());
                true
            }
        }
    });
    let ((c_id, c_kex), (s_id, s_kex)) = if a_client {
        ((a_id, a_kex), (b_id, b_kex))
    } else {
        ((b_id, b_kex), (a_id, a_kex))
    };
    h.a_is_client = a_client;
    h.client_identification = c_id;
    h.server_identification = s_id;
    match (c_kex, s_kex) {
        (Ok(c), Ok(s)) => {
            h.complete = true;
            h.client_kex = methods(&c.kex);
            h.kex = negotiate(&c.kex, &s.kex);
            h.host_key = negotiate(&c.host_key, &s.host_key);
            if h.kex.is_none() {
                h.not_assessed
                    .push("no common key-exchange method".to_string());
            }
            if h.host_key.is_none() {
                h.not_assessed
                    .push("no common host key algorithm".to_string());
            }
        }
        (c, s) => {
            if let Ok(c) = &c {
                h.client_kex = methods(&c.kex);
            }
            for (side, r) in [("client", c), ("server", s)] {
                if let Err(e) = r {
                    h.not_assessed.push(reason(side, &e));
                }
            }
        }
    }
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::Ontology;
    use crate::probe::ssh::tests::{packet, payload};

    fn stream(id: &str, kex: &[&str], host_key: &[&str]) -> Vec<u8> {
        let mut s = format!("{id}\r\n").into_bytes();
        s.extend(packet(&payload(kex, host_key), 8));
        s
    }

    const C_KEX: [&str; 3] = ["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"];
    const S_KEX: [&str; 3] = [
        "curve25519-sha256",
        "mlkem768x25519-sha256",
        "kex-strict-s-v00@openssh.com",
    ];

    fn client() -> Vec<u8> {
        stream(
            "SSH-2.0-client_1",
            &C_KEX,
            &["ssh-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp256"],
        )
    }

    fn server() -> Vec<u8> {
        stream(
            "SSH-2.0-OpenSSH_10.0",
            &S_KEX,
            &["rsa-sha2-512", "ssh-ed25519"],
        )
    }

    #[test]
    fn client_order_wins() {
        let h = read_ssh(&client(), &server(), Some(true)).unwrap();
        assert_eq!(h.kex.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(h.host_key.as_deref(), Some("ssh-ed25519"));
        assert_eq!(h.client_identification.as_deref(), Some("SSH-2.0-client_1"));
        assert_eq!(
            h.server_identification.as_deref(),
            Some("SSH-2.0-OpenSSH_10.0")
        );
        assert!(h.complete && h.not_assessed.is_empty() && h.notes.is_empty());
    }

    #[test]
    fn markers_decide_the_client_in_either_order() {
        let want = read_ssh(&client(), &server(), Some(true)).unwrap();
        assert!(want.a_is_client);
        assert_eq!(read_ssh(&client(), &server(), None).unwrap(), want);
        let swapped = SshHandshake {
            a_is_client: false,
            ..want.clone()
        };
        assert_eq!(read_ssh(&server(), &client(), None).unwrap(), swapped);
        assert_eq!(
            read_ssh(&server(), &client(), Some(false)).unwrap(),
            swapped
        );
        // One marker on one side is enough.
        let mute = stream("SSH-2.0-x", &["curve25519-sha256"], &["ssh-ed25519"]);
        let h = read_ssh(&mute, &server(), None).unwrap();
        assert_eq!(h.client_identification.as_deref(), Some("SSH-2.0-x"));
        assert!(h.notes.is_empty());
        let h = read_ssh(&server(), &mute, None).unwrap();
        assert_eq!(h.client_identification.as_deref(), Some("SSH-2.0-x"));
    }

    #[test]
    fn no_marker_guesses_a() {
        let c = stream("SSH-2.0-c", &["curve25519-sha256"], &["ssh-ed25519"]);
        let s = stream("SSH-2.0-s", &["curve25519-sha256"], &["ssh-ed25519"]);
        let h = read_ssh(&c, &s, None).unwrap();
        assert_eq!(h.notes, ["client side guessed"]);
        assert_eq!(h.client_identification.as_deref(), Some("SSH-2.0-c"));
        assert_eq!(h.kex.as_deref(), Some("curve25519-sha256"));
        // Contradictory markers, and two client markers, also fall back to a.
        let h = read_ssh(&server(), &server(), None).unwrap();
        assert_eq!(h.notes, ["client side guessed"]);
        let h = read_ssh(&client(), &client(), None).unwrap();
        assert_eq!(h.notes, ["client side guessed"]);
        let both = stream("SSH-2.0-m", &["ext-info-c", "ext-info-s"], &["a"]);
        let h = read_ssh(&both, &c, None).unwrap();
        assert_eq!(h.notes, ["client side guessed"]);
        // The SYN decides without a note.
        assert!(read_ssh(&c, &s, Some(false)).unwrap().notes.is_empty());
    }

    #[test]
    fn identical_lines_follow_the_markers() {
        // Both sides send the same line and no SYN was seen: only the markers can tell.
        let a = stream("SSH-2.0-same", &S_KEX, &["ssh-ed25519"]);
        let b = stream("SSH-2.0-same", &C_KEX, &["ssh-ed25519"]);
        let h = read_ssh(&a, &b, None).unwrap();
        assert!(!h.a_is_client && h.notes.is_empty());
        assert_eq!(h.client_kex, ["mlkem768x25519-sha256", "curve25519-sha256"]);
        assert!(read_ssh(&b, &a, None).unwrap().a_is_client);
        assert!(!read_ssh(&b, &a, Some(false)).unwrap().a_is_client);
    }

    #[test]
    fn client_kex_keeps_order_without_markers() {
        let h = read_ssh(&client(), &server(), Some(true)).unwrap();
        assert_eq!(h.client_kex, ["mlkem768x25519-sha256", "curve25519-sha256"]);
        // Also when the server's KEXINIT is lost.
        let h = read_ssh(&client(), b"SSH-2.0-s\r\n", Some(true)).unwrap();
        assert_eq!(h.client_kex.len(), 2);
        assert!(h.kex.is_none());
    }

    #[test]
    fn negotiation_is_linear() {
        // About 17,000 one-character names fit in one KEXINIT; the lists share nothing.
        let list = |c: &str| vec![c.to_string(); 17_000];
        let (c, s) = (list("a"), list("b"));
        let t = std::time::Instant::now();
        assert_eq!(negotiate(&c, &s), None);
        assert!(t.elapsed().as_secs() < 2, "{:?}", t.elapsed());
        // The same through read_ssh.
        let names = |v: &[String]| v.iter().map(String::clone).collect::<Vec<_>>();
        let (c, s) = (names(&c), names(&s));
        let (c, s) = (
            stream(
                "SSH-2.0-c",
                &c.iter().map(String::as_str).collect::<Vec<_>>(),
                &["x"],
            ),
            stream(
                "SSH-2.0-s",
                &s.iter().map(String::as_str).collect::<Vec<_>>(),
                &["x"],
            ),
        );
        let t = std::time::Instant::now();
        let h = read_ssh(&c, &s, Some(true)).unwrap();
        assert!(h.kex.is_none() && h.host_key.as_deref() == Some("x"));
        assert!(t.elapsed().as_secs() < 2, "{:?}", t.elapsed());
    }

    #[test]
    fn markers_never_win() {
        let c = stream("SSH-2.0-c", &["ext-info-c", "ext-info-s"], &["ssh-ed25519"]);
        let s = stream("SSH-2.0-s", &["ext-info-c", "ext-info-s"], &["ssh-ed25519"]);
        let h = read_ssh(&c, &s, Some(true)).unwrap();
        assert_eq!(h.kex, None);
        assert_eq!(h.not_assessed, ["no common key-exchange method"]);
        assert_eq!(h.host_key.as_deref(), Some("ssh-ed25519"));
    }

    #[test]
    fn no_common_method() {
        let c = stream("SSH-2.0-c", &["ext-info-c", "a"], &["x"]);
        let s = stream("SSH-2.0-s", &["b"], &["y"]);
        let h = read_ssh(&c, &s, Some(true)).unwrap();
        assert_eq!((h.kex, h.host_key), (None, None));
        assert_eq!(
            h.not_assessed,
            [
                "no common key-exchange method",
                "no common host key algorithm"
            ]
        );
        assert!(h.complete);
    }

    #[test]
    fn cut_off_kexinit_names_the_side() {
        let mut c = client();
        c.truncate(c.len() - 10);
        let h = read_ssh(&c, &server(), Some(true)).unwrap();
        assert_eq!(h.not_assessed, ["client: the connection closed early"]);
        assert_eq!((h.kex.as_ref(), h.host_key.as_ref()), (None, None));
        assert!(!h.complete);
        assert_eq!(h.client_identification.as_deref(), Some("SSH-2.0-client_1"));
        // The server's markers still decide the client when the client's KEXINIT is lost.
        let h = read_ssh(&c, &server(), None).unwrap();
        assert!(h.notes.is_empty());
        let h = read_ssh(&server(), &c, None).unwrap();
        assert_eq!(h.not_assessed, ["client: the connection closed early"]);
        // Only the server's side is read.
        let h = read_ssh(b"SSH-2.0-c\r\n", &server(), Some(true)).unwrap();
        assert_eq!(h.not_assessed, ["client: the connection closed early"]);
        let h = read_ssh(&client(), b"SSH-2.0-s", Some(true)).unwrap();
        assert_eq!(
            h.not_assessed,
            ["server: the connection closed before the identification line"]
        );
        assert_eq!(h.server_identification, None);
    }

    #[test]
    fn not_ssh_is_none() {
        assert_eq!(read_ssh(b"", b"", None), None);
        assert_eq!(read_ssh(b"\x16\x03\x01", b"GET /", Some(true)), None);
        let h = read_ssh(b"", &server(), None).unwrap();
        assert!(!h.complete && !h.not_assessed.is_empty());
        let h = read_ssh(b"SSH-1.5-old\r\n", &server(), Some(true)).unwrap();
        assert_eq!(h.not_assessed, ["client: the peer does not speak SSH 2.0"]);
    }

    #[test]
    fn identification_text_is_kept_as_is() {
        let s = stream("SSH-2.0-a\u{1b}[31mb", &S_KEX, &["ssh-ed25519"]);
        let h = read_ssh(&client(), &s, Some(true)).unwrap();
        assert_eq!(
            h.server_identification.as_deref(),
            Some("SSH-2.0-a\u{1b}[31mb")
        );
    }

    #[test]
    fn every_prefix_is_safe() {
        let (c, s) = (client(), server());
        for end in 0..=c.len() {
            for flag in [None, Some(true), Some(false)] {
                let h = read_ssh(&c[..end], &s, flag);
                assert!(h.is_some() || !c[..end].starts_with(b"SSH-"));
                if let Some(h) = h {
                    assert!(h.complete || !h.not_assessed.is_empty());
                }
            }
        }
        for end in 0..=s.len() {
            for flag in [None, Some(true), Some(false)] {
                if let Some(h) = read_ssh(&c, &s[..end], flag) {
                    assert!(h.complete || !h.not_assessed.is_empty());
                }
                read_ssh(&s[..end], &c[..end.min(c.len())], flag);
            }
        }
    }

    #[test]
    fn classical_ssh_names_are_known() {
        let o = Ontology::embedded();
        for name in [
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group-exchange-sha256",
            "curve25519-sha256@libssh.org",
            "ssh-ed25519",
            "rsa-sha2-512",
        ] {
            let a = o.algorithm(name).unwrap_or_else(|| panic!("{name}"));
            assert!(a.quantum_vulnerable, "{name}");
            if name.starts_with("ecdh-sha2-") {
                assert_eq!(a.name, "ECDH", "{name}");
            }
            assert!(
                a.name == name || a.aliases.iter().any(|x| x == name),
                "{name}"
            );
        }
    }
}
