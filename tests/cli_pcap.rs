//! The `pcap` command: text and JSON output, exit codes, untrusted text, and no panic on any
//! input. Temporary files go under the system temp directory, never into the repository.
mod support;

use pqc_anything::ontology::Ontology;
use pqc_anything::pcap::analyze;
use rustls::crypto::aws_lc_rs::kx_group;
use serde_json::Value;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use support::pcap::*;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pcap")
        .join(name)
}

/// `p` as the tool prints it: with `/` on every platform.
fn shown(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .arg("pcap")
        .args(args)
        .output()
        .unwrap()
}

fn run_file(file: &Path, json: bool) -> Output {
    let mut args = vec![file.as_os_str()];
    if json {
        args.push("--json".as_ref());
    }
    run(&args)
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn temp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("pqc-anything-pcap-")
        .tempdir_in(std::env::temp_dir())
        .unwrap()
}

#[test]
fn the_fixture_in_text() {
    for name in ["three-sessions.pcap", "three-sessions.pcapng"] {
        let o = run_file(&fixture(name), false);
        assert_eq!(code(&o), 0, "{}{}", stdout(&o), stderr(&o));
        let out = stdout(&o);
        assert!(out.starts_with(&format!("pcap {}: 3 sessions\n", shown(&fixture(name)))));
        for want in [
            "10.0.0.1:40001 -> 10.0.0.2:443  tls 1.3  server_name example.test",
            "  key_exchange X25519MLKEM768 (hybrid)",
            "10.0.0.3:40002 -> 10.0.0.4:8443  tls 1.2  server_name example.test",
            "  key_exchange P-256 (classical)",
            "  signature ECDSA (classical)",
            "10.0.0.5:40003 -> 10.0.0.6:22  ssh",
            "  key_exchange mlkem768x25519-sha256 (hybrid)",
            "  offered mlkem768x25519-sha256, curve25519-sha256",
        ] {
            assert!(out.contains(want), "{want:?} not in\n{out}");
        }
        assert!(!out.contains("error"), "{out}");
    }
}

#[test]
fn the_fixture_in_json() {
    let o = run_file(&fixture("three-sessions.pcap"), true);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["file"], shown(&fixture("three-sessions.pcap")));
    assert!(v.get("error").is_none());
    assert!(v["counts"]["packets"].as_u64().unwrap() > 0);
    let s = v["sessions"].as_array().unwrap();
    assert_eq!(s.len(), 3);
    let want = [
        ("tls", "X25519MLKEM768", "hybrid"),
        ("tls", "P-256", "classical"),
        ("ssh", "mlkem768x25519-sha256", "hybrid"),
    ];
    for (i, (protocol, name, kind)) in want.into_iter().enumerate() {
        assert_eq!(s[i]["protocol"], protocol);
        assert_eq!(s[i]["key_exchange"]["name"], name);
        assert_eq!(s[i]["key_exchange"]["kind"], kind);
    }
    assert_eq!(s[1]["signature"]["name"], "ECDSA");
    // TLS 1.3 hides the signature: null, with the reason.
    assert!(s[0]["signature"].is_null());
    assert!(!s[0]["not_assessed"].as_array().unwrap().is_empty());
}

#[test]
fn json_is_the_same_bytes_on_every_run() {
    let file = fixture("three-sessions.pcapng");
    let (a, b) = (run_file(&file, true), run_file(&file, true));
    assert_eq!((code(&a), code(&b)), (0, 0), "{}", stderr(&a));
    assert!(!a.stdout.is_empty());
    assert_eq!(a.stdout, b.stdout);
}

#[test]
fn a_missing_file_exits_3_and_names_it() {
    let d = temp();
    let file = d.path().join("nothing-here.pcap");
    let o = run_file(&file, false);
    assert_eq!(code(&o), 3);
    let err = stderr(&o);
    assert!(
        err.contains("cannot read") && err.contains("nothing-here.pcap"),
        "{err}"
    );
    assert!(err.contains("check the path"), "{err}");
    // A directory too.
    let o = run_file(d.path(), false);
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("cannot read"), "{}", stderr(&o));
}

#[test]
fn a_text_file_is_not_a_capture() {
    let d = temp();
    let file = d.path().join("notes.txt");
    std::fs::write(&file, "just some text\n").unwrap();
    for json in [false, true] {
        let o = run_file(&file, json);
        assert_eq!(code(&o), 3);
        assert!(
            stdout(&o).contains("not a pcap or pcapng file"),
            "{}",
            stdout(&o)
        );
    }
}

#[test]
fn a_cut_file_keeps_what_was_read() {
    let d = temp();
    let bytes = std::fs::read(fixture("three-sessions.pcap")).unwrap();
    let file = d.path().join("cut.pcap");
    // Byte 1000 lies inside a record: the first records are short.
    std::fs::write(&file, &bytes[..bytes.len() * 2 / 3]).unwrap();
    let o = run_file(&file, false);
    assert_eq!(code(&o), 3);
    let out = stdout(&o);
    assert!(out.contains("#1 10.0.0.1:40001 -> 10.0.0.2:443"), "{out}");
    assert!(out.contains("error: capture cut off at byte"), "{out}");
    let o = run_file(&file, true);
    assert_eq!(code(&o), 3);
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert!(!v["sessions"].as_array().unwrap().is_empty());
    assert!(v["error"].as_str().unwrap().contains("cut off"));
}

#[test]
fn every_prefix_never_panics() {
    let ont = Ontology::embedded();
    for name in ["three-sessions.pcap", "three-sessions.pcapng"] {
        let bytes = std::fs::read(fixture(name)).unwrap();
        for end in 0..=bytes.len() {
            // A prefix that ends on a record boundary is a whole, shorter capture.
            let a = analyze(&bytes[..end], &ont);
            assert!(end >= 24 || a.error.is_some(), "{name} {end}");
        }
    }
}

/// Offsets worth flipping: each record or block header, the link, IP and TCP headers after it,
/// and the first bytes of the TCP payload, where TLS records and SSH lines begin.
fn hot_offsets(bytes: &[u8], pcapng: bool) -> Vec<usize> {
    let u32_at = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
    let mut hot = Vec::new();
    let (mut at, header, data_off) = if pcapng { (0, 0, 28) } else { (24, 16, 16) };
    hot.extend(0..at.max(28));
    while at + 12 <= bytes.len() {
        let (len, data) = if pcapng {
            (u32_at(at + 4), at + data_off)
        } else {
            (header + u32_at(at + 8), at + data_off)
        };
        hot.extend(at..(at + 28).min(bytes.len()));
        hot.extend(data..(data + 54 + 12).min(bytes.len()));
        if len == 0 {
            break;
        }
        at += len;
    }
    hot.retain(|&i| i < bytes.len());
    hot
}

#[test]
fn seeded_byte_flips_never_panic() {
    let ont = Ontology::embedded();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for (name, pcapng) in [
        ("three-sessions.pcap", false),
        ("three-sessions.pcapng", true),
    ] {
        let bytes = std::fs::read(fixture(name)).unwrap();
        let hot = hot_offsets(&bytes, pcapng);
        assert!(hot.len() > 100, "{name}: {}", hot.len());
        for _ in 0..1000 {
            let mut b = bytes.clone();
            for _ in 0..1 + next() % 3 {
                let i = if next() % 3 == 0 {
                    next() as usize % b.len()
                } else {
                    hot[next() as usize % hot.len()]
                };
                b[i] ^= (next() % 255 + 1) as u8;
            }
            analyze(&b[..], &ont);
        }
    }
}

fn three_frames_with_sni(sni_patch: &[u8]) -> Vec<u8> {
    let (c, s) = tls13_config(&[kx_group::X25519MLKEM768], &[kx_group::X25519MLKEM768]);
    let (mut to_server, to_client) = handshake(c, s, "example.test");
    // rustls refuses such a name, so the ClientHello is patched with one of the same length.
    let at = to_server
        .windows(12)
        .position(|w| w == b"example.test")
        .unwrap();
    to_server[at..at + 12].copy_from_slice(sni_patch);
    let frames = packets(&[Conn {
        client: "10.0.0.1:40001".parse::<SocketAddrV4>().unwrap(),
        server: "10.0.0.2:443".parse().unwrap(),
        to_server,
        to_client,
        mss: 1400,
    }]);
    write_pcap(&frames, 1)
}

#[test]
fn a_server_name_with_escapes_is_escaped_in_text_and_kept_in_json() {
    let d = temp();
    let file = d.path().join("sni.pcap");
    std::fs::write(&file, three_frames_with_sni(b"\x1b[31mxx.test")).unwrap();
    let o = run_file(&file, false);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("server_name \\u{1b}[31mxx.test"), "{out}");
    assert!(!out.contains('\x1b'), "{out}");
    let o = run_file(&file, true);
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["sessions"][0]["server_name"], "\x1b[31mxx.test");
}

#[test]
fn a_path_with_a_control_character_is_escaped() {
    let d = temp();
    let file = d.path().join("cap\x1b[31m.pcap");
    std::fs::copy(fixture("three-sessions.pcap"), &file).unwrap();
    let o = run_file(&file, false);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    let head = out.lines().next().unwrap();
    assert!(head.ends_with("cap\\u{1b}[31m.pcap: 3 sessions"), "{head}");
    assert!(!out.contains('\x1b'));
}

#[test]
fn ssh_with_the_same_line_and_no_syn_keeps_the_client() {
    let line = b"SSH-2.0-same\r\n";
    let stream = |kex: &[&str]| {
        let mut b = line.to_vec();
        b.extend(support::kexinit_packet(kex, &["ssh-ed25519"]));
        b
    };
    let frames = packets(&[Conn {
        client: "10.0.0.5:40003".parse().unwrap(),
        server: "10.0.0.6:22".parse().unwrap(),
        to_server: stream(&["curve25519-sha256", "ext-info-c"]),
        to_client: stream(&["curve25519-sha256", "kex-strict-s-v00@openssh.com"]),
        mss: 1400,
    }]);
    // Frames: SYN, SYN-ACK, ACK, client data, server data, two FINs. Drop the first three and
    // send the server's data first, so the first stream seen is the server's.
    assert_eq!(frames.len(), 7);
    let frames = [4, 3, 5, 6].map(|i| frames[i].clone());
    let a = analyze(&write_pcap(&frames, 1)[..], &Ontology::embedded());
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    assert_eq!(a.sessions[0].client, "10.0.0.5:40003", "{a:?}");
    assert_eq!(a.sessions[0].server, "10.0.0.6:22", "{a:?}");
}

fn valid(b: &Value) {
    if let Err(e) = support::schema::validate_cbom(b) {
        panic!("not a valid CycloneDX 1.7 BOM: {e:#?}\n{b:#}");
    }
}

fn run_cbom(file: &Path, out: &Path) -> Output {
    run(&[file.as_os_str(), "--cbom".as_ref(), out.as_os_str()])
}

fn read_bom(out: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap()
}

fn names(b: &Value) -> Vec<&str> {
    b["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect()
}

fn not_assessed(b: &Value) -> Vec<&str> {
    b["metadata"]["properties"]
        .as_array()
        .map(|p| {
            p.iter()
                .filter(|p| p["name"] == "pqc-anything:not-assessed")
                .map(|p| p["value"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn cbom_of_the_fixture_lists_what_was_negotiated() {
    let d = temp();
    for name in ["three-sessions.pcap", "three-sessions.pcapng"] {
        let out = d.path().join("bom.json");
        let o = run_cbom(&fixture(name), &out);
        assert_eq!(code(&o), 0, "{}{}", stdout(&o), stderr(&o));
        let b = read_bom(&out);
        valid(&b);
        assert!(b["metadata"].get("timestamp").is_none());
        assert_eq!(
            names(&b),
            [
                "ECDSA",
                "P-256",
                "X25519MLKEM768",
                "mlkem768x25519-sha256",
                "ssh-ed25519"
            ]
        );
        let occ = |i: usize| b["components"][i]["evidence"]["occurrences"].clone();
        let one = |loc: &str, n: u64| serde_json::json!([{ "location": loc, "additionalContext": format!("packet {n}") }]);
        assert_eq!(occ(0), one("tls://10.0.0.4:8443", 2));
        assert_eq!(occ(1), one("tls://10.0.0.4:8443", 2));
        assert_eq!(occ(2), one("tls://10.0.0.2:443", 1));
        assert_eq!(occ(3), one("ssh://10.0.0.6:22", 3));
        assert_eq!(occ(4), one("ssh://10.0.0.6:22", 3));
        // The text output still goes to stdout.
        assert!(stdout(&o).contains("3 sessions"));
    }
}

#[test]
fn cbom_is_the_same_bytes_on_every_run() {
    let d = temp();
    let (a, b) = (d.path().join("a.json"), d.path().join("b.json"));
    run_cbom(&fixture("three-sessions.pcap"), &a);
    run_cbom(&fixture("three-sessions.pcap"), &b);
    assert_eq!(std::fs::read(a).unwrap(), std::fs::read(b).unwrap());
}

#[test]
fn a_cut_capture_still_writes_a_bom_with_the_error() {
    let d = temp();
    let bytes = std::fs::read(fixture("three-sessions.pcap")).unwrap();
    let file = d.path().join("cut.pcap");
    std::fs::write(&file, &bytes[..bytes.len() * 2 / 3]).unwrap();
    let out = d.path().join("bom.json");
    let o = run_cbom(&file, &out);
    assert_eq!(code(&o), 3);
    let b = read_bom(&out);
    valid(&b);
    assert!(!names(&b).is_empty(), "{b:#}");
    assert!(
        not_assessed(&b).iter().any(|v| v.contains("cut off")),
        "{b:#}"
    );
}

#[test]
fn an_empty_capture_gives_no_components() {
    let d = temp();
    let file = d.path().join("empty.pcap");
    std::fs::write(&file, write_pcap(&[], 1)).unwrap();
    let out = d.path().join("bom.json");
    let o = run_cbom(&file, &out);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let b = read_bom(&out);
    valid(&b);
    assert_eq!(b["components"], serde_json::json!([]));
}

#[test]
fn an_unreadable_session_and_the_counts_are_named() {
    let b = {
        let d = temp();
        let out = d.path().join("bom.json");
        // The fixture's TLS 1.3 session has an encrypted certificate.
        run_cbom(&fixture("three-sessions.pcap"), &out);
        read_bom(&out)
    };
    let na = not_assessed(&b);
    assert!(
        na.iter()
            .any(|v| v.contains("TLS 1.3 encrypts the certificate")),
        "{na:?}"
    );
    // `packets were read` is not a gap.
    assert!(
        !na.iter().any(|v| v.contains("packets were read")),
        "{na:?}"
    );
}

#[test]
fn cbom_refuses_the_capture_itself() {
    let d = temp();
    let file = d.path().join("cap.pcap");
    std::fs::copy(fixture("three-sessions.pcap"), &file).unwrap();
    let before = std::fs::read(&file).unwrap();
    let o = run_cbom(&file, &file);
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("--cbom"), "{}", stderr(&o));
    assert_eq!(std::fs::read(&file).unwrap(), before);
    // The same file by another path.
    let other = d.path().join(".").join("cap.pcap");
    let o = run_cbom(&file, &other);
    assert_eq!(code(&o), 3);
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn cbom_refuses_a_symlink_and_a_missing_directory() {
    let d = temp();
    let file = d.path().join("cap.pcap");
    std::fs::copy(fixture("three-sessions.pcap"), &file).unwrap();
    let before = std::fs::read(&file).unwrap();
    let link = d.path().join("link.json");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let o = run_cbom(&file, &link);
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("symbolic link"), "{}", stderr(&o));
    assert_eq!(std::fs::read(&file).unwrap(), before);
    let o = run_cbom(&file, &d.path().join("nope").join("bom.json"));
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("does not exist"), "{}", stderr(&o));
}

/// A capture with one SSH session whose host key algorithm is `host_key`.
fn ssh_with_host_key(host_key: &str) -> Vec<u8> {
    let stream = |kex: &[&str]| {
        let mut b = b"SSH-2.0-same\r\n".to_vec();
        b.extend(support::kexinit_packet(kex, &[host_key]));
        b
    };
    let frames = packets(&[Conn {
        client: "10.0.0.5:40003".parse().unwrap(),
        server: "10.0.0.6:22".parse().unwrap(),
        to_server: stream(&["curve25519-sha256"]),
        to_client: stream(&["curve25519-sha256"]),
        mss: 1400,
    }]);
    write_pcap(&frames, 1)
}

#[test]
fn a_hostile_ssh_algorithm_name_leaves_a_valid_bom() {
    let d = temp();
    let file = d.path().join("evil.pcap");
    let out = d.path().join("bom.json");
    // Quotes and backslashes are printable, so the name reaches the BOM as a component name.
    let hostile = "ssh-\"evil\\\"@x</>";
    std::fs::write(&file, ssh_with_host_key(hostile)).unwrap();
    let o = run_cbom(&file, &out);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let b = read_bom(&out);
    valid(&b);
    assert!(names(&b).contains(&hostile), "{b:#}");
    // Control characters are refused by the reader: no component, still a valid BOM.
    std::fs::write(&file, ssh_with_host_key("\x1b[31m\"x")).unwrap();
    let o = run_cbom(&file, &out);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let b = read_bom(&out);
    valid(&b);
    assert!(!names(&b).iter().any(|n| n.contains('\x1b')), "{b:#}");
}

#[test]
fn a_read_error_with_no_packets_writes_no_bom() {
    let d = temp();
    let out = d.path().join("bom.json");
    // A directory opens, and then the first read fails.
    let o = run_cbom(d.path(), &out);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(!out.exists());
}

#[cfg(unix)]
#[test]
fn cbom_refuses_a_hard_link_to_the_capture() {
    let d = temp();
    let file = d.path().join("cap.pcap");
    std::fs::copy(fixture("three-sessions.pcap"), &file).unwrap();
    let before = std::fs::read(&file).unwrap();
    let link = d.path().join("hl.json");
    std::fs::hard_link(&file, &link).unwrap();
    let o = run_cbom(&file, &link);
    assert_eq!(code(&o), 3);
    assert!(
        stderr(&o).contains("has other hard links"),
        "{}",
        stderr(&o)
    );
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn cbom_refuses_a_name_that_differs_in_case_when_it_is_the_same_file() {
    let d = temp();
    let file = d.path().join("cap.pcap");
    std::fs::copy(fixture("three-sessions.pcap"), &file).unwrap();
    let before = std::fs::read(&file).unwrap();
    let upper = d.path().join("CAP.PCAP");
    if !upper.exists() {
        eprintln!("note: this file system is case-sensitive; the case test is skipped");
        return;
    }
    let o = run_cbom(&file, &upper);
    assert_eq!(code(&o), 3);
    assert_eq!(std::fs::read(&file).unwrap(), before);
}
