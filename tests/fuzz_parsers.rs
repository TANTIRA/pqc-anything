//! Malformed input to every parser never panics (plan decisions 10 and 11). In process and
//! deterministic: each seed input is cut at every length, flipped 500 times and given 100
//! insertions; YAML, JSON and other nesting syntaxes also get a document nested 10 000 levels
//! deep, read on a normal 2 MiB stack. Each test also checks that one fixed malformed input gives
//! an error or a not-assessed note, so a parser that swallows everything shows.

mod support;

use pqc_anything::config::{Control, load_control};
use pqc_anything::fix::codemods::{apply, codemod_for, edit};
use pqc_anything::fix::{codemods::Context, diff::unified};
use pqc_anything::gate::{Options, gate};
use pqc_anything::lang::extract;
use pqc_anything::model::CapabilityValue;
use pqc_anything::ontology::Ontology;
use pqc_anything::pcap::analyze;
use pqc_anything::pcap::ssh::read_ssh;
use pqc_anything::pcap::tls::{TlsHandshake, read_tls};
use pqc_anything::probe::list::{parse_target, read_targets};
use pqc_anything::probe::ssh::{read_identification, read_kexinit};
use pqc_anything::rules::{Lang, load_rules};
use pqc_anything::scan::cert::cert_findings;
use pqc_anything::scan::config_packs::{nginx_findings, sshd_findings};
use pqc_anything::scan::deps::direct_dependencies;
use pqc_anything::scan::k8s::k8s_findings;
use pqc_anything::scan::stack::stack_findings;
use pqc_anything::scan::terraform::terraform_findings;
use pqc_anything::scan::{Outcome, load_checked_control, scan};
use pqc_anything::tree::{Entry, EntryKind, Tree};
use rustls::crypto::aws_lc_rs::kx_group;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use support::fuzz::{Rng, call, deep, flips, hex, insertions, mutate, nested, prefixes, run};
use support::pcap::*;
use support::repo::Repo;

const AS_OF: &str = "2026-12-04";
const DEEP: usize = 10_000;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn fixture(rel: &str) -> Vec<u8> {
    let p = root().join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// At most `max` bytes of `bytes`, cut after a whole line.
fn capped(bytes: Vec<u8>, max: usize) -> Vec<u8> {
    if bytes.len() <= max {
        return bytes;
    }
    let end = bytes[..max]
        .iter()
        .rposition(|&b| b == b'\n')
        .expect("a seed over the cap has a line break before it")
        + 1;
    bytes[..end].to_vec()
}

/// A rule file without its comment lines, so a short seed holds rules.
fn rules_only(bytes: Vec<u8>) -> Vec<u8> {
    let t = text(&bytes);
    let kept: Vec<&str> = t
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    format!("{}\n", kept.join("\n")).into_bytes()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// An in-memory tree of files.
struct Mem(Vec<Entry>, Vec<Vec<u8>>);

impl Mem {
    fn new(files: &[(&str, &[u8])]) -> Mem {
        let entries = files
            .iter()
            .map(|(p, b)| Entry {
                path: p.to_string(),
                kind: EntryKind::File,
                size: b.len() as u64,
            })
            .collect();
        Mem(entries, files.iter().map(|(_, b)| b.to_vec()).collect())
    }
}

impl Tree for Mem {
    fn entries(&self) -> &[Entry] {
        &self.0
    }
    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        let i = self.0.iter().position(|e| e.path == path);
        i.map(|i| self.1[i].clone())
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
    fn is_git(&self) -> bool {
        false
    }
}

// Captures, link/IP/TCP, TLS and SSH handshakes (moved from cli_pcap.rs and pcap_tls.rs).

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
fn pcap_never_panics() {
    let ont = Ontology::embedded();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    // The two fixtures are over 4 KiB; their flips aim at the headers, where a random flip
    // would mostly land in payload.
    for (name, pcapng) in [
        ("three-sessions.pcap", false),
        ("three-sessions.pcapng", true),
    ] {
        let bytes = fixture(&format!("tests/fixtures/pcap/{name}"));
        let f = |b: &[u8]| {
            let a = analyze(b, &ont);
            // A prefix that ends on a record boundary is a whole, shorter capture.
            assert!(b.len() >= 24 || a.error.is_some(), "{name} {}", b.len());
        };
        for (i, p) in prefixes(&bytes).enumerate() {
            call(name, &format!("prefix {i}"), p, &f);
        }
        let hot = hot_offsets(&bytes, pcapng);
        assert!(hot.len() > 100, "{name}: {}", hot.len());
        for i in 0..1000 {
            let mut b = bytes.clone();
            for _ in 0..1 + rng.below(3) {
                let at = if rng.below(3) == 0 {
                    rng.below(b.len())
                } else {
                    hot[rng.below(hot.len())]
                };
                b[at] ^= (rng.below(255) + 1) as u8;
            }
            call(name, &format!("flip {i}"), &b, &|b| {
                analyze(b, &ont);
            });
        }
        for (i, m) in insertions(&bytes, &mut rng, 100).enumerate() {
            call(name, &format!("insertion {i}"), &m, &|b| {
                analyze(b, &ont);
            });
        }
    }
    let a = analyze(&b"not a capture at all, just text\n"[..], &ont);
    assert!(a.error.is_some(), "{a:?}");
}

/// The rule every result keeps: a missing answer always says why.
fn check_reasons(h: &TlsHandshake) {
    if h.group.is_none() || h.signature.is_none() {
        assert!(!h.not_assessed.is_empty(), "no reason: {h:?}");
    }
}

#[test]
fn tls_handshake_never_panics() {
    let g = [kx_group::X25519MLKEM768, kx_group::X25519];
    let (c, s) = tls13_config(&g, &g);
    let (c, s) = handshake(c, s, "example.test");
    let (c12, s12) = tls12_ecdhe_p256_config();
    let (c12, s12) = handshake(c12, s12, "example.test");
    let dhe = rec(22, &dhe_messages().concat());
    // A mutated client stream may hold no ClientHello; a whole client stream always does.
    let client = |c: &[u8], s: &[u8]| {
        if let Some(h) = read_tls(c, s) {
            check_reasons(&h);
        }
    };
    let server = |c: &[u8], s: &[u8]| check_reasons(&read_tls(c, s).expect("a ClientHello"));
    // Every prefix, 500 flips and 100 insertions of each of the five streams, against its
    // partner. The server flights hold certificates, so they are over 4 KiB.
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for (name, c, s) in [
        ("tls 1.3", &c, &s),
        ("tls 1.2 ecdhe", &c12, &s12),
        ("tls 1.2 dhe", &c, &dhe),
    ] {
        if name != "tls 1.2 dhe" {
            mutate(&format!("{name} client"), &mut rng, c, &|b| client(b, s));
        }
        mutate(&format!("{name} server"), &mut rng, s, &|b| server(c, b));
    }
    // Flips in both streams at once (moved from pcap_tls.rs).
    for n in 0..1000 {
        let (mut c, mut s) = (c.clone(), if n % 2 == 0 { s.clone() } else { dhe.clone() });
        for _ in 0..1 + rng.below(4) {
            let target = if rng.below(3) == 0 { &mut c } else { &mut s };
            let at = rng.below(target.len());
            target[at] ^= (rng.below(255) + 1) as u8;
        }
        if catch_unwind(AssertUnwindSafe(|| client(&c, &s))).is_err() {
            panic!(
                "tls flips: panic on flip {n}, client hex: {}, server hex: {}",
                hex(&c),
                hex(&s)
            );
        }
    }
    let h = read_tls(&c, b"\x16\x03\x03\x00\x02\x02\x00").expect("a ClientHello");
    assert!(h.group.is_none() && !h.not_assessed.is_empty(), "{h:?}");
}

fn ssh_stream(kex: &[&str]) -> Vec<u8> {
    let mut b = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
    b.extend(support::kexinit_packet(kex, &["ssh-ed25519"]));
    b
}

#[test]
fn ssh_handshake_never_panics() {
    let client = ssh_stream(&["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"]);
    let server = ssh_stream(&["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"]);
    let check = |a: &[u8], b: &[u8]| {
        for side in [None, Some(true), Some(false)] {
            if let Some(h) = read_ssh(a, b, side)
                && (h.kex.is_none() || h.host_key.is_none())
            {
                assert!(!h.not_assessed.is_empty(), "no reason: {h:?}");
            }
        }
    };
    run("ssh client", 1, std::slice::from_ref(&client), &|b| {
        check(b, &server)
    });
    run("ssh server", 2, std::slice::from_ref(&server), &|b| {
        check(&client, b)
    });
    let h = read_ssh(b"SSH-2.0-x\r\n\0\0", &server, None).unwrap();
    assert!(h.kex.is_none() && !h.not_assessed.is_empty(), "{h:?}");
}

// Probe.

#[test]
fn probe_ssh_never_panics() {
    let ident = b"a banner line\r\nSSH-2.0-OpenSSH_9.9 Debian\r\n".to_vec();
    let kex = support::kexinit_packet(&["mlkem768x25519-sha256"], &["ssh-ed25519"]);
    run("read_identification", 3, &[ident], &|b| {
        let _ = read_identification(&mut &b[..]);
    });
    run("read_kexinit", 4, &[kex], &|b| {
        let _ = read_kexinit(&mut &b[..]);
    });
    assert!(read_identification(&mut &b"SSH-1.5-old\r\n"[..]).is_err());
    assert!(read_kexinit(&mut &[0, 0, 0, 16, 4, 21][..]).is_err());
}

#[test]
fn probe_targets_never_panics() {
    let seeds = [
        b"api.example.com:443".to_vec(),
        b"[2001:db8::1]:8443".to_vec(),
    ];
    run("parse_target", 5, &seeds, &|b| {
        let _ = parse_target(&text(b));
    });
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("targets.txt");
    let list = b"\xef\xbb\xbf# endpoints\napi.example.com:443  # public\n\n[::1]:22\r\n".to_vec();
    run("read_targets", 6, &[list], &|b| {
        std::fs::write(&file, b).unwrap();
        let _ = read_targets(&file);
    });
    std::fs::write(&file, "ok.example:443\n10.0.0.1-20:443\n").unwrap();
    let e = read_targets(&file).unwrap_err();
    assert!(e.starts_with("line 2: "), "{e}");
}

// Control files and rules.

fn control_seeds() -> Vec<(&'static str, Vec<u8>)> {
    // The rule loader is slow (about a millisecond a call) and has its own test: a short seed.
    let rule = capped(rules_only(fixture("data/rules/python.yaml")), 1024);
    vec![
        (
            "config.yaml",
            fixture("tests/fixtures/config/sketch.yaml"),
        ),
        (
            "config.yaml",
            fixture("tests/fixtures/e2e/.pqc-anything/config.yaml"),
        ),
        (
            "config.yaml",
            fixture("tests/fixtures/fix/sshd-kex/before/.pqc-anything/config.yaml"),
        ),
        (
            "waivers.yaml",
            b"waivers:\n  - path: \"legacy/**\"\n    algorithm: RSA\n    reason: old\n    owner: bob\n    expires: 2027-01-31\n".to_vec(),
        ),
        (
            "ontology.yaml",
            b"algorithms: [{name: FrodoKEM-976, primitive: key-establishment, quantum_vulnerable: false}]\n".to_vec(),
        ),
        ("rules/x.yaml", rule),
    ]
}

/// config.yaml (assets, witnesses, endpoints, `targets`), waivers, ontology additions and user
/// rules, as the CLI and the MCP tool load them.
#[test]
fn config_never_panics() {
    for (i, (name, seed)) in control_seeds().into_iter().enumerate() {
        let path = format!(".pqc-anything/{name}");
        let f = |b: &[u8]| {
            let _ = load_checked_control(&Mem::new(&[(&path, b)]), None);
        };
        run(&path, 10 + i as u64, &[seed], &f);
        deep(&path, &nested("[", "]", DEEP), &f);
        deep(&path, &nested("{a: ", "}", DEEP), &f);
        deep(&path, &nested("- ", "", DEEP), &f);
    }
    let e = load_control(
        &Mem::new(&[(".pqc-anything/config.yaml", b"assets: [")]),
        None,
    )
    .unwrap_err();
    assert_eq!(e.file, ".pqc-anything/config.yaml");
    assert!(e.line.is_some(), "{e:?}");
}

#[test]
fn rules_never_panics() {
    let ont = Ontology::embedded();
    // A block-style and a flow-style rule file, cut to 2 KiB: the loader takes about a
    // millisecond a call, and 4 KiB seeds of all seven files would take minutes.
    let seeds: Vec<Vec<u8>> = ["go", "python"]
        .iter()
        .map(|l| capped(rules_only(fixture(&format!("data/rules/{l}.yaml"))), 2048))
        .collect();
    let f = |b: &[u8]| {
        let _ = load_rules(&[("rules/x.yaml".to_string(), text(b))], &ont);
    };
    run("rules", 20, &seeds, &f);
    deep("rules", &nested("[", "]", DEEP), &f);
    deep("rules", &nested("{a: ", "}", DEEP), &f);
    assert!(
        load_rules(
            &[("rules/x.yaml".to_string(), "rules: [".to_string())],
            &ont
        )
        .is_err()
    );
}

// Scanned files.

#[test]
fn cert_never_panics() {
    let ont = Ontology::embedded();
    let mut seeds: Vec<Vec<u8>> = [
        "ec-p256-leaf.crt",
        "ec-sha3-leaf.crt",
        "rsa2048-leaf.crt",
        "mldsa65-leaf-by-rsa-ca.crt",
        "garbage.pem",
        "id_rsa.pub",
    ]
    .iter()
    .map(|n| fixture(&format!("tests/fixtures/certs/{n}")))
    .collect();
    // The same certificates as DER, so flips land in the ASN.1 itself.
    for n in ["ec-p256-leaf.crt", "rsa2048-leaf.crt"] {
        let pem = fixture(&format!("tests/fixtures/certs/{n}"));
        let (_, p) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        seeds.push(p.contents);
    }
    run("cert", 30, &seeds, &|b| {
        cert_findings("certs/leaf.crt", b, &ont);
    });
    let o = cert_findings(
        "certs/leaf.crt",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        &ont,
    );
    assert!(!o.unreadable.is_empty(), "{:?}", o.findings);
}

#[test]
fn deps_never_panics() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("go.mod", fixture("tests/fixtures/mixed/go.mod")),
        ("Cargo.toml", fixture("tests/fixtures/fuzz/Cargo.toml.txt")),
        ("package.json", fixture("tests/fixtures/mixed/package.json")),
        (
            "pyproject.toml",
            b"[project]\nname = \"x\"\ndependencies = [\"cryptography>=42\", \"rsa\"]\n".to_vec(),
        ),
        (
            "requirements.txt",
            b"cryptography==42.0.0  # pinned\n-r other.txt\npycryptodome\n".to_vec(),
        ),
    ];
    for (i, (name, seed)) in cases.into_iter().enumerate() {
        let f = |b: &[u8]| {
            let _ = direct_dependencies(name, &text(b));
        };
        run(name, 40 + i as u64, &[seed], &f);
        deep(name, &nested("[", "]", DEEP), &f);
        deep(name, &format!("a = {}", nested("[", "]", DEEP)), &f);
        deep(name, &nested("{\"a\": ", "}", DEEP), &f);
    }
    assert!(direct_dependencies("package.json", "{").is_err());
}

/// A list with an empty entry is a finding whose capability is unknown.
fn unknown(o: &Outcome) -> bool {
    o.findings
        .iter()
        .any(|f| f.capability == Some(CapabilityValue::Unknown))
}

#[test]
fn nginx_never_panics() {
    let c = Control::defaults();
    let seeds: Vec<Vec<u8>> = [
        "tests/fixtures/etc/nginx.conf",
        "tests/fixtures/e2e/deploy/nginx.conf",
        "tests/fixtures/fix/nginx-groups/before/deploy/nginx.conf",
        "tests/fixtures/fix/nginx-protocols/before/deploy/nginx.conf",
    ]
    .iter()
    .map(|p| fixture(p))
    .collect();
    let f = |b: &[u8]| {
        nginx_findings("nginx.conf", &text(b), &c.ontology, &c.policy, 3);
    };
    run("nginx", 50, &seeds, &f);
    deep("nginx", &nested("http {", "}", DEEP), &f);
    let o = nginx_findings(
        "nginx.conf",
        "ssl_ecdh_curve X25519::P-256;",
        &c.ontology,
        &c.policy,
        3,
    );
    assert!(unknown(&o), "{:?}", o.findings);
}

#[test]
fn sshd_never_panics() {
    let c = Control::defaults();
    let seeds = [
        fixture("tests/fixtures/etc/sshd_config"),
        fixture("tests/fixtures/fix/sshd-kex/before/etc/ssh/sshd_config"),
    ];
    run("sshd", 51, &seeds, &|b| {
        sshd_findings("sshd_config", &text(b), &c.ontology, &c.policy, 3);
    });
    let o = sshd_findings(
        "sshd_config",
        "KexAlgorithms curve25519-sha256,,\n",
        &c.ontology,
        &c.policy,
        3,
    );
    assert!(unknown(&o), "{:?}", o.findings);
}

#[test]
fn stack_never_panics() {
    let c = Control::defaults();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("go.mod", fixture("tests/fixtures/mixed/go.mod")),
        ("package.json", fixture("tests/fixtures/mixed/package.json")),
        ("Cargo.toml", fixture("tests/fixtures/fuzz/Cargo.toml.txt")),
        (
            ".nvmrc",
            fixture("tests/fixtures/fix/node-ecdh-curve/before/.nvmrc"),
        ),
        (
            "Dockerfile",
            b"FROM golang:1.24-alpine AS build\nRUN go build\nFROM node:22\n".to_vec(),
        ),
    ];
    for (i, (name, seed)) in cases.into_iter().enumerate() {
        let f = |b: &[u8]| {
            stack_findings(&Mem::new(&[(name, b)]), true, &c.ontology, &c.policy, 3);
        };
        run(name, 60 + i as u64, &[seed], &f);
        deep(name, &nested("[", "]", DEEP), &f);
        deep(name, &nested("{\"a\": ", "}", DEEP), &f);
    }
    let o = stack_findings(
        &Mem::new(&[("package.json", b"{")]),
        true,
        &c.ontology,
        &c.policy,
        3,
    );
    assert!(!o.unreadable.is_empty(), "{:?}", o.findings);
}

/// One language extractor over its seeds, and code nested 10 000 levels deep.
fn extractor(lang: Lang, rng_seed: u64, paths: &[&str], broken: &str) {
    let name = format!("{lang:?}");
    let seeds: Vec<Vec<u8>> = paths.iter().map(|p| capped(fixture(p), 4096)).collect();
    let f = |b: &[u8]| {
        extract(lang, b);
    };
    run(&name, rng_seed, &seeds, &f);
    deep(&name, &nested("(", ")", DEEP), &f);
    deep(&name, &nested("{", "}", DEEP), &f);
    deep(&name, &format!("x = {}1;", "-".repeat(DEEP)), &f);
    assert!(extract(lang, broken.as_bytes()).partial, "{name}");
}

#[test]
fn go_never_panics() {
    let p = [
        "tests/fixtures/mixed/src/server/main.go",
        "tests/fixtures/fix/go-curve-preferences/before/server/tls.go",
    ];
    extractor(Lang::Go, 70, &p, "package main\nfunc (");
}

#[test]
fn python_never_panics() {
    let p = ["tests/fixtures/mixed/src/storage/store.py"];
    extractor(Lang::Python, 71, &p, "def f(:\n");
}

#[test]
fn javascript_never_panics() {
    let p = ["tests/fixtures/mixed/src/server/sign.js"];
    extractor(Lang::JavaScript, 72, &p, "function f( {");
}

#[test]
fn typescript_never_panics() {
    let p = ["tests/fixtures/fix/node-ecdh-curve/before/src/server.ts"];
    extractor(Lang::TypeScript, 73, &p, "let x: = ;");
}

#[test]
fn rust_never_panics() {
    // Fixed copies of two of this crate's sources, so the seed does not move with the code.
    let p = [
        "tests/fixtures/fuzz/json.rs.txt",
        "tests/fixtures/fuzz/judge.rs.txt",
    ];
    extractor(Lang::Rust, 74, &p, "fn f( {");
}

#[test]
fn java_never_panics() {
    let p = [
        "tests/fixtures/lang/java/positive/Crypto.java",
        "tests/fixtures/lang/java/negative/Plain.java",
    ];
    extractor(Lang::Java, 75, &p, "class A { void f( }");
}

#[test]
fn c_never_panics() {
    let p = [
        "tests/fixtures/lang/c/positive/tls.c",
        "tests/fixtures/lang/c/negative/plain.c",
    ];
    extractor(Lang::C, 76, &p, "int f( {");
}

#[test]
fn cpp_never_panics() {
    let p = [
        "tests/fixtures/lang/cpp/positive/keys.cpp",
        "tests/fixtures/corpus/c/pq_channel.cpp",
    ];
    extractor(Lang::Cpp, 77, &p, "class A { void f( };");
}

#[test]
fn csharp_never_panics() {
    let p = [
        "tests/fixtures/lang/csharp/positive/Keys.cs",
        "tests/fixtures/lang/csharp/global/GlobalUsings.cs",
    ];
    extractor(Lang::CSharp, 78, &p, "class A { void F( }");
}

/// Kubernetes Ingress and cert-manager documents go through the same reader.
fn k8s(name: &str, rng_seed: u64, dir: &str) {
    let c = Control::defaults();
    let seeds = [
        fixture(&format!("{dir}/positive/{}", yaml_in(dir, "positive"))),
        fixture(&format!("{dir}/negative/{}", yaml_in(dir, "negative"))),
    ];
    let f = |b: &[u8]| {
        k8s_findings("deploy/x.yaml", &text(b), &c.ontology, &c.policy, 3);
    };
    run(name, rng_seed, &seeds, &f);
    deep(
        name,
        &format!("kind: Ingress\nspec: {}", nested("[", "]", DEEP)),
        &f,
    );
    deep(
        name,
        &format!("kind: Ingress\nspec: {}", nested("{a: ", "}", DEEP)),
        &f,
    );
    let bad = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nspec: [\n";
    let o = k8s_findings("deploy/x.yaml", bad, &c.ontology, &c.policy, 3);
    assert!(!o.unreadable.is_empty(), "{name}: {:?}", o.findings);
}

/// The one YAML file of a fixture directory.
fn yaml_in(dir: &str, side: &str) -> String {
    let d = root().join(dir).join(side);
    let mut names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".yaml"))
        .collect();
    names.sort();
    names.remove(0)
}

#[test]
fn ingress_never_panics() {
    k8s("ingress", 80, "tests/fixtures/packs/ingress");
}

#[test]
fn cert_manager_never_panics() {
    k8s("cert-manager", 81, "tests/fixtures/packs/cert-manager");
}

#[test]
fn terraform_never_panics() {
    let ont = Ontology::embedded();
    let seeds = [
        fixture("tests/fixtures/packs/terraform/positive/main.tf"),
        fixture("tests/fixtures/packs/terraform/negative/main.tf"),
    ];
    let f = |b: &[u8]| {
        terraform_findings("main.tf", &text(b), &ont);
    };
    run("terraform", 82, &seeds, &f);
    deep("terraform", &nested("a {\n", "}\n", DEEP), &f);
    let bad = "resource \"aws_lb_listener\" \"x\" {\n  ssl_policy = var.policy\n}\n";
    let o = terraform_findings("main.tf", bad, &ont);
    assert!(!o.unreadable.is_empty(), "{:?}", o.findings);
}

// MCP, gate approvals and codemods.

#[test]
fn mcp_never_panics() {
    let dir = tempfile::tempdir().unwrap();
    let serve = |b: &[u8]| {
        let mut out = Vec::new();
        pqc_anything::mcp::serve(dir.path(), b, &mut out).unwrap();
    };
    let seeds: Vec<Vec<u8>> = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18"}}}"#,
        r#"{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"scan","arguments":{"path":"."}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    ]
    .iter()
    .map(|l| format!("{l}\n").into_bytes())
    .collect();
    run("mcp", 90, &seeds, &serve);
    deep("mcp", &nested("[", "]", DEEP), &serve);
    deep(
        "mcp",
        &format!("{}\n", nested("{\"a\":", "}", DEEP)),
        &serve,
    );
    let mut out = Vec::new();
    pqc_anything::mcp::serve(dir.path(), &b"{\n"[..], &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("-32700"));
}

/// `--approved-by` values, judged by `gate` against a change that needs approval. Every mutation
/// goes into one run, so git starts once per value that has the form of a commit id.
#[test]
fn approved_by_never_panics() {
    let r = Repo::new();
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [alice]\nassets:\n  - name: a\n    paths: [\"**\"]\n",
    );
    let base = r.commit("adopt");
    r.write(
        "sum.go",
        "package main\n\nimport \"crypto/md5\"\n\nfunc sum() {\n\tmd5.Sum([]byte(\"x\"))\n}\n",
    );
    let last = r.commit("md5");
    let seed = format!("alice@{last}").into_bytes();
    let mut rng = Rng(91);
    let mut given: Vec<String> = prefixes(&seed).map(text).collect();
    given.extend(flips(&seed, &mut rng, 500).map(|b| text(&b)));
    given.extend(insertions(&seed, &mut rng, 100).map(|b| text(&b)));
    given.push("alice".to_string());
    let judge = |approvals: Vec<String>| {
        gate(&Options {
            repo: r.dir.path().to_path_buf(),
            base: Some(base.clone()),
            head: None,
            as_of: AS_OF.to_string(),
            approvals,
            witnesses: false,
        })
    };
    let Ok(rep) = catch_unwind(AssertUnwindSafe(|| judge(given.clone()))) else {
        // One run per value, to name the value that panics.
        for (i, g) in given.iter().enumerate() {
            call("approved_by", &format!("value {i}"), g.as_bytes(), &|b| {
                judge(vec![text(b)]);
            });
        }
        panic!("approved_by: gate panicked on the whole list, but on no single value");
    };
    assert_eq!(rep.approved_by.len(), 1, "{:?}", rep.approved_by);
    let (_, why) = rep
        .approvals_ignored
        .iter()
        .find(|(a, _)| a == "alice")
        .unwrap();
    assert!(why.contains("NAME@COMMIT"), "{why}");
}

/// Each codemod on mutated source gives a patch or an error, never a panic.
#[test]
fn codemods_never_panics() {
    let cases = [
        ("nginx-groups", "deploy/nginx.conf"),
        ("nginx-protocols", "deploy/nginx.conf"),
        ("sshd-kex", "etc/ssh/sshd_config"),
        ("go-curve-preferences", "server/tls.go"),
        ("node-ecdh-curve", "src/server.ts"),
    ];
    let control = Control::defaults();
    for (i, (dir, path)) in cases.into_iter().enumerate() {
        let before = PathBuf::from(format!("tests/fixtures/fix/{dir}/before"));
        // The other files of the fixture (go.mod, .nvmrc) stay as they are.
        let mut files: Vec<(String, Vec<u8>)> = vec![];
        for rel in ["go.mod", ".nvmrc", path] {
            let p = root().join(&before).join(rel);
            if p.exists() {
                files.push((rel.to_string(), std::fs::read(p).unwrap()));
            }
        }
        // The number of edits made: Ok(Some) gives a patch, Err a refusal.
        let fix = |b: &[u8]| -> usize {
            let mut fs: Vec<(&str, &[u8])> =
                files.iter().map(|(p, b)| (p.as_str(), &b[..])).collect();
            fs.last_mut().unwrap().1 = b;
            let tree = Mem::new(&fs);
            let r = scan(&tree, &control, AS_OF);
            let cx = Context {
                scan: &r,
                ont: &control.ontology,
                min_category: control.min_category,
            };
            let source = text(b);
            let mut made = 0;
            for f in r.findings.iter().filter(|f| f.path == path) {
                let Some(c) = codemod_for(f) else { continue };
                if let Ok(Some(e)) = edit(c, f, &source, &cx) {
                    unified(path, &source, &apply(&source, &e));
                    made += 1;
                }
            }
            made
        };
        let seed = files.last().unwrap().1.clone();
        assert!(fix(&seed) > 0, "{dir}: the seed gives no patch");
        run(dir, 100 + i as u64, &[seed], &|b| {
            fix(b);
        });
    }
    // A group list with an empty entry cannot be read: the codemod refuses and makes no patch.
    let bad = "server {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519::P-256;\n}\n";
    let tree = Mem::new(&[("deploy/nginx.conf", bad.as_bytes())]);
    let r = scan(&tree, &control, AS_OF);
    let cx = Context {
        scan: &r,
        ont: &control.ontology,
        min_category: control.min_category,
    };
    let refused: Vec<Result<bool, String>> = r
        .findings
        .iter()
        .filter_map(|f| codemod_for(f).map(|c| edit(c, f, bad, &cx).map(|e| e.is_some())))
        .collect();
    assert!(
        !refused.is_empty() && refused.iter().all(Result::is_err),
        "{refused:?}"
    );
}
