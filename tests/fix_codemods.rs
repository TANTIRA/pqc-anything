//! Codemods: each one turns a fixture into its expected file, refuses what it cannot edit safely,
//! and does nothing when the list already offers a PQC group.
use pqc_anything::config::{Control, load_control};
use pqc_anything::fix::codemods::{
    Codemod, Context, apply, codemod_for, edit, group_for, name, warning,
};
use pqc_anything::model::{Finding, Kind};
use pqc_anything::scan::{ScanResult, scan};
use pqc_anything::tree::open_dir;
use std::path::{Path, PathBuf};

const AS_OF: &str = "2026-12-04";

fn fixture(name: &str, side: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fix")
        .join(name)
        .join(side)
}

fn scan_dir(dir: &Path) -> (ScanResult, Control) {
    let tree = open_dir(dir).unwrap();
    let control = load_control(&*tree, None).unwrap();
    (scan(&*tree, &control, AS_OF), control)
}

/// A tree of one file under an asset `web` that covers everything.
fn one_file(path: &str, text: &str) -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    for (p, t) in [
        (
            ".pqc-anything/config.yaml",
            "assets:\n  - name: web\n    paths: [\"**\"]\n",
        ),
        (path, text),
    ] {
        let f = td.path().join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, t).unwrap();
    }
    td
}

fn capability<'a>(r: &'a ScanResult, rule: &str) -> &'a Finding {
    let all: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.kind == Kind::Capability && f.rule == rule)
        .collect();
    assert!(!all.is_empty(), "{rule}: no finding");
    all[0]
}

/// Scans one file and runs the codemod `codemod_for` picks for its capability finding.
fn edit_text(path: &str, text: &str, rule: &str, min: u8) -> Result<Option<String>, String> {
    let td = one_file(path, text);
    let (r, control) = scan_dir(td.path());
    let f = capability(&r, rule);
    let c = codemod_for(f).expect("a codemod for this finding");
    let cx = Context {
        scan: &r,
        ont: &control.ontology,
        min_category: min,
    };
    edit(c, f, text, &cx).map(|e| e.map(|e| apply(text, &e)))
}

fn nginx(directive: &str) -> Result<Option<String>, String> {
    edit_text("deploy/nginx.conf", directive, "tls-groups", 3)
}

#[test]
fn each_nginx_and_sshd_fixture_becomes_its_expected_file() {
    for (fx, file, rule) in [
        ("nginx-groups", "deploy/nginx.conf", "tls-groups"),
        ("nginx-protocols", "deploy/nginx.conf", "tls-protocols"),
        ("sshd-kex", "etc/ssh/sshd_config", "ssh-kex"),
    ] {
        let before = fixture(fx, "before");
        let (r, control) = scan_dir(&before);
        let f = capability(&r, rule);
        let c = codemod_for(f).unwrap();
        assert_eq!(name(c), fx);
        let text = std::fs::read_to_string(before.join(file)).unwrap();
        let cx = Context {
            scan: &r,
            ont: &control.ontology,
            min_category: control.min_category_for(control.asset_of(file)),
        };
        let e = edit(c, f, &text, &cx).unwrap().expect("an edit");
        let expected = std::fs::read(fixture(fx, "after").join(file)).unwrap();
        assert_eq!(apply(&text, &e).into_bytes(), expected, "{fx}");
        assert_eq!(e.adds.is_some(), rule != "tls-protocols", "{fx}");
        // The other files of the tree are the same on both sides.
        let cfg = ".pqc-anything/config.yaml";
        assert_eq!(
            std::fs::read(before.join(cfg)).unwrap(),
            std::fs::read(fixture(fx, "after").join(cfg)).unwrap()
        );
    }
}

#[test]
fn the_nginx_groups_fixture_keeps_crlf_tabs_and_has_no_final_newline() {
    let b = std::fs::read(fixture("nginx-groups", "before").join("deploy/nginx.conf")).unwrap();
    assert!(b.windows(3).any(|w| w == b"\r\n\t"));
    assert_eq!(b.last(), Some(&b'}'));
    assert!(!b.ends_with(b"\n"));
}

#[test]
fn the_group_follows_the_minimum_category() {
    let o = pqc_anything::ontology::Ontology::embedded();
    for min in [1, 3] {
        assert_eq!(
            group_for(Codemod::NginxGroups, &o, min),
            Some(("X25519MLKEM768", "X25519MLKEM768"))
        );
    }
    assert_eq!(
        group_for(Codemod::NginxGroups, &o, 5),
        Some(("MLKEM1024", "ML-KEM-1024"))
    );
    assert_eq!(
        group_for(Codemod::SshdKex, &o, 3),
        Some(("mlkem768x25519-sha256", "mlkem768x25519-sha256"))
    );
    assert_eq!(group_for(Codemod::SshdKex, &o, 5), None);
    assert_eq!(group_for(Codemod::NginxProtocols, &o, 1), None);
}

#[test]
fn a_higher_minimum_adds_mlkem1024_and_an_unreachable_one_is_an_error() {
    let t = "ssl_ecdh_curve X25519;";
    assert_eq!(
        edit_text("deploy/nginx.conf", t, "tls-groups", 5)
            .unwrap()
            .unwrap(),
        "ssl_ecdh_curve MLKEM1024:X25519;"
    );
    let e = edit_text(
        "etc/ssh/sshd_config",
        "KexAlgorithms curve25519-sha256\n",
        "ssh-kex",
        5,
    )
    .unwrap_err();
    assert!(e.contains("minimum category 5"), "{e}");
}

#[test]
fn quotes_and_ssl_conf_command() {
    assert_eq!(
        nginx("ssl_conf_command Groups X25519;").unwrap().unwrap(),
        "ssl_conf_command Groups X25519MLKEM768:X25519;"
    );
    assert_eq!(
        nginx("ssl_conf_command Curves 'X25519:P-256';")
            .unwrap()
            .unwrap(),
        "ssl_conf_command Curves 'X25519MLKEM768:X25519:P-256';"
    );
    assert_eq!(
        nginx("ssl_ecdh_curve \"X25519\";").unwrap().unwrap(),
        "ssl_ecdh_curve \"X25519MLKEM768:X25519\";"
    );
}

#[test]
fn protocols_and_sshd_edge_forms() {
    let p = |t: &str| edit_text("deploy/nginx.conf", t, "tls-protocols", 3);
    assert_eq!(
        p("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;").unwrap().unwrap(),
        "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;"
    );
    let k = |t: &str| edit_text("etc/ssh/sshd_config", t, "ssh-kex", 3);
    assert_eq!(
        k("KexAlgorithms=curve25519-sha256\r\n").unwrap().unwrap(),
        "KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256\r\n"
    );
    assert_eq!(
        k("  KexAlgorithms \"curve25519-sha256\"").unwrap().unwrap(),
        "  KexAlgorithms \"mlkem768x25519-sha256,curve25519-sha256\""
    );
}

#[test]
fn what_a_codemod_refuses() {
    let e = edit_text(
        "etc/ssh/sshd_config",
        "KexAlgorithms +curve25519-sha256\n",
        "ssh-kex",
        3,
    )
    .unwrap_err();
    assert!(e.contains("built-in default"), "{e}");
    let e = nginx("ssl_conf_command Groups *X25519/P-256;").unwrap_err();
    assert!(e.contains("tuple syntax"), "{e}");
    let e = nginx("ssl_ecdh_curve $curves;").unwrap_err();
    assert!(e.contains("cannot read"), "{e}");
    let e = nginx("ssl_ecdh_curve X25519; ssl_ecdh_curve X25519;").unwrap_err();
    assert!(e.contains("ambiguous"), "{e}");
    let e = nginx("ssl_ecdh_curve X25519 P-256;").unwrap_err();
    assert!(e.contains("several"), "{e}");
}

#[test]
fn a_list_that_already_offers_a_pqc_group_is_left_alone() {
    for t in [
        "ssl_ecdh_curve X25519:X25519MLKEM768;",
        "ssl_ecdh_curve X25519MLKEM768:X25519;",
    ] {
        assert_eq!(nginx(t), Ok(None), "{t}");
    }
    // Added by a codemod, then fixed again: the same result.
    let once = nginx("ssl_ecdh_curve X25519;").unwrap().unwrap();
    assert_eq!(nginx(&once), Ok(None));
    let k = edit_text(
        "etc/ssh/sshd_config",
        "KexAlgorithms mlkem768x25519-sha256\n",
        "ssh-kex",
        3,
    );
    assert_eq!(k, Ok(None));
}

#[test]
fn no_codemod_for_legacy_uses_or_python() {
    let td = one_file(
        "svc/main.go",
        "package main\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc f() {\n\t_, _ = rsa.GenerateKey(rand.Reader, 2048)\n}\n",
    );
    std::fs::write(
        td.path().join("svc/t.py"),
        "import ssl\nc = ssl.SSLContext()\nc.set_ecdh_curve('prime256v1')\n",
    )
    .unwrap();
    let (r, _) = scan_dir(td.path());
    assert!(r.findings.iter().any(|f| f.kind == Kind::LegacyUse));
    assert!(r.findings.iter().any(|f| f.matched == "set_ecdh_curve"));
    for f in &r.findings {
        assert_eq!(codemod_for(f), None, "{} {}", f.rule, f.path);
    }
}

#[test]
fn nginx_and_sshd_warn_about_the_syntax_check() {
    assert!(warning(Codemod::NginxGroups).unwrap().contains("nginx -t"));
    assert!(
        warning(Codemod::NginxProtocols)
            .unwrap()
            .contains("nginx -t")
    );
    assert!(warning(Codemod::SshdKex).unwrap().contains("sshd -t"));
}
