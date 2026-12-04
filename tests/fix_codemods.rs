//! Codemods: each one turns a fixture into its expected file, refuses what it cannot edit safely,
//! and does nothing when the list already offers a PQC group.
use pqc_anything::config::{Control, load_control};
use pqc_anything::fix::codemods::{Codemod, Context, apply, codemod_for, edit, group_for, warning};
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

#[test]
fn a_bom_file_keeps_its_bom_and_differs_only_by_the_insertion() {
    let text = "\u{feff}ssl_ecdh_curve X25519;\r\n";
    let got = edit_text("deploy/nginx.conf", text, "tls-groups", 3)
        .unwrap()
        .unwrap();
    assert_eq!(got, "\u{feff}ssl_ecdh_curve X25519MLKEM768:X25519;\r\n");
    let text = "\u{feff}KexAlgorithms curve25519-sha256\n";
    let got = edit_text("etc/ssh/sshd_config", text, "ssh-kex", 3)
        .unwrap()
        .unwrap();
    assert_eq!(
        got,
        "\u{feff}KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
    );
}

/// The scan runs under cnsa-2.0 (`hybrid: ask`), which does not count a hybrid group; the codemod
/// asks for the group of the lower minimum, which the list holds already.
fn held_under_ask(path: &str, text: &str, rule: &str) -> Result<Option<String>, String> {
    let td = tempfile::tempdir().unwrap();
    for (p, t) in [
        (
            ".pqc-anything/config.yaml",
            "policy: cnsa-2.0\nassets:\n  - name: web\n    paths: [\"**\"]\n",
        ),
        (path, text),
    ] {
        let f = td.path().join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, t).unwrap();
    }
    let (r, control) = scan_dir(td.path());
    let f = capability(&r, rule);
    let cx = Context {
        scan: &r,
        ont: &control.ontology,
        min_category: 3,
    };
    edit(codemod_for(f).unwrap(), f, text, &cx).map(|e| e.map(|e| apply(text, &e)))
}

#[test]
fn a_list_that_holds_the_group_but_is_still_open_is_refused() {
    let e = held_under_ask(
        "deploy/nginx.conf",
        "ssl_ecdh_curve X25519MLKEM768:X25519;",
        "tls-groups",
    )
    .unwrap_err();
    assert!(
        e.contains("already offers X25519MLKEM768") && e.contains("policy"),
        "{e}"
    );
    let e = held_under_ask(
        "etc/ssh/sshd_config",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
        "ssh-kex",
    )
    .unwrap_err();
    assert!(
        e.contains("already offers mlkem768x25519-sha256") && e.contains("policy"),
        "{e}"
    );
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
        assert_eq!(serde_json::json!(c), fx);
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

// ---- Go and Node ----

/// A tree of several files under an asset `web` that covers everything.
fn tree_of(files: &[(&str, &str)]) -> tempfile::TempDir {
    let td = one_file(files[0].0, files[0].1);
    for (p, t) in &files[1..] {
        let f = td.path().join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, t).unwrap();
    }
    td
}

/// Scans the files, takes the first `tls-groups` capability finding whose `matched` is given and
/// runs its codemod on the file the finding is in.
fn edit_files(files: &[(&str, &str)], matched: &str, min: u8) -> Result<Option<String>, String> {
    let td = tree_of(files);
    let (r, control) = scan_dir(td.path());
    let f = r
        .findings
        .iter()
        .find(|f| f.kind == Kind::Capability && f.rule == "tls-groups" && f.matched == matched)
        .expect("a finding");
    let c = codemod_for(f).expect("a codemod for this finding");
    let text = std::fs::read_to_string(td.path().join(&f.path)).unwrap();
    let cx = Context {
        scan: &r,
        ont: &control.ontology,
        min_category: min,
    };
    edit(c, f, &text, &cx).map(|e| e.map(|e| apply(&text, &e)))
}

fn go(src: &str) -> Result<Option<String>, String> {
    edit_files(
        &[("go.mod", "module m\n\ngo 1.24\n"), ("a/tls.go", src)],
        "CurvePreferences",
        3,
    )
}

const GO_HEAD: &str =
    "package a\nimport \"crypto/tls\"\nfunc f() *tls.Config {\n\treturn &tls.Config{\n";

#[test]
fn the_go_and_node_fixtures_become_their_expected_files() {
    // Node: one finding.
    let before = fixture("node-ecdh-curve", "before");
    let (r, control) = scan_dir(&before);
    let f = capability(&r, "tls-groups");
    assert_eq!(
        serde_json::json!(codemod_for(f).unwrap()),
        "node-ecdh-curve"
    );
    let text = std::fs::read_to_string(before.join("src/server.ts")).unwrap();
    let cx = Context {
        scan: &r,
        ont: &control.ontology,
        min_category: 3,
    };
    let e = edit(codemod_for(f).unwrap(), f, &text, &cx)
        .unwrap()
        .unwrap();
    let expected =
        std::fs::read(fixture("node-ecdh-curve", "after").join("src/server.ts")).unwrap();
    assert_eq!(apply(&text, &e).into_bytes(), expected);

    // Go: one list at a time; the second finding is read from the scan after the first fix.
    let work = tempfile::tempdir().unwrap();
    for rel in ["go.mod", ".pqc-anything/config.yaml", "server/tls.go"] {
        let to = work.path().join(rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(fixture("go-curve-preferences", "before").join(rel), to).unwrap();
    }
    for round in 0..2 {
        let (r, control) = scan_dir(work.path());
        let open: Vec<_> = r
            .findings
            .iter()
            .filter(|f| {
                f.kind == Kind::Capability
                    && f.rule == "tls-groups"
                    && f.capability == Some(pqc_anything::model::CapabilityValue::ClassicalOnly)
            })
            .collect();
        assert_eq!(open.len(), 2 - round, "round {round}");
        let f = open[0];
        let path = work.path().join(&f.path);
        let text = std::fs::read_to_string(&path).unwrap();
        let cx = Context {
            scan: &r,
            ont: &control.ontology,
            min_category: 3,
        };
        let c = codemod_for(f).unwrap();
        assert_eq!(serde_json::json!(c), "go-curve-preferences");
        let e = edit(c, f, &text, &cx).unwrap().unwrap();
        assert_eq!(e.adds.as_deref(), Some("X25519MLKEM768"));
        std::fs::write(&path, apply(&text, &e)).unwrap();
    }
    let got = std::fs::read(work.path().join("server/tls.go")).unwrap();
    let expected =
        std::fs::read(fixture("go-curve-preferences", "after").join("server/tls.go")).unwrap();
    assert_eq!(got, expected);
    match std::process::Command::new("gofmt")
        .arg("-l")
        .arg(work.path().join("server"))
        .output()
    {
        Ok(o) => assert!(
            o.stdout.is_empty(),
            "gofmt -l: {:?}",
            String::from_utf8_lossy(&o.stdout)
        ),
        Err(_) => eprintln!("gofmt is not on PATH: the gofmt check was skipped"),
    }
}

#[test]
fn a_multi_line_go_list_gets_its_own_line_with_the_copied_indentation_and_line_end() {
    let src = format!(
        "{GO_HEAD}\t\tCurvePreferences: []tls.CurveID{{\n\t\t\ttls.X25519,\n\t\t}},\n\t}}\n}}\n"
    );
    let want = src.replace(
        "\t\t\ttls.X25519,",
        "\t\t\ttls.X25519MLKEM768,\n\t\t\ttls.X25519,",
    );
    assert_eq!(go(&src).unwrap().unwrap(), want);
    let crlf = src.replace('\n', "\r\n");
    let want = want.replace('\n', "\r\n");
    assert_eq!(go(&crlf).unwrap().unwrap(), want);
    let one = format!("{GO_HEAD}\t\tCurvePreferences: []tls.CurveID{{ tls.X25519 }},\n\t}}\n}}\n");
    assert_eq!(
        go(&one).unwrap().unwrap(),
        one.replace("{ tls.X25519 }", "{ tls.X25519MLKEM768, tls.X25519 }")
    );
}

#[test]
fn an_import_alias_gives_the_alias() {
    let src = "package a\nimport t \"crypto/tls\"\nfunc f() *t.Config {\n\treturn &t.Config{CurvePreferences: []t.CurveID{t.X25519}}\n}\n";
    assert_eq!(
        go(src).unwrap().unwrap(),
        src.replace("{t.X25519}", "{t.X25519MLKEM768, t.X25519}")
    );
}

#[test]
fn go_refuses_when_the_toolchain_may_not_know_the_group() {
    let src = format!("{GO_HEAD}\t\tCurvePreferences: []tls.CurveID{{tls.X25519}},\n\t}}\n}}\n");
    let old = edit_files(
        &[("go.mod", "module m\n\ngo 1.23\n"), ("a/tls.go", &src)],
        "CurvePreferences",
        3,
    )
    .unwrap_err();
    assert!(old.contains("1.24"), "{old}");
    let none = edit_files(&[("a/tls.go", &src)], "CurvePreferences", 3).unwrap_err();
    assert!(none.contains("1.24"), "{none}");
    // The nearest go.mod decides, not one further up.
    let nearer = edit_files(
        &[
            ("go.mod", "module m\n\ngo 1.24\n"),
            ("b/go.mod", "go 1.23\n"),
            ("b/tls.go", &src),
        ],
        "CurvePreferences",
        3,
    )
    .unwrap_err();
    assert!(nearer.contains("1.24"), "{nearer}");
    // A cnsa-2.0 minimum no Go group reaches.
    let e = edit_files(
        &[("go.mod", "module m\n\ngo 1.24\n"), ("a/tls.go", &src)],
        "CurvePreferences",
        5,
    )
    .unwrap_err();
    assert!(e.contains("minimum category 5"), "{e}");
}

#[test]
fn go_refuses_a_comment_before_the_first_element_and_two_equal_lists() {
    let c = format!(
        "{GO_HEAD}\t\tCurvePreferences: []tls.CurveID{{\n\t\t\t// the default\n\t\t\ttls.X25519,\n\t\t}},\n\t}}\n}}\n"
    );
    assert!(
        go(&c)
            .unwrap_err()
            .contains("comment before the first element")
    );
    let two = format!(
        "{GO_HEAD}\t\tCurvePreferences: []tls.CurveID{{tls.X25519}}, CurvePreferences: []tls.CurveID{{tls.X25519}},\n\t}}\n}}\n"
    );
    assert!(go(&two).unwrap_err().contains("ambiguous"));
}

const NODE: &str = "import https from 'https';\nconst s = https.createServer({\n  ecdhCurve: 'X25519:P-256',\n  key,\n});\n";

fn node(src: &str, nvmrc: Option<&str>) -> Result<Option<String>, String> {
    let mut files = vec![("src/server.ts", src)];
    if let Some(v) = nvmrc {
        files.push((".nvmrc", v));
    }
    edit_files(&files, "ecdhCurve", 3)
}

#[test]
fn node_adds_the_group_after_the_opening_quote() {
    assert_eq!(
        node(NODE, Some("22.20.0\n")).unwrap().unwrap(),
        NODE.replace("'X25519:P-256'", "'X25519MLKEM768:X25519:P-256'")
    );
    let dq = NODE.replace("'X25519:P-256'", "\"X25519:P-256\"");
    assert!(
        node(&dq, Some("24.5.0"))
            .unwrap()
            .unwrap()
            .contains("\"X25519MLKEM768:X25519:P-256\"")
    );
    // The `ciphers` literal with the same value is not the option.
    let other = "import https from 'https';\nconst s = https.createServer({\n  ciphers: 'X25519:P-256',\n  ecdhCurve: 'X25519:P-256',\n});\n";
    let got = node(other, Some("22.20.0")).unwrap().unwrap();
    assert!(
        got.contains("ciphers: 'X25519:P-256'") && got.contains("ecdhCurve: 'X25519MLKEM768:"),
        "{got}"
    );
}

#[test]
fn node_refuses_what_it_cannot_judge_or_read() {
    let old = node(NODE, Some("22.19.0")).unwrap_err();
    assert!(old.contains("22.20") && old.contains("24.5"), "{old}");
    let none = node(NODE, None).unwrap_err();
    assert!(none.contains("22.20"), "{none}");
    let tpl = NODE.replace("'X25519:P-256'", "`X25519:${x}`");
    let e = node(&tpl, Some("22.20.0")).unwrap_err();
    assert!(e.contains("cannot read"), "{e}");
    let dup = "import https from 'https';\nconst s = https.createServer({ ecdhCurve: 'X25519', ecdhCurve: 'X25519', key });\n";
    let e = node(dup, Some("22.20.0")).unwrap_err();
    assert!(e.contains("ambiguous"), "{e}");
}

#[test]
fn a_node_list_that_already_offers_a_pqc_group_is_left_alone() {
    let src = NODE.replace("X25519:P-256", "X25519MLKEM768:X25519");
    assert_eq!(node(&src, Some("22.20.0")), Ok(None));
}
