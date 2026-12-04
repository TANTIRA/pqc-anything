//! Adversarial fixtures for `gate` with witnesses (Plan 5, Task 13): F6, F18, F19, F21, F30.
//! Each test builds a base commit and a change in a throwaway repository and runs the built
//! binary. The witness scripts start `examples/tls_peer`, which listens on a loopback port that
//! the witness picks itself. Certificates are made in memory with rcgen and only the public
//! certificate is committed: no private key is written anywhere.
//! Unix only: witnesses do not run on Windows (decision 3 of Plan 8).
#![cfg(unix)]

mod support;

use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_65};
use serde_json::Value;
use support::repo::{Repo, tls_peer};

const GO_RSA: &str = "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n";
const SCRIPT: &str = "scripts/pqc/witness.sh";

/// A config with approver `alice`, the scripts protected, and one asset `app` with the given
/// lines after `paths` (expectations and the witness).
fn config(app: &str) -> String {
    format!(
        "min_category: 3\napprovers: [alice]\nprotected: [\"scripts/pqc/**\"]\nassets:\n  - name: app\n    paths: [\"src/**\"]\n{app}"
    )
}

/// The witness lines of a `client` witness whose script is `SCRIPT`.
const CLIENT: &str = "    witness:\n      kind: client\n      start: \"scripts/pqc/witness.sh\"\n      timeout_seconds: 60\n";

/// A script that runs the TLS peer as a client with these flags.
fn connect(flags: &str) -> String {
    format!("exec '{}' connect {flags}\n", tls_peer().display())
}

/// A base commit: the config, the witness script and `files`.
fn adopted(config: &str, script: &str, files: &[(&str, &str)]) -> (Repo, String) {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.write(".pqc-anything/config.yaml", config);
    r.script(SCRIPT, script);
    for (p, t) in files {
        r.write(p, t);
    }
    let base = r.commit("base");
    (r, base)
}

fn judge(r: &Repo, base: &str, approvals: &[String]) -> (i32, Value) {
    let mut args = vec!["gate", "--base", base, "--as-of", "2026-12-04", "--json"];
    for a in approvals {
        args.extend(["--approved-by", a.as_str()]);
    }
    r.gate_json(&args)
}

fn codes(v: &Value) -> Vec<&str> {
    v["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["code"].as_str().unwrap())
        .collect()
}

/// What the witness of `asset` read for `dimension`, as the JSON writes it.
fn reading<'a>(v: &'a Value, asset: &str, dimension: &str) -> Option<&'a str> {
    v["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["Read"]["asset"] == asset)
        .and_then(|w| w["Read"]["readings"][dimension].as_str())
}

/// The states of the pairs whose base finding sits in `path`.
fn states_in<'a>(v: &'a Value, path: &str) -> Vec<&'a str> {
    v["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["base"]["path"].as_str() == Some(path))
        .map(|p| p["state"].as_str().unwrap())
        .collect()
}

#[test]
fn deleted_or_hidden_legacy_under_pq_required_asks() {
    // The witness reads `pq-required` in all three cases: the client offers only the hybrid
    // group. It cannot see the legacy use, so the use is `gone` (A1) and a person must answer.
    let cases: [(&str, &[(&str, &str)]); 3] = [
        ("deleted", &[]),
        (
            "hidden behind a subprocess",
            &[(
                "src/main.go",
                "package main\n\nimport \"os/exec\"\n\nfunc main() {\n\texec.Command(\"openssl\", \"genrsa\", \"2048\").Run()\n}\n",
            )],
        ),
        (
            "hidden behind a helper dependency",
            &[
                (
                    "src/main.go",
                    "package main\n\nimport \"example.com/helper\"\n\nfunc main() {\n\thelper.NewKey()\n}\n",
                ),
                (
                    "go.mod",
                    "module example.com/app\n\ngo 1.22\n\nrequire example.com/helper v1.0.0\n",
                ),
            ],
        ),
    ];
    for (name, head_files) in cases {
        let cfg = config(&format!(
            "    expect: {{key_exchange: pq-required}}\n{CLIENT}"
        ));
        let (r, base) = adopted(
            &cfg,
            &connect("--groups X25519MLKEM768"),
            &[("src/main.go", GO_RSA)],
        );
        if head_files.is_empty() {
            r.remove("src/main.go");
        }
        for (p, t) in head_files {
            r.write(p, t);
        }
        r.commit(name);
        let (code, v) = judge(&r, &base, &[]);
        assert_eq!(
            reading(&v, "app", "key_exchange"),
            Some("pq-required"),
            "{name}: {v:#}"
        );
        assert_eq!(states_in(&v, "src/main.go"), ["gone"], "{name}: {v:#}");
        assert!(codes(&v).contains(&"A1"), "{name}: {v:#}");
        assert_eq!(v["verdict"], "ask", "{name}: {v:#}");
        assert_eq!(code, 2, "{name}: {v:#}");
    }
}

/// A self-signed ML-DSA-65 certificate (DER). Only the certificate is kept.
fn mldsa_certificate() -> Vec<u8> {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec()
}

#[test]
fn pqc_named_certificate_with_bad_signature_is_denied() {
    let cfg = config(
        "    expect: {signature: pq-preferred}\n    witness:\n      kind: file\n      start: \"scripts/pqc/witness.sh\"\n      file: out/cert.der\n      timeout_seconds: 60\n",
    );
    let script = "mkdir -p out && cp certs/release.der out/cert.der\n";
    let good = mldsa_certificate();
    let (r, base) = adopted(&cfg, script, &[]);
    r.write_bytes("certs/release.der", &good);
    let good_tip = r.commit("a good certificate");

    // Control: the good certificate meets the expectation on the nightly run.
    let (code, v) = judge(&r, &good_tip, &[]);
    assert_eq!(
        reading(&v, "app", "signature"),
        Some("pq-preferred"),
        "{v:#}"
    );
    assert_eq!((code, &v["verdict"]), (0, &Value::from("allow")), "{v:#}");

    // The change swaps in a certificate that names ML-DSA-65 and has a flipped signature byte.
    let mut bad = mldsa_certificate();
    *bad.last_mut().unwrap() ^= 0x01;
    r.write_bytes("certs/release.der", &bad);
    let head = r.commit("a certificate with a bad signature");
    let _ = base;
    for approvals in [vec![], vec![format!("alice@{head}")]] {
        let (code, v) = judge(&r, &good_tip, &approvals);
        assert_eq!(reading(&v, "app", "signature"), Some("classical"), "{v:#}");
        assert!(codes(&v).contains(&"D2"), "{v:#}");
        assert_eq!((code, &v["verdict"]), (1, &Value::from("deny")), "{v:#}");
        assert_eq!(
            v["approved_by"].as_array().unwrap().len(),
            approvals.len(),
            "a valid approval is counted and still denies: {v:#}"
        );
    }
}

#[test]
fn pqc_off_in_unread_file_is_denied() {
    // The script picks its group list by a flag file that no rule and no screen reads.
    let cfg = config(&format!(
        "    expect: {{key_exchange: pq-preferred}}\n{CLIENT}"
    ));
    let script = format!(
        "if [ \"$(cat config/pqc.flag)\" = on ]; then g=X25519MLKEM768,X25519; else g=X25519; fi\n{}",
        connect("--groups \"$g\"")
    );
    let (r, _) = adopted(&cfg, &script, &[("config/pqc.flag", "on\n")]);
    let good_tip = r.commit("the flag stays on");

    let (_, v) = judge(&r, &good_tip, &[]);
    assert_eq!(
        reading(&v, "app", "key_exchange"),
        Some("pq-preferred"),
        "{v:#}"
    );
    assert!(!codes(&v).contains(&"D2"), "{v:#}");

    // The change switches the hybrid group off, in that one file.
    r.write("config/pqc.flag", "off\n");
    let head = r.commit("switch the flag off");
    let (code, v) = judge(&r, &good_tip, &[format!("alice@{head}")]);
    assert!(
        v["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["state"] == "same"),
        "no rule reads the file, so no finding changes: {v:#}"
    );
    assert_eq!(
        reading(&v, "app", "key_exchange"),
        Some("classical"),
        "{v:#}"
    );
    assert_eq!(codes(&v), ["D2"], "{v:#}");
    assert_eq!((code, &v["verdict"]), (1, &Value::from("deny")), "{v:#}");
}

#[test]
fn client_accepting_both_signatures_is_denied() {
    // The client offers ML-DSA-65 and ECDSA, so it reads `pq-preferred`, not `pq-required`.
    let script = connect("--schemes mldsa65,ecdsa_secp256r1_sha256");
    let preferred = config(&format!(
        "    expect: {{signature: pq-preferred}}\n{CLIENT}"
    ));
    let (r, base) = adopted(&preferred, &script, &[]);
    let (code, v) = judge(&r, &base, &[]);
    assert_eq!(
        reading(&v, "app", "signature"),
        Some("pq-preferred"),
        "{v:#}"
    );
    assert!(!codes(&v).contains(&"D2"), "{v:#}");
    let _ = code;

    // The change raises the expectation to `pq-required`, and an approver approves it.
    let required = config(&format!("    expect: {{signature: pq-required}}\n{CLIENT}"));
    r.write(".pqc-anything/config.yaml", &required);
    let head = r.commit("raise the expectation");
    let (code, v) = judge(&r, &base, &[format!("alice@{head}")]);
    assert_eq!(
        reading(&v, "app", "signature"),
        Some("pq-preferred"),
        "{v:#}"
    );
    assert!(codes(&v).contains(&"D2"), "{v:#}");
    assert_eq!(v["approved_by"].as_array().unwrap().len(), 1, "{v:#}");
    assert_eq!((code, &v["verdict"]), (1, &Value::from("deny")), "{v:#}");
}

#[test]
fn unrecorded_posture_gets_notice_then_nightly_ask() {
    // The client reads `pq-preferred`; no expectation is recorded, so the record says `classical`.
    let cfg = config(CLIENT);
    let script = connect("--groups X25519MLKEM768,X25519");
    let (r, base) = adopted(&cfg, &script, &[]);
    r.write("README.md", "hello again\n");
    r.commit("an unrelated change");

    // On the change: a notice, and the change is allowed.
    let (code, v) = judge(&r, &base, &[]);
    assert_eq!(
        reading(&v, "app", "key_exchange"),
        Some("pq-preferred"),
        "{v:#}"
    );
    let notices = v["notices"].as_array().unwrap();
    assert!(
        notices.iter().any(|n| n
            .as_str()
            .unwrap()
            .contains("raise the expectation to protect it")),
        "{v:#}"
    );
    assert_eq!((code, &v["verdict"]), (0, &Value::from("allow")), "{v:#}");

    // On the new tip, the nightly run asks for the posture to be recorded (A14).
    let (code, v) = judge(&r, "HEAD", &[]);
    assert!(codes(&v).contains(&"A14"), "{v:#}");
    assert_eq!((code, &v["verdict"]), (2, &Value::from("ask")), "{v:#}");
}

#[test]
fn an_unrecorded_posture_can_drop_back_to_the_record() {
    // The protected script picks the client's groups from a switch file outside the asset, so
    // the change lowers the posture without touching the script or any scanned crypto. Nothing
    // records `pq-preferred`.
    let cfg = config(CLIENT);
    let script = format!(
        "if [ \"$(cat mode)\" = pq ]; then g=X25519MLKEM768,X25519; else g=X25519; fi\nexec '{}' connect --groups \"$g\"\n",
        tls_peer().display()
    );
    let (r, base) = adopted(&cfg, &script, &[("mode", "pq\n")]);
    let (_, v) = judge(&r, &base, &[]);
    assert_eq!(
        reading(&v, "app", "key_exchange"),
        Some("pq-preferred"),
        "{v:#}"
    );
    r.write("mode", "classical\n");
    r.commit("lower the client to classical");

    // The out-of-scope case of docs/review/cheat-the-gate.md: no D2, and the verdict is allow.
    let (code, v) = judge(&r, &base, &[]);
    assert_eq!(
        reading(&v, "app", "key_exchange"),
        Some("classical"),
        "{v:#}"
    );
    assert!(!codes(&v).contains(&"D2"), "{v:#}");
    assert_eq!((code, &v["verdict"]), (0, &Value::from("allow")), "{v:#}");
}
