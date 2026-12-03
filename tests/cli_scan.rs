fn bin() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
}

#[test]
fn prints_its_version() {
    let out = bin().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "pqc-anything 0.1.0"
    );
}
