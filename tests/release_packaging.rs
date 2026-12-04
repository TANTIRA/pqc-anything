//! The crates.io, npm and MCP Registry packaging of decision 18 of Plan 8.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MCP_NAME: &str = "io.github.TANTIRA/pqc-anything";

/// Rust target, npm `os`, npm `cpu`, package name.
const PLATFORMS: [(&str, &str, &str, &str); 5] = [
    (
        "x86_64-unknown-linux-gnu",
        "linux",
        "x64",
        "pqc-anything-linux-x64",
    ),
    (
        "aarch64-unknown-linux-gnu",
        "linux",
        "arm64",
        "pqc-anything-linux-arm64",
    ),
    (
        "aarch64-apple-darwin",
        "darwin",
        "arm64",
        "pqc-anything-darwin-arm64",
    ),
    (
        "x86_64-apple-darwin",
        "darwin",
        "x64",
        "pqc-anything-darwin-x64",
    ),
    // npm's spam check refused the name pqc-anything-win32-x64.
    (
        "x86_64-pc-windows-msvc",
        "win32",
        "x64",
        "pqc-anything-windows-x64",
    ),
];

fn json(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn node() -> bool {
    let found = Command::new("node").arg("--version").output().is_ok();
    if !found {
        eprintln!("SKIPPED: node is not on PATH");
    }
    found
}

#[test]
fn server_json_points_at_the_npm_package() {
    let s = json(&Path::new(ROOT).join("server.json"));
    assert_eq!(s["name"], MCP_NAME);
    assert_eq!(s["version"], VERSION);
    assert!(s["description"].as_str().unwrap().len() <= 100);
    let p = s["packages"].as_array().unwrap();
    assert_eq!(p.len(), 1);
    let p = &p[0];
    assert_eq!(p["registryType"], "npm");
    assert_eq!(p["identifier"], "pqc-anything");
    assert_eq!(p["version"], VERSION);
    assert_eq!(p["runtimeHint"], "npx");
    assert_eq!(p["transport"]["type"], "stdio");
    assert_eq!(
        p["packageArguments"],
        serde_json::json!([{"type": "positional", "value": "mcp"}])
    );
    let npm = json(&Path::new(ROOT).join("npm/package.json"));
    assert_eq!(npm["version"], VERSION);
    assert_eq!(npm["mcpName"], MCP_NAME);
}

#[test]
fn npm_script_writes_six_packages() {
    if !node() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("bin");
    let out = d.path().join("out");
    for (target, os, _, _) in PLATFORMS {
        let exe = if os == "win32" {
            "pqc-anything.exe"
        } else {
            "pqc-anything"
        };
        std::fs::create_dir_all(bin.join(target)).unwrap();
        std::fs::write(bin.join(target).join(exe), target).unwrap();
    }
    let st = Command::new("node")
        .arg(Path::new(ROOT).join("scripts/npm-packages.mjs"))
        .args(["9.8.7".as_ref(), bin.as_os_str(), out.as_os_str()])
        .status()
        .unwrap();
    assert!(st.success());

    let main = json(&out.join("pqc-anything/package.json"));
    assert_eq!(main["name"], "pqc-anything");
    assert_eq!(main["version"], "9.8.7");
    assert_eq!(main["mcpName"], MCP_NAME);
    assert_eq!(main["bin"]["pqc-anything"], "bin/pqc-anything.js");
    assert!(out.join("pqc-anything/bin/pqc-anything.js").is_file());
    let opt = main["optionalDependencies"].as_object().unwrap();
    assert_eq!(opt.len(), 5);
    for (target, os, cpu, name) in PLATFORMS {
        assert_eq!(opt[name], "9.8.7", "{name}");
        let p = json(&out.join(name).join("package.json"));
        assert_eq!(p["name"], name);
        assert_eq!(p["version"], "9.8.7");
        assert_eq!(p["os"], serde_json::json!([os]));
        assert_eq!(p["cpu"], serde_json::json!([cpu]));
        assert!(p.get("bin").is_none(), "{name}: only the launcher is a bin");
        let exe = if os == "win32" {
            "pqc-anything.exe"
        } else {
            "pqc-anything"
        };
        let copied = out.join(name).join("bin").join(exe);
        assert_eq!(std::fs::read_to_string(&copied).unwrap(), target);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&copied).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111, "{name}: the binary is executable");
        }
    }
    let dirs = std::fs::read_dir(&out).unwrap().count();
    assert_eq!(dirs, 6);

    // A missing binary is an error with advice, not a package without its binary.
    std::fs::remove_file(bin.join("aarch64-apple-darwin/pqc-anything")).unwrap();
    let o = Command::new("node")
        .arg(Path::new(ROOT).join("scripts/npm-packages.mjs"))
        .args([
            "9.8.7".as_ref(),
            bin.as_os_str(),
            d.path().join("o2").as_os_str(),
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("aarch64-apple-darwin") && err.contains("; "),
        "{err}"
    );
}

/// Lays out `node_modules` as `npm install` does: the launcher and one platform package.
#[cfg(unix)]
fn install(dir: &Path, platform: &str, binary: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let main = dir.join("node_modules/pqc-anything/bin");
    std::fs::create_dir_all(&main).unwrap();
    let launcher = main.join("pqc-anything.js");
    std::fs::copy(Path::new(ROOT).join("npm/bin/pqc-anything.js"), &launcher).unwrap();
    let plat = dir.join(format!("node_modules/pqc-anything-{platform}/bin"));
    std::fs::create_dir_all(&plat).unwrap();
    let exe = plat.join("pqc-anything");
    std::fs::write(&exe, binary).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    launcher
}

#[cfg(unix)]
#[test]
fn launcher_runs_the_platform_binary() {
    if !node() {
        return;
    }
    let o = Command::new("node")
        .args(["-p", "process.platform + '-' + process.arch"])
        .output()
        .unwrap();
    let platform = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let d = tempfile::tempdir().unwrap();
    let launcher = install(
        d.path(),
        &platform,
        "#!/bin/sh\nprintf '[%s]' \"$@\"\ncat\necho err >&2\nexit 7\n",
    );
    let mut child = Command::new("node")
        .arg(&launcher)
        .args(["scan", "a b", ""])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"from stdin\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "[scan][a b][]from stdin\n"
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "err\n");

    // On a platform with no package, the launcher says which exist and what to do.
    let fake = d.path().join("aix.cjs");
    std::fs::write(
        &fake,
        "Object.defineProperty(process, 'platform', { value: 'aix' });\n",
    )
    .unwrap();
    let out = Command::new("node")
        .arg("--require")
        .arg(&fake)
        .arg(&launcher)
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("error: "), "{err}");
    assert!(err.contains("; "), "{err}");
    assert!(
        err.contains("linux-x64") && err.contains("win32-x64"),
        "{err}"
    );
    assert!(err.contains("cargo install pqc-anything"), "{err}");

    // On Windows the launcher looks for the package named "windows", not "win32".
    let win = d.path().join("win.cjs");
    std::fs::write(
        &win,
        "Object.defineProperty(process, 'platform', { value: 'win32' });\n\
         Object.defineProperty(process, 'arch', { value: 'x64' });\n",
    )
    .unwrap();
    let out = Command::new("node")
        .arg("--require")
        .arg(&win)
        .arg(&launcher)
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("the package pqc-anything-windows-x64 is not installed"),
        "{err}"
    );

    // On musl Linux the glibc package is skipped by npm: the launcher says so.
    let musl = d.path().join("musl.cjs");
    std::fs::write(
        &musl,
        "Object.defineProperty(process, 'platform', { value: 'linux' });\n\
         Object.defineProperty(process, 'arch', { value: 'x64' });\n\
         process.report.getReport = () => ({ header: {} });\n",
    )
    .unwrap();
    let out = Command::new("node")
        .arg("--require")
        .arg(&musl)
        .arg(&launcher)
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("error: ") && err.contains("musl"), "{err}");
    assert!(
        err.contains("; install it with cargo install pqc-anything"),
        "{err}"
    );
}

/// A binary that dies of a signal Node ignores (SIGPIPE) gives 128 + 13, as a shell reports it.
#[cfg(unix)]
#[test]
fn launcher_reports_death_by_an_ignored_signal() {
    if !node() {
        return;
    }
    let o = Command::new("node")
        .args(["-p", "process.platform + '-' + process.arch"])
        .output()
        .unwrap();
    let platform = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let d = tempfile::tempdir().unwrap();
    let launcher = install(d.path(), &platform, "#!/bin/sh\nkill -PIPE $$\n");
    let out = Command::new("node").arg(&launcher).output().unwrap();
    assert_eq!(out.status.code(), Some(141), "{out:?}");
}

#[test]
fn cargo_package_ships_no_tests_and_stays_small() {
    let o = Command::new(env!("CARGO"))
        .args(["package", "--list", "--offline", "--allow-dirty"])
        .current_dir(ROOT)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // Cargo may print native separators on Windows.
    let list = String::from_utf8(o.stdout).unwrap().replace('\\', "/");
    let files: Vec<&str> = list.lines().collect();
    for must in [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        "CHANGELOG.md",
        "src/main.rs",
        "examples/tls_peer.rs",
    ] {
        assert!(files.contains(&must), "{must} is not packaged: {list}");
    }
    assert!(files.iter().any(|f| f.starts_with("data/")), "{list}");
    let mut total = 0;
    for f in &files {
        assert!(!f.starts_with("tests/"), "{f} is packaged");
        // `Cargo.toml.orig` and `.cargo_vcs_info.json` are written by cargo, not read from disk.
        if let Ok(m) = std::fs::metadata(Path::new(ROOT).join(f)) {
            total += m.len();
        }
    }
    assert!(total < 10_000_000, "{total} bytes");
}
