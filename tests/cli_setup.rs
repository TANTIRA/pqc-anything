//! `pqc-anything setup`: every run uses a temporary home, so no test touches the real one.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pqc-anything"))
}

/// Runs `pqc-anything <args>` with `home` as every home and config variable, and `path` as `PATH`.
fn setup(home: &Path, path: &Path, args: &[&str]) -> (String, i32) {
    let out = Command::new(exe())
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home)
        .env("XDG_CONFIG_HOME", home)
        .env("PATH", path)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    (text, out.status.code().unwrap())
}

/// Every file under `dir`, path to bytes.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut m = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                m.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    m
}

struct Case {
    agent: &'static str,
    file: &'static str,
    fixture: &'static str,
}

const CASES: [Case; 4] = [
    Case {
        agent: "cursor",
        file: ".cursor/mcp.json",
        fixture: r#"{"theme": "dark", "mcpServers": {"other": {"command": "other-server", "args": ["x"]}}}"#,
    },
    Case {
        agent: "gemini",
        file: ".gemini/settings.json",
        fixture: r#"{"mcpServers": {"other": {"command": "node", "args": ["s.js"]}}, "theme": "Default"}"#,
    },
    Case {
        agent: "opencode",
        file: "opencode/opencode.json",
        fixture: r#"{"$schema": "https://opencode.ai/config.json", "model": "a/b", "mcp": {"servers": {"other": {"type": "local", "command": ["other"]}}}}"#,
    },
    Case {
        agent: "codex",
        file: ".codex/config.toml",
        fixture: "model = \"o3\"\n\n[mcp_servers.other]\ncommand = \"other\"\nargs = [\"x\"]\n",
    },
];

/// The file as JSON (TOML converted), and the path to our entry.
fn parse(case: &Case, text: &str) -> Value {
    if case.file.ends_with(".toml") {
        serde_json::to_value(text.parse::<toml::Table>().unwrap()).unwrap()
    } else {
        serde_json::from_str(text).unwrap()
    }
}

fn servers<'a>(case: &Case, doc: &'a mut Value) -> &'a mut serde_json::Map<String, Value> {
    let v = match case.agent {
        "cursor" | "gemini" => &mut doc["mcpServers"],
        "opencode" => &mut doc["mcp"]["servers"],
        _ => &mut doc["mcp_servers"],
    };
    v.as_object_mut().unwrap()
}

fn expected_entry(case: &Case, exe: &str) -> Value {
    match case.agent {
        "cursor" => json!({"type": "stdio", "command": exe, "args": ["mcp"]}),
        "opencode" => json!({"type": "local", "command": [exe, "mcp"]}),
        _ => json!({"command": exe, "args": ["mcp"]}),
    }
}

fn canon(p: &str) -> String {
    std::fs::canonicalize(p)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

#[test]
fn add_again_and_remove_keep_every_other_key() {
    for case in &CASES {
        let home = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let file = home.path().join(case.file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, case.fixture).unwrap();

        let (out, code) = setup(home.path(), empty.path(), &["setup", case.agent]);
        assert_eq!(code, 0, "{}: {out}", case.agent);
        let mut doc = parse(case, &std::fs::read_to_string(&file).unwrap());
        let mut ours = servers(case, &mut doc).remove("pqc-anything").unwrap();
        // The binary path, compared after resolving links on both sides.
        let command = match case.agent {
            "opencode" => &mut ours["command"][0],
            _ => &mut ours["command"],
        };
        *command = Value::String(canon(command.as_str().unwrap()));
        assert_eq!(
            ours,
            expected_entry(case, &canon(exe().to_str().unwrap())),
            "{}",
            case.agent
        );
        assert_eq!(doc, parse(case, case.fixture), "{}: other keys", case.agent);
        let bak = home.path().join(format!("{}.pqc-anything.bak", case.file));
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), case.fixture);

        let before = std::fs::read(&file).unwrap();
        let (out, code) = setup(home.path(), empty.path(), &["setup", case.agent]);
        assert_eq!(code, 0, "{}: {out}", case.agent);
        assert!(out.contains("already set up"), "{}: {out}", case.agent);
        assert_eq!(std::fs::read(&file).unwrap(), before, "{}", case.agent);

        let (out, code) = setup(
            home.path(),
            empty.path(),
            &["setup", case.agent, "--remove"],
        );
        assert_eq!(code, 0, "{}: {out}", case.agent);
        assert_eq!(
            parse(case, &std::fs::read_to_string(&file).unwrap()),
            parse(case, case.fixture),
            "{}: after --remove",
            case.agent
        );
        // The backup still holds the user's original after a second change.
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            case.fixture,
            "{}: .bak after --remove",
            case.agent
        );
    }
}

#[test]
fn dry_run_writes_nothing_and_shows_the_change() {
    for case in &CASES {
        let home = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let file = home.path().join(case.file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, case.fixture).unwrap();
        let before = snapshot(home.path());
        let (out, code) = setup(
            home.path(),
            empty.path(),
            &["setup", case.agent, "--dry-run"],
        );
        assert_eq!(code, 0, "{}: {out}", case.agent);
        assert_eq!(snapshot(home.path()), before, "{}", case.agent);
        assert!(
            out.contains(case.file),
            "{}: names the file: {out}",
            case.agent
        );
        assert!(out.contains("pqc-anything"), "{}: {out}", case.agent);
        assert!(out.contains("mcp"), "{}: {out}", case.agent);
    }
}

#[test]
fn a_file_that_does_not_parse_is_left_alone() {
    for case in &CASES {
        let home = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let file = home.path().join(case.file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "{ not = valid [\n").unwrap();
        let before = snapshot(home.path());
        let (out, code) = setup(home.path(), empty.path(), &["setup", case.agent]);
        assert_eq!(code, 3, "{}: {out}", case.agent);
        assert!(out.contains("edit it by hand"), "{}: {out}", case.agent);
        assert_eq!(snapshot(home.path()), before, "{}", case.agent);
    }
}

#[test]
fn with_no_agent_named_only_present_agents_are_set_up() {
    let home = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".cursor")).unwrap();
    std::fs::create_dir(home.path().join(".gemini")).unwrap();
    let (out, code) = setup(home.path(), empty.path(), &["setup"]);
    assert_eq!(code, 0, "{out}");
    assert!(home.path().join(".cursor/mcp.json").is_file(), "{out}");
    assert!(home.path().join(".gemini/settings.json").is_file(), "{out}");
    assert!(!home.path().join(".codex").exists(), "{out}");
    assert!(!home.path().join("opencode").exists(), "{out}");
    assert!(!home.path().join(".claude").exists(), "{out}");
    assert!(out.contains("npx skills add TANTIRA/pqc-anything"), "{out}");
}

#[test]
fn claude_without_the_cli_prints_the_command_and_writes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    let (out, code) = setup(home.path(), empty.path(), &["setup", "claude"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("claude mcp add --scope user pqc-anything -- "),
        "{out}"
    );
    assert!(snapshot(home.path()).is_empty(), "{out}");
}

/// A configuration file kept as a link (a dotfiles tool) stays a link; its target gets the entry.
#[cfg(unix)]
#[test]
fn a_linked_config_file_is_written_through_the_link() {
    let home = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    let case = &CASES[0];
    std::fs::create_dir(home.path().join("dotfiles")).unwrap();
    let target = home.path().join("dotfiles/mcp.json");
    std::fs::write(&target, case.fixture).unwrap();
    std::fs::create_dir(home.path().join(".cursor")).unwrap();
    let link = home.path().join(case.file);
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let (out, code) = setup(home.path(), empty.path(), &["setup", "cursor"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link stays: {out}"
    );
    let mut doc = parse(case, &std::fs::read_to_string(&target).unwrap());
    assert!(
        servers(case, &mut doc).contains_key("pqc-anything"),
        "{out}"
    );
}

/// A fake `claude`: `mcp get` exits 1 until `mcp add` ran; every other call records its arguments.
#[cfg(unix)]
fn fake_claude() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let bin = tempfile::tempdir().unwrap();
    let fake = bin.path().join("claude");
    std::fs::write(
        &fake,
        "#!/bin/sh\nif [ \"$2\" = get ]; then [ -f \"$HOME/claude-added\" ]; exit $?; fi\n\
         [ \"$2\" = add ] && : > \"$HOME/claude-added\"\n\
         printf '%s\\n' \"$@\" > \"$HOME/claude-args\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[cfg(unix)]
#[test]
fn claude_remove_of_a_server_never_added_is_nothing_to_remove() {
    let home = tempfile::tempdir().unwrap();
    let bin = fake_claude();
    let (out, code) = setup(home.path(), bin.path(), &["setup", "claude", "--remove"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("nothing to remove"), "{out}");
    assert!(!home.path().join("claude-args").exists(), "{out}");
}

#[cfg(unix)]
#[test]
fn claude_with_the_cli_runs_mcp_add() {
    let home = tempfile::tempdir().unwrap();
    let bin = fake_claude();

    let (out, code) = setup(home.path(), bin.path(), &["setup", "claude", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(!home.path().join("claude-args").exists(), "dry run: {out}");

    let (out, code) = setup(home.path(), bin.path(), &["setup", "claude"]);
    assert_eq!(code, 0, "{out}");
    let args = std::fs::read_to_string(home.path().join("claude-args")).unwrap();
    let mut args: Vec<String> = args.lines().map(str::to_owned).collect();
    assert_eq!(args.len(), 8, "{args:?}");
    args[6] = canon(&args[6]);
    assert_eq!(
        args,
        [
            "mcp",
            "add",
            "--scope",
            "user",
            "pqc-anything",
            "--",
            &canon(exe().to_str().unwrap()),
            "mcp"
        ]
    );

    let (out, code) = setup(home.path(), bin.path(), &["setup", "claude"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("already set up"), "{out}");

    let (out, code) = setup(home.path(), bin.path(), &["setup", "claude", "--remove"]);
    assert_eq!(code, 0, "{out}");
    let args = std::fs::read_to_string(home.path().join("claude-args")).unwrap();
    assert_eq!(
        args.lines().collect::<Vec<_>>(),
        ["mcp", "remove", "--scope", "user", "pqc-anything"]
    );
}

/// As a project-scope server `${CLAUDE_PROJECT_DIR}` stays literal and the server exits 3.
#[test]
fn the_repository_mcp_json_runs_mcp_with_no_other_argument() {
    let text =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(".mcp.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["mcpServers"]["pqc-anything"]["command"], "pqc-anything");
    assert_eq!(v["mcpServers"]["pqc-anything"]["args"], json!(["mcp"]));
}

/// F14 (a): a backup from an earlier run is kept and is not called the original, and the file as
/// it is before each change has a backup.
#[test]
fn a_hand_edit_after_the_first_backup_gets_its_own_backup() {
    let home = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    let case = &CASES[0];
    let file = home.path().join(case.file);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, case.fixture).unwrap();
    let bak = home.path().join(format!("{}.pqc-anything.bak", case.file));
    let (out, code) = setup(home.path(), empty.path(), &["setup", "cursor"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("the original is kept in"), "{out}");

    // A hand edit, then a change: the old backup stays, and the edited file gets a backup too.
    let edited = std::fs::read_to_string(&file)
        .unwrap()
        .replace("\"dark\"", "\"light\"");
    std::fs::write(&file, &edited).unwrap();
    let (out, code) = setup(home.path(), empty.path(), &["setup", "cursor", "--remove"]);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("original"), "{out}");
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), case.fixture);
    let second = home
        .path()
        .join(format!("{}.pqc-anything.bak.2", case.file));
    assert_eq!(std::fs::read_to_string(&second).unwrap(), edited, "{out}");
    assert!(out.contains("mcp.json.pqc-anything.bak.2"), "{out}");

    // The file as it is now already has a backup: it is named, and no new one is made.
    std::fs::write(&file, &edited).unwrap();
    let (out, code) = setup(home.path(), empty.path(), &["setup", "cursor", "--remove"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("already exists and was kept") && out.contains(".bak.2"),
        "{out}"
    );
    assert!(
        !home
            .path()
            .join(format!("{}.pqc-anything.bak.3", case.file))
            .exists()
    );
}

/// F14 (b): `claude mcp get` failing for another reason than "not listed" (exit 1) is reported,
/// never read as "nothing to remove".
#[cfg(unix)]
#[test]
fn claude_mcp_get_that_fails_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    let fake = bin.path().join("claude");
    std::fs::write(
        &fake,
        "#!/bin/sh\nif [ \"$2\" = get ]; then echo 'config is locked' >&2; exit 2; fi\n\
         printf '%s\\n' \"$@\" > \"$HOME/claude-args\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (out, code) = setup(home.path(), bin.path(), &["setup", "claude", "--remove"]);
    assert_eq!(code, 3, "{out}");
    assert!(!out.contains("nothing to remove"), "{out}");
    assert!(
        out.contains("claude mcp get pqc-anything") && out.contains("config is locked"),
        "{out}"
    );
    assert!(!home.path().join("claude-args").exists(), "{out}");
}

/// F6: a binary run from npm's npx cache gets a warning, because npm can delete that path.
#[test]
fn setup_from_the_npx_cache_warns_and_exits_as_before() {
    let home = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let dir = cache.path().join("_npx").join("0123abcd");
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join(exe().file_name().unwrap());
    std::fs::copy(exe(), &copy).unwrap();
    std::fs::create_dir(home.path().join(".cursor")).unwrap();
    let out = Command::new(&copy)
        .args(["setup", "cursor", "--dry-run"])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("PATH", empty.path())
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("npx") && text.contains("npm install -g pqc-anything"),
        "{text}"
    );
    // The usual binary gets no such line.
    let (text, code) = setup(home.path(), empty.path(), &["setup", "cursor", "--dry-run"]);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("npm install -g"), "{text}");
}
