//! `setup`: registers `pqc-anything mcp` with the user's coding agents. It never contacts the
//! network. Claude Code is changed only through its own `claude mcp` command; the other agents'
//! user configuration files are edited in place, every other key kept.

use crate::report::text::{escape, shown_path};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The name of the one MCP server entry `setup` adds or removes.
pub const NAME: &str = "pqc-anything";

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Agent {
    Claude,
    Codex,
    Cursor,
    Gemini,
    #[value(name = "opencode")]
    OpenCode,
}

impl Agent {
    pub const ALL: [Agent; 5] = [
        Agent::Claude,
        Agent::Codex,
        Agent::Cursor,
        Agent::Gemini,
        Agent::OpenCode,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
            Agent::Cursor => "cursor",
            Agent::Gemini => "gemini",
            Agent::OpenCode => "opencode",
        }
    }

    /// The user configuration directory: with no agent named, an agent is set up when it exists.
    fn dir(self, env: &Env) -> PathBuf {
        match self {
            Agent::Claude => env.home.join(".claude"),
            Agent::Codex => env.home.join(".codex"),
            Agent::Cursor => env.home.join(".cursor"),
            Agent::Gemini => env.home.join(".gemini"),
            Agent::OpenCode => env.config_home.join("opencode"),
        }
    }
}

pub struct Options {
    pub dry_run: bool,
    pub remove: bool,
}

/// What `setup` reads from the process, held apart so that tests run on a temporary home.
pub struct Env {
    pub home: PathBuf,
    /// `XDG_CONFIG_HOME`, else `<home>/.config`.
    pub config_home: PathBuf,
    /// The `claude` command found on `PATH`.
    pub claude: Option<PathBuf>,
    /// The binary to register: the one running now.
    pub exe: PathBuf,
}

impl Env {
    pub fn from_process() -> Result<Env> {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        let home = var("HOME")
            .or_else(|| var("USERPROFILE"))
            .map(PathBuf::from)
            .ok_or_else(|| {
                anyhow!("no home directory: HOME is not set; set HOME to your home directory")
            })?;
        let config_home =
            var("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from);
        let exe = std::env::current_exe().map_err(|e| {
            anyhow!("cannot find the path of the running program: {e}; run it by its full path")
        })?;
        let names: &[&str] = if cfg!(windows) {
            &["claude.exe", "claude.cmd"]
        } else {
            &["claude"]
        };
        let claude = var("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .flat_map(|d| names.iter().map(move |n| d.join(n)))
                .find(|f| f.is_file())
        });
        Ok(Env {
            home,
            config_home,
            claude,
            exe,
        })
    }
}

pub struct AgentResult {
    pub agent: Agent,
    /// One report line (a dry run adds the change on the lines below), led by the agent's name.
    pub line: String,
    pub failed: bool,
}

/// Sets up `agents`, or with none named every agent whose configuration directory exists.
pub fn run(agents: &[Agent], opts: &Options, env: &Env) -> Result<Vec<AgentResult>> {
    let chosen: Vec<Agent> = if agents.is_empty() {
        Agent::ALL
            .into_iter()
            .filter(|a| a.dir(env).is_dir())
            .collect()
    } else {
        agents.to_vec()
    };
    if chosen.is_empty() {
        bail!(
            "no agent found: none of ~/.claude, ~/.codex, ~/.cursor, ~/.gemini and ~/.config/opencode exists; name the agent, as in `pqc-anything setup cursor`"
        );
    }
    Ok(chosen
        .into_iter()
        .map(|agent| {
            let r = match agent {
                Agent::Claude => claude(opts, env),
                _ => file_agent(agent, opts, env),
            };
            let (text, failed) = match r {
                Ok(t) => (t, false),
                Err(t) => (t, true),
            };
            AgentResult {
                agent,
                line: format!("{}: {text}", agent.name()),
                failed,
            }
        })
        .collect())
}

/// A command line as a person would type it, a word with a space quoted.
fn command_line(words: &[&str]) -> String {
    let words: Vec<String> = words
        .iter()
        .map(|w| {
            if w.contains(' ') {
                format!("\"{w}\"")
            } else {
                (*w).to_string()
            }
        })
        .collect();
    escape(&words.join(" "))
}

/// Claude Code: only through `claude mcp`, never by writing `~/.claude.json`.
fn claude(opts: &Options, env: &Env) -> Result<String, String> {
    let exe = env.exe.to_string_lossy();
    let args: Vec<&str> = if opts.remove {
        vec!["mcp", "remove", "--scope", "user", NAME]
    } else {
        vec!["mcp", "add", "--scope", "user", NAME, "--", &exe, "mcp"]
    };
    let shown = command_line(&[&["claude"], args.as_slice()].concat());
    let Some(cli) = &env.claude else {
        return Ok(format!(
            "`claude` is not on PATH, so nothing was changed; run `{shown}` once it is"
        ));
    };
    if opts.dry_run {
        return Ok(format!("would run `{shown}`"));
    }
    // Run in the home directory, so that no project's .mcp.json answers for the user scope.
    let claude_cmd = |args: &[&str]| {
        Command::new(cli)
            .args(args)
            .current_dir(&env.home)
            .stdin(Stdio::null())
            .output()
    };
    if !opts.remove && claude_cmd(&["mcp", "get", NAME]).is_ok_and(|o| o.status.success()) {
        return Ok(format!(
            "already set up: `claude mcp get {NAME}` lists it; to replace it, run `claude mcp remove --scope user {NAME}`, then this again"
        ));
    }
    match claude_cmd(&args) {
        Ok(o) if o.status.success() => Ok(format!("ran `{shown}`")),
        Ok(o) => {
            let said = String::from_utf8_lossy(if o.stderr.is_empty() {
                &o.stdout
            } else {
                &o.stderr
            })
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
            Err(format!(
                "`{shown}` failed ({}): {}; read its message and run it yourself",
                o.status,
                escape(&said)
            ))
        }
        Err(e) => Err(format!(
            "cannot run `{shown}`: {}; run it yourself",
            escape(&e.to_string())
        )),
    }
}

/// The user configuration file, from each agent's documentation (URLs in the task report).
fn config_file(agent: Agent, env: &Env) -> PathBuf {
    let dir = agent.dir(env);
    match agent {
        Agent::Codex => dir.join("config.toml"),
        Agent::Cursor => dir.join("mcp.json"),
        Agent::Gemini => dir.join("settings.json"),
        // OpenCode reads opencode.json or opencode.jsonc: edit the one that is there.
        _ => {
            let (json, jsonc) = (dir.join("opencode.json"), dir.join("opencode.jsonc"));
            if !json.exists() && jsonc.exists() {
                jsonc
            } else {
                json
            }
        }
    }
}

/// Where the servers live in the file, and our entry.
fn entry(agent: Agent, exe: &str) -> (&'static [&'static str], Value) {
    match agent {
        Agent::Cursor => (
            &["mcpServers"],
            json!({"type": "stdio", "command": exe, "args": ["mcp"]}),
        ),
        Agent::OpenCode => (
            &["mcp", "servers"],
            json!({"type": "local", "command": [exe, "mcp"]}),
        ),
        Agent::Codex => (&["mcp_servers"], json!({"command": exe, "args": ["mcp"]})),
        _ => (&["mcpServers"], json!({"command": exe, "args": ["mcp"]})),
    }
}

/// The new text of the file, or `None` when it already holds what was asked.
fn edit_json(text: &str, keys: &[&str], entry: Option<&Value>) -> Result<Option<String>, String> {
    let mut doc: Value = if text.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(text).map_err(|e| e.to_string())?
    };
    let mut at = &mut doc;
    for k in keys {
        let obj = at
            .as_object_mut()
            .ok_or_else(|| format!("the value that should hold `{k}` is not an object"))?;
        if entry.is_none() && !obj.contains_key(*k) {
            return Ok(None);
        }
        at = obj.entry(*k).or_insert_with(|| json!({}));
    }
    let servers = at
        .as_object_mut()
        .ok_or_else(|| format!("`{}` is not an object", keys.join(".")))?;
    let changed = match entry {
        Some(e) if servers.get(NAME) == Some(e) => false,
        Some(e) => {
            servers.insert(NAME.to_string(), e.clone());
            true
        }
        None => servers.remove(NAME).is_some(),
    };
    Ok(changed.then(|| serde_json::to_string_pretty(&doc).unwrap_or_default() + "\n"))
}

/// The same for TOML. Comments in the file are not kept; the backup keeps them.
fn edit_toml(text: &str, keys: &[&str], entry: Option<&Value>) -> Result<Option<String>, String> {
    // The line number only: the error's own text quotes the line, which may hold a token.
    let mut doc: toml::Table = text.parse().map_err(|e: toml::de::Error| match e.span() {
        Some(s) => format!(
            "line {}: {}",
            text.get(..s.start).unwrap_or(text).matches('\n').count() + 1,
            e.message()
        ),
        None => e.message().to_string(),
    })?;
    let entry = entry
        .map(|e| toml::Value::try_from(e).map_err(|e| e.to_string()))
        .transpose()?;
    let mut at = &mut doc;
    for k in keys {
        if entry.is_none() && !at.contains_key(*k) {
            return Ok(None);
        }
        at = at
            .entry(*k)
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .ok_or_else(|| format!("`{k}` is not a table"))?;
    }
    let changed = match entry {
        Some(e) if at.get(NAME) == Some(&e) => false,
        Some(e) => {
            at.insert(NAME.to_string(), e);
            true
        }
        None => at.remove(NAME).is_some(),
    };
    Ok(changed.then(|| toml::to_string(&doc).unwrap_or_default()))
}

/// The entry as it appears in the file, alone: what a dry run shows and a person would add.
fn snippet(agent: Agent, keys: &[&str], entry: &Value) -> String {
    let mut doc = json!({ NAME: entry });
    for k in keys.iter().rev() {
        doc = json!({ *k: doc });
    }
    let text = if agent == Agent::Codex {
        toml::Table::try_from(&doc)
            .ok()
            .and_then(|t| toml::to_string(&t).ok())
            .unwrap_or_default()
    } else {
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    };
    text.trim_end()
        .lines()
        .map(|l| format!("\n    {}", escape(l)))
        .collect()
}

fn file_agent(agent: Agent, opts: &Options, env: &Env) -> Result<String, String> {
    let file = config_file(agent, env);
    let shown = shown_path(&file);
    let text = match std::fs::read(&file) {
        Ok(b) => String::from_utf8(b).map_err(|_| {
            format!("{shown} is not UTF-8 text, so it was left alone; edit it by hand")
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!(
                "cannot read {shown}: {}; check that you can read it",
                escape(&e.to_string())
            ));
        }
    };
    // shortcut: a binary path that is not UTF-8 is written lossily; such a path is rare.
    let (keys, ours) = entry(agent, &env.exe.to_string_lossy());
    let wanted = (!opts.remove).then_some(&ours);
    let edited = if agent == Agent::Codex {
        edit_toml(&text, keys, wanted)
    } else {
        edit_json(&text, keys, wanted)
    };
    let verb = if opts.remove { "remove" } else { "add" };
    let new = edited.map_err(|e| {
        format!(
            "{shown} does not parse ({}), so it was left alone; edit it by hand to {verb}:{}",
            escape(&e),
            snippet(agent, keys, &ours)
        )
    })?;
    let Some(new) = new else {
        return Ok(if opts.remove {
            format!("{NAME} is not in {shown}; nothing to remove")
        } else {
            format!("already set up in {shown}")
        });
    };
    if opts.dry_run {
        let to = if opts.remove { "remove from" } else { "add to" };
        return Ok(format!(
            "would {to} {shown}:{}",
            snippet(agent, keys, &ours)
        ));
    }
    let had_file = !text.is_empty() || file.exists();
    write(&file, &new, had_file).map_err(|e| {
        format!(
            "cannot write {shown}: {}; check that you can write there",
            escape(&e.to_string())
        )
    })?;
    let done = if opts.remove {
        "removed from"
    } else {
        "added to"
    };
    Ok(if had_file {
        format!("{done} {shown}; the old file is {shown}.pqc-anything.bak")
    } else {
        format!("{done} {shown}")
    })
}

/// Copies the old file to `<file>.pqc-anything.bak`, then replaces the file in one rename.
fn write(file: &Path, text: &str, had_file: bool) -> std::io::Result<()> {
    let dir = file.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(text.as_bytes())?;
    if had_file {
        let mut bak = file.as_os_str().to_owned();
        bak.push(".pqc-anything.bak");
        std::fs::copy(file, &bak)?;
        tmp.as_file()
            .set_permissions(std::fs::metadata(file)?.permissions())?;
    }
    tmp.persist(file).map_err(|e| e.error)?;
    Ok(())
}
