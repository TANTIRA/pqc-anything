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
        let dirs: Vec<String> = Agent::ALL.iter().map(|a| shown_path(&a.dir(env))).collect();
        bail!(
            "no agent found: none of {} exists; name the agent, as in `pqc-anything setup cursor`",
            dirs.join(", ")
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
    let listed = claude_cmd(&["mcp", "get", NAME]).is_ok_and(|o| o.status.success());
    if opts.remove && !listed {
        return Ok(format!(
            "`claude mcp get {NAME}` does not list it; nothing to remove"
        ));
    }
    if !opts.remove && listed {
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

/// What a change did: the line's verb.
type Done = &'static str;

/// The new text and what changed, or `None` when the file already holds what was asked. A text
/// that cannot be made is an error, never an empty file.
fn rendered<E: std::fmt::Display>(
    done: Option<Done>,
    render: impl FnOnce() -> Result<String, E>,
) -> Result<Option<(String, Done)>, String> {
    let Some(done) = done else { return Ok(None) };
    render()
        .map(|t| Some((t, done)))
        .map_err(|e| format!("the new text could not be made ({e})"))
}

/// What inserting or removing our entry in `servers` does.
fn change<V: PartialEq>(old: Option<&V>, new: Option<&V>) -> Option<Done> {
    match (old, new) {
        (Some(o), Some(n)) if o == n => None,
        (Some(_), Some(_)) => Some("replaced the existing entry in"),
        (None, Some(_)) => Some("added to"),
        (Some(_), None) => Some("removed from"),
        (None, None) => None,
    }
}

fn edit_json(
    text: &str,
    keys: &[&str],
    entry: Option<&Value>,
) -> Result<Option<(String, Done)>, String> {
    let mut doc: Value = if text.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(text).map_err(|e| {
            format!("it does not parse as plain JSON, and setup does not edit comments or trailing commas ({e})")
        })?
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
    let done = change(servers.get(NAME), entry);
    match entry {
        Some(e) => servers.insert(NAME.to_string(), e.clone()),
        None => servers.remove(NAME),
    };
    rendered(done, || {
        serde_json::to_string_pretty(&doc).map(|t| t + "\n")
    })
}

/// The same for TOML. Comments in the file are not kept; the first backup keeps them.
fn edit_toml(
    text: &str,
    keys: &[&str],
    entry: Option<&Value>,
) -> Result<Option<(String, Done)>, String> {
    // The line number only: the error's own text quotes the line, which may hold a token.
    let mut doc: toml::Table = text.parse().map_err(|e: toml::de::Error| match e.span() {
        Some(s) => format!(
            "it does not parse as TOML, line {}: {}",
            text.get(..s.start).unwrap_or(text).matches('\n').count() + 1,
            e.message()
        ),
        None => format!("it does not parse as TOML: {}", e.message()),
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
    let done = change(at.get(NAME), entry.as_ref());
    match entry {
        Some(e) => at.insert(NAME.to_string(), e),
        None => at.remove(NAME),
    };
    rendered(done, || toml::to_string(&doc))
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
            "{shown} was left alone: {}; edit it by hand to {verb}:{}",
            escape(&e),
            snippet(agent, keys, &ours)
        )
    })?;
    let Some((new, done)) = new else {
        return Ok(if opts.remove {
            format!("{NAME} is not in {shown}; nothing to remove")
        } else {
            format!("already set up in {shown}")
        });
    };
    let comments = if agent == Agent::Codex && text.contains('#') {
        " (its comments are not kept: the original stays in the .pqc-anything.bak)"
    } else {
        ""
    };
    if opts.dry_run {
        return Ok(format!(
            "would have {done} {shown}{comments}:{}",
            snippet(agent, keys, &ours)
        ));
    }
    let bak = write(&file, &new).map_err(|e| {
        format!(
            "cannot write {shown}: {}; check that you can write there",
            escape(&e.to_string())
        )
    })?;
    Ok(match bak {
        Some(b) => format!(
            "{done} {shown}{comments}; the original is kept in {}",
            shown_path(&b)
        ),
        None => format!("{done} {shown}"),
    })
}

/// Replaces the file in one rename, through a link to the file it points at. The first change
/// copies the user's original to `<file>.pqc-anything.bak`; a later change keeps that copy.
/// Returns the backup's path when there is one.
fn write(file: &Path, text: &str) -> std::io::Result<Option<PathBuf>> {
    let mut bak = file.as_os_str().to_owned();
    bak.push(".pqc-anything.bak");
    let bak = PathBuf::from(bak);
    let old = std::fs::metadata(file).ok();
    if old.is_some() && !bak.exists() {
        std::fs::copy(file, &bak)?;
    }
    // A link made by a dotfiles tool stays a link: the file it points at is replaced.
    let target = match std::fs::symlink_metadata(file) {
        Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(file)?,
        _ => file.to_path_buf(),
    };
    let dir = target.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(text.as_bytes())?;
    if let Some(m) = &old {
        tmp.as_file().set_permissions(m.permissions())?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(bak.exists().then_some(bak))
}

#[cfg(test)]
mod tests {
    use super::rendered;

    #[test]
    fn a_text_that_cannot_be_made_is_an_error_not_an_empty_file() {
        let r = rendered(Some("added to"), || Err::<String, _>("no"));
        assert_eq!(r.unwrap_err(), "the new text could not be made (no)");
        assert_eq!(rendered(None, || Ok::<_, String>("x".into())), Ok(None));
    }
}
