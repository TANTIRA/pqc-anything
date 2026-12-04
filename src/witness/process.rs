//! Starting a witness script (decision 10): a clean environment, the exported tree as the
//! working directory, its own process group, a time limit, and a kill of the whole group when
//! the witness ends. The script comes from the repository, so each of these is a security
//! property.

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Where a witness runs: the exported head (decision 9) and two empty directories of its own.
pub struct Env {
    pub tree: PathBuf,
    pub scratch: PathBuf,
    pub home: PathBuf,
}

/// The program `start`, run directly (shebang), with only the variables of decision 10 and `vars`.
pub fn command(env: &Env, start: &str, vars: &[(&str, String)]) -> Command {
    let mut cmd = Command::new(env.tree.join(start));
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &env.home)
        .env("TMPDIR", &env.scratch)
        .env("LANG", "C")
        .envs(vars.iter().map(|(k, v)| (k, v)))
        .current_dir(&env.tree)
        // What the script prints is untrusted and must not reach gate's own output.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    cmd
}

/// `rel` under the tree, when it is a plain relative path to a regular file that no symbolic link
/// leads to: a protected path must not reach an unprotected file or leave the repository.
pub fn inside(env: &Env, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!(
            "{rel} is not a path inside the repository; give a path relative to the repository root"
        ));
    }
    let not_found = |_: &Path| Err(std::io::ErrorKind::NotFound.into());
    let n = p.components().count();
    let cannot = |e: std::io::Error| {
        format!("cannot read {rel}: {e}; check that the path exists in the commit")
    };
    match crate::tree::first_non_dir(&env.tree, p, n, not_found).map_err(cannot)? {
        Some((at, t)) if t.is_symlink() => Err(format!(
            "{rel}: {} is a symbolic link; commit a regular file at that path, with no link on the way",
            at.display()
        )),
        Some((at, t)) if t.is_file() && at == p => Ok(env.tree.join(p)),
        Some((at, _)) => Err(format!(
            "{rel}: {} is not a regular file; commit a regular file there",
            at.display()
        )),
        None => Err(format!(
            "{rel} is not a regular file; commit a regular file there"
        )),
    }
}

/// The E4 causes that need no start: a missing file, no executable bit, CRLF line ends.
pub fn check_script(env: &Env, start: &str) -> Result<(), String> {
    let path = inside(env, start)?;
    let meta = std::fs::symlink_metadata(&path).map_err(|e| {
        format!("could not start {start}: {e}; check that the script is in the commit")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!(
                "{start} is not executable; run `git update-index --chmod=+x {start}`"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = meta; // shortcut: off unix the executable bit is not checked, upgrade when gate runs witnesses on Windows
    let mut head = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(4096).read_to_end(&mut head))
        .map_err(|e| format!("could not start {start}: {e}; check that you can read the script"))?;
    let first = head.split(|b| *b == b'\n').next().unwrap_or_default();
    if first.ends_with(b"\r") {
        return Err(format!(
            "{start} has CRLF line ends; convert it to LF line ends (and set `*.sh text eol=lf` in .gitattributes)"
        ));
    }
    Ok(())
}

/// A started script. Dropping it kills its whole process group, then reaps it.
pub struct Running {
    child: Child,
    reaped: bool,
}

pub fn spawn(mut cmd: Command) -> Result<Running, String> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.spawn()
        .map(|child| Running {
            child,
            reaped: false,
        })
        .map_err(|e| {
            format!("could not start {program}: {e}; check that its first line names an installed interpreter")
        })
}

/// Runs `cmd` until it exits or `limit` passes; either way its whole group is killed.
pub fn run_to_end(cmd: Command, limit: Duration) -> Result<ExitStatus, String> {
    let mut run = spawn(cmd)?;
    let deadline = Instant::now() + limit;
    loop {
        match run.child.try_wait() {
            Ok(Some(status)) => {
                // The script is reaped, but its group id stays reserved while any member lives,
                // so this reaches what it left behind.
                run.reaped = true;
                kill_group(&run.child);
                return Ok(status);
            }
            Ok(None) if Instant::now() >= deadline => {
                return Err(format!(
                    "timed out after {} s; raise timeout_seconds, or make the script faster",
                    limit.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("cannot wait for the script: {e}; run gate again")),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.reaped {
            // The group first: the script is not reaped yet, so its id cannot have been reused.
            kill_group(&self.child);
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(unix)]
fn kill_group(child: &Child) {
    // The group id is the script's pid (`process_group(0)`).
    if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: killpg takes two integers and touches no memory of this process.
        unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
}

// shortcut: off unix only the script itself is killed, not what it started, upgrade to a job object when gate runs witnesses on Windows
#[cfg(not(unix))]
fn kill_group(_: &Child) {}
