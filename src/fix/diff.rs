//! A git-style unified diff, written by hand: one hunk around the changed lines, three lines of
//! context. Lines keep their own ends, so a CRLF line and a missing final newline come out right.

const CONTEXT: usize = 3;

/// The patch from `before` to `after` for `path`; "" when the texts are equal.
pub fn unified(path: &str, before: &str, after: &str) -> String {
    let a: Vec<&str> = before.split_inclusive('\n').collect();
    let b: Vec<&str> = after.split_inclusive('\n').collect();
    let p = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let s = a[p..]
        .iter()
        .rev()
        .zip(b[p..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    if p == a.len() && p == b.len() {
        return String::new();
    }
    let (cs, tc) = (p.saturating_sub(CONTEXT), s.min(CONTEXT));
    let (a_end, b_end) = (a.len() - s, b.len() - s);
    let (a_n, b_n) = (a_end + tc - cs, b_end + tc - cs);
    let start = |n: usize| if n == 0 { cs } else { cs + 1 };
    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{},{a_n} +{},{b_n} @@\n",
        start(a_n),
        start(b_n)
    );
    let mut line = |sign: char, l: &str| {
        out.push(sign);
        out.push_str(l);
        if !l.ends_with('\n') {
            out.push_str("\n\\ No newline at end of file\n");
        }
    };
    a[cs..p].iter().for_each(|l| line(' ', l));
    a[p..a_end].iter().for_each(|l| line('-', l));
    b[p..b_end].iter().for_each(|l| line('+', l));
    a[a_end..a_end + tc].iter().for_each(|l| line(' ', l));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// Applies the patch with git in a fresh directory and returns the file's bytes.
    fn git_apply(path: &str, before: &str, patch: &str) -> Vec<u8> {
        let td = tempfile::tempdir().unwrap();
        let file = td.path().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, before).unwrap();
        let mut c = Command::new("git")
            .current_dir(td.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["apply", "--whitespace=nowarn", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(patch.as_bytes()).unwrap();
        let out = c.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git apply: {}\n{patch}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(&file).unwrap()
    }

    fn check(path: &str, before: &str, after: &str) -> String {
        let patch = unified(path, before, after);
        assert_eq!(git_apply(path, before, &patch), after.as_bytes(), "{patch}");
        patch
    }

    fn ten() -> String {
        (1..=10).map(|i| format!("line{i}\n")).collect()
    }

    #[test]
    fn equal_texts_give_an_empty_patch() {
        assert_eq!(unified("a", "x\ny\n", "x\ny\n"), "");
        assert_eq!(unified("a", "", ""), "");
    }

    #[test]
    fn an_insertion_inside_line_1() {
        let before = ten();
        let after = before.replacen("line1", "NEWline1", 1);
        let patch = check("f.txt", &before, &after);
        assert!(patch.contains("@@ -1,4 +1,4 @@\n"), "{patch}");
        assert!(patch.contains("-line1\n+NEWline1\n line2\n"));
    }

    #[test]
    fn an_insertion_in_line_5_of_10() {
        let before = ten();
        let after = before.replacen("line5", "Xline5", 1);
        let patch = check("f.txt", &before, &after);
        assert!(patch.contains("@@ -2,7 +2,7 @@\n"), "{patch}");
        assert!(patch.starts_with("--- a/f.txt\n+++ b/f.txt\n"));
    }

    #[test]
    fn an_insertion_in_the_last_line() {
        let before = ten();
        let after = before.replacen("line10", "line10 more", 1);
        let patch = check("f.txt", &before, &after);
        assert!(patch.contains("@@ -7,4 +7,4 @@\n"), "{patch}");
    }

    #[test]
    fn a_missing_final_newline_is_marked_on_both_sides() {
        let patch = check("f.txt", "a\nb\nc", "a\nb\nXc");
        assert_eq!(patch.matches("\\ No newline at end of file").count(), 2);
        check("f.txt", "a\nb\nc", "a\nb\nc\nd");
        check("f.txt", "a\nb\nc\n", "a\nb\nc");
        // The unchanged last line carries the marker once, as context.
        let patch = check("f.txt", "a\nb\nc", "aa\nb\nc");
        assert_eq!(patch.matches("\\ No newline at end of file").count(), 1);
    }

    #[test]
    fn crlf_lines_keep_their_return() {
        let before = "a\r\n\tb \"X25519:P-256\";\r\nc";
        let after = "a\r\n\tb \"X25519MLKEM768:X25519:P-256\";\r\nc";
        let patch = check("deploy/nginx.conf", before, after);
        assert!(patch.contains("-\tb \"X25519:P-256\";\r\n"));
    }

    #[test]
    fn a_path_with_a_space() {
        check("my dir/nginx site.conf", "a\nb\n", "a\nXb\n");
    }

    #[test]
    fn pure_insertions_and_a_new_line_in_the_middle() {
        check("f.txt", "a\nb\n", "a\nnew\nb\n");
        check("f.txt", "", "a\n");
        check("f.txt", "a\n", "");
        check("f.txt", &ten(), &format!("top\n{}", ten()));
        check("f.txt", &ten(), &format!("{}end\n", ten()));
    }
}
