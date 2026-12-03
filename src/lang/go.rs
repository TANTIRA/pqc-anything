//! Go extractor: one walk of the tree-sitter tree, import table built first.

use super::{Arg, Field, SourceFacts, StrLit, Use, UseKind};
use std::collections::HashMap;
use tree_sitter::{Node, Parser};

pub fn extract(source: &[u8]) -> SourceFacts {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .expect("the Go grammar matches the tree-sitter version");
    let Some(tree) = parser.parse(source, None) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        imports: HashMap::new(),
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    ex.collect_imports(root);
    ex.walk(root, &None, None);
    ex.facts
}

struct Ex<'a> {
    src: &'a [u8],
    /// Local package name to import path.
    imports: HashMap<String, String>,
    facts: SourceFacts,
}

/// The package name a reader writes: the last path element, or the one before a `/v2` suffix.
fn pkg_name(path: &str) -> &str {
    let mut it = path.rsplit('/');
    let last = it.next().unwrap_or(path);
    let major =
        last.len() > 1 && last.starts_with('v') && last[1..].bytes().all(|b| b.is_ascii_digit());
    match (major, it.next()) {
        (true, Some(prev)) => prev,
        _ => last,
    }
}

fn named(n: Node) -> Vec<Node> {
    n.named_children(&mut n.walk()).collect()
}

fn line(n: Node) -> u32 {
    n.start_position().row as u32 + 1
}

fn is_string(n: Node) -> bool {
    matches!(
        n.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

/// `literal_element` and parentheses wrap the real expression.
fn unwrap(mut n: Node) -> Node {
    while matches!(n.kind(), "literal_element" | "parenthesized_expression")
        || (n.kind() == "unary_expression" && n.named_child_count() == 1)
    {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    fn collect_imports(&mut self, n: Node) {
        if n.kind() == "import_spec" {
            if let Some(p) = n.child_by_field_name("path") {
                let path = self.unquote(p);
                let name = match n.child_by_field_name("name") {
                    Some(a) => self.text(a),
                    None => pkg_name(&path).to_string(),
                };
                if name != "_" && name != "." {
                    self.imports.insert(name, path);
                }
            }
            return;
        }
        for c in named(n) {
            self.collect_imports(c);
        }
    }

    // shortcut: strips the delimiters only, escapes stay as written; upgrade if a rule needs decoded text.
    fn unquote(&self, n: Node) -> String {
        let t = self.text(n);
        t.get(1..t.len().saturating_sub(1))
            .unwrap_or("")
            .to_string()
    }

    /// `pkg.Name` where `pkg` is an imported package: (import path, name).
    fn qualified(&self, pkg: Node, name: Node) -> Option<(String, String)> {
        let path = self.imports.get(&self.text(pkg))?;
        Some((path.clone(), self.text(name)))
    }

    fn selector(&self, n: Node) -> Option<(String, String)> {
        let op = n.child_by_field_name("operand")?;
        let f = n.child_by_field_name("field")?;
        if op.kind() != "identifier" {
            return None;
        }
        self.qualified(op, f)
    }

    fn arg(&self, n: Node) -> Arg {
        let n = unwrap(n);
        match n.kind() {
            _ if is_string(n) => Arg::Str(self.unquote(n)),
            "int_literal" => {
                let t = self.text(n).replace('_', "");
                let v = match t.get(..2) {
                    Some("0x" | "0X") => i64::from_str_radix(&t[2..], 16),
                    _ => t.parse(),
                };
                v.map_or(Arg::Other, Arg::Int)
            }
            "selector_expression" => self
                .selector(n)
                .map_or(Arg::Other, |(p, s)| Arg::Name(format!("{p}.{s}"))),
            "composite_literal" => self.composite_arg(n),
            _ => Arg::Other,
        }
    }

    fn elements(n: Node) -> Vec<Node> {
        match n.child_by_field_name("body") {
            Some(b) => named(b)
                .into_iter()
                .filter(|c| c.kind() != "comment")
                .collect(),
            None => vec![],
        }
    }

    fn keyed<'b>(&self, e: Node<'b>) -> Option<(String, Node<'b>)> {
        if e.kind() != "keyed_element" || e.named_child_count() < 2 {
            return None;
        }
        Some((self.text(unwrap(e.named_child(0)?)), e.named_child(1)?))
    }

    fn composite_arg(&self, n: Node) -> Arg {
        let ty = n.child_by_field_name("type").map(|t| t.kind());
        let els = Self::elements(n);
        match ty {
            Some("slice_type" | "array_type") => {
                Arg::List(els.into_iter().map(|e| self.arg(e)).collect())
            }
            Some("qualified_type") => Arg::Obj(
                els.into_iter()
                    .filter_map(|e| self.keyed(e))
                    .map(|(k, v)| (k, self.arg(v)))
                    .collect(),
            ),
            _ => Arg::Other,
        }
    }

    fn push_use(
        &mut self,
        kind: UseKind,
        symbol: String,
        canonical: String,
        n: Node,
        func: &Option<String>,
    ) -> usize {
        self.facts.uses.push(Use {
            kind,
            symbol,
            canonical,
            args: vec![],
            kwargs: vec![],
            function: func.clone(),
            line: line(n),
        });
        self.facts.uses.len() - 1
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>) {
        match n.kind() {
            "comment" => {
                if let Some(d) = self.text(n).strip_prefix("//go:") {
                    self.facts
                        .directives
                        .push((format!("go:{}", d.trim_end()), line(n)));
                }
                return;
            }
            "import_spec" => {
                if let Some(p) = n.child_by_field_name("path") {
                    let path = self.unquote(p);
                    self.push_use(UseKind::Import, path.clone(), path, n, func);
                }
                return;
            }
            "function_declaration" | "method_declaration" => {
                let name = n.child_by_field_name("name").map(|x| self.text(x));
                let recv = n
                    .child_by_field_name("receiver")
                    .and_then(|r| self.receiver_type(r));
                let f = name.map(|nm| match recv {
                    Some(t) => format!("{t}.{nm}"),
                    None => nm,
                });
                for c in named(n) {
                    self.walk(c, &f, None);
                }
                return;
            }
            _ if is_string(n) => {
                let value = self.unquote(n);
                self.facts.strings.push(StrLit {
                    value,
                    line: line(n),
                    function: func.clone(),
                    in_use,
                });
                return;
            }
            "qualified_type" => {
                if let (Some(p), Some(nm)) = (
                    n.child_by_field_name("package"),
                    n.child_by_field_name("name"),
                ) {
                    if let Some((path, name)) = self.qualified(p, nm) {
                        let c = format!("{}.{name}", pkg_name(&path));
                        self.push_use(UseKind::Ref, format!("{path}.{name}"), c, n, func);
                    }
                }
                return;
            }
            "selector_expression" => {
                if let Some((path, name)) = self.selector(n) {
                    let c = format!("{}.{name}", pkg_name(&path));
                    self.push_use(UseKind::Ref, format!("{path}.{name}"), c, n, func);
                    return;
                }
            }
            "call_expression" => return self.call(n, func),
            "composite_literal" => {
                if let Some(t) = n
                    .child_by_field_name("type")
                    .filter(|t| t.kind() == "qualified_type")
                {
                    let q = t
                        .child_by_field_name("package")
                        .zip(t.child_by_field_name("name"))
                        .and_then(|(p, nm)| self.qualified(p, nm));
                    if let Some((path, ty)) = q {
                        for e in Self::elements(n) {
                            if let Some((key, v)) = self.keyed(e) {
                                let value = self.arg(v);
                                self.facts.fields.push(Field {
                                    name: format!("{path}.{ty}.{key}"),
                                    value,
                                    function: func.clone(),
                                    line: line(e),
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>) {
        let f = n.child_by_field_name("function");
        let sel = f.filter(|f| f.kind() == "selector_expression");
        let target = sel.and_then(|s| {
            let name = self.text(s.child_by_field_name("field")?);
            Some(match self.selector(s) {
                Some((path, name)) => (
                    format!("{path}.{name}"),
                    format!("{}.{name}", pkg_name(&path)),
                ),
                None => (format!("?.{name}"), format!("?.{name}")),
            })
        });
        let idx = target.map(|(sym, canon)| self.push_use(UseKind::Call, sym, canon, n, func));
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .map(|a| named(a))
            .unwrap_or_default();
        if let Some(i) = idx {
            let vals = args
                .iter()
                .filter(|a| a.kind() != "comment")
                .map(|a| self.arg(*a))
                .collect();
            self.facts.uses[i].args = vals;
        }
        // A call on an imported package has nothing else to read in its callee; otherwise walk it.
        match (f, sel) {
            (Some(_), Some(s)) if self.selector(s).is_some() => {}
            (Some(_), Some(s)) => {
                if let Some(op) = s.child_by_field_name("operand") {
                    self.walk(op, func, None);
                }
            }
            (Some(f), None) => self.walk(f, func, None),
            _ => {}
        }
        for a in args {
            self.walk(a, func, if is_string(unwrap(a)) { idx } else { None });
        }
    }

    fn receiver_type(&self, recv: Node) -> Option<String> {
        let mut t = recv.named_child(0)?.child_by_field_name("type")?;
        while matches!(
            t.kind(),
            "pointer_type" | "generic_type" | "parenthesized_type"
        ) {
            t = t.named_child(0)?;
        }
        Some(self.text(t))
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    const SRC: &str = r#"package k
import ( r "crypto/rsa"; "crypto/rand"; "crypto/tls"; "os/exec" )
//go:debug tlsmlkem=0
// r.GenerateKey(rand.Reader, 1024) in a comment
func NewKey() (*r.PrivateKey, error) { return r.GenerateKey(rand.Reader, 2048) }
func (s *Server) Start() {
    cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}, MinVersion: tls.VersionTLS12}
    _ = cfg; exec.Command("openssl", "genrsa")
}"#;

    fn facts() -> SourceFacts {
        extract(Lang::Go, SRC.as_bytes())
    }

    #[test]
    fn alias_is_resolved() {
        let f = facts();
        let u = f
            .uses
            .iter()
            .find(|u| u.symbol == "crypto/rsa.GenerateKey")
            .unwrap();
        assert!(matches!(u.kind, UseKind::Call));
        assert_eq!(u.canonical, "rsa.GenerateKey");
        assert_eq!(u.function.as_deref(), Some("NewKey"));
        assert_eq!(u.args[1], Arg::Int(2048));
        assert_eq!(u.line, 5);
    }

    #[test]
    fn comments_give_nothing() {
        let n = facts()
            .uses
            .iter()
            .filter(|u| u.symbol == "crypto/rsa.GenerateKey")
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn type_reference_is_a_ref() {
        let f = facts();
        let u = f
            .uses
            .iter()
            .find(|u| u.symbol == "crypto/rsa.PrivateKey")
            .unwrap();
        assert!(matches!(u.kind, UseKind::Ref));
        assert_eq!(u.function.as_deref(), Some("NewKey"));
    }

    #[test]
    fn import_is_a_use() {
        let f = facts();
        let u = f.uses.iter().find(|u| u.symbol == "crypto/rsa").unwrap();
        assert!(matches!(u.kind, UseKind::Import));
        assert_eq!(u.canonical, "crypto/rsa");
        assert_eq!(u.function, None);
    }

    #[test]
    fn method_name_has_its_receiver() {
        let f = facts();
        let u = f
            .uses
            .iter()
            .find(|u| u.symbol == "os/exec.Command")
            .unwrap();
        assert_eq!(u.function.as_deref(), Some("Server.Start"));
    }

    #[test]
    fn struct_fields_are_facts() {
        let f = facts();
        let get = |n: &str| f.fields.iter().find(|x| x.name == n).unwrap();
        assert_eq!(
            get("crypto/tls.Config.CurvePreferences").value,
            Arg::List(vec![
                Arg::Name("crypto/tls.X25519".into()),
                Arg::Name("crypto/tls.X25519MLKEM768".into())
            ])
        );
        assert_eq!(
            get("crypto/tls.Config.MinVersion").value,
            Arg::Name("crypto/tls.VersionTLS12".into())
        );
    }

    #[test]
    fn string_arguments_are_linked() {
        let f = facts();
        let s = f.strings.iter().find(|s| s.value == "genrsa").unwrap();
        let i = f
            .uses
            .iter()
            .position(|u| u.symbol == "os/exec.Command")
            .unwrap();
        assert_eq!(s.in_use, Some(i));
    }

    #[test]
    fn directives() {
        assert_eq!(
            facts().directives,
            vec![("go:debug tlsmlkem=0".to_string(), 3)]
        );
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{SRC}\nfunc broken( {{");
        let f = extract(Lang::Go, src.as_bytes());
        assert!(f.partial);
        assert!(f.uses.iter().any(|u| u.symbol == "crypto/rsa.GenerateKey"));
        assert!(!facts().partial);
    }

    #[test]
    fn bytes_that_are_not_utf8_do_not_panic() {
        let f = extract(Lang::Go, b"package k\nvar s = \"\xff\xfe\"\n");
        assert_eq!(f.strings.len(), 1);
    }

    #[test]
    fn extensions() {
        assert_eq!(lang_of("a.go"), Some(Lang::Go));
        assert_eq!(lang_of("a.tsx"), Some(Lang::TypeScript));
        assert_eq!(lang_of("a.mjs"), Some(Lang::JavaScript));
        assert_eq!(lang_of("a.txt"), None);
    }
}
