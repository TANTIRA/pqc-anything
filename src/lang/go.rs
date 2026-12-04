//! Go extractor: one walk of the tree-sitter tree, import table built first.

use super::{Arg, Field, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, push_use};
use std::cell::Cell;
use std::collections::HashMap;
use tree_sitter::Node;

pub fn extract(source: &[u8]) -> SourceFacts {
    let Some(tree) = super::parse(tree_sitter_go::LANGUAGE.into(), source) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        imports: HashMap::new(),
        vars: HashMap::new(),
        too_deep: Cell::new(false),
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    ex.collect_imports(root, 0);
    ex.walk(root, &None, None, 0);
    ex.facts.too_deep = ex.too_deep.get();
    ex.facts.partial |= ex.facts.too_deep;
    ex.facts
}

struct Ex<'a> {
    src: &'a [u8],
    /// Local package name to import path.
    imports: HashMap<String, String>,
    /// Local variable or parameter name to its library type ("crypto/tls.Config").
    // shortcut: one table per file, the last declaration wins, scopes are not tracked; a
    // declaration later in the walk replaces or removes the type.
    vars: HashMap<String, String>,
    too_deep: Cell<bool>,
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

fn is_string(n: Node) -> bool {
    matches!(
        n.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

/// `literal_element` and parentheses wrap the real expression.
fn unwrap(mut n: Node) -> Node {
    while matches!(n.kind(), "literal_element" | "parenthesized_expression")
        || (n.kind() == "unary_expression" && Some("&") == op_of(n))
    {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

/// The operator of a unary expression.
fn op_of<'a>(n: Node<'a>) -> Option<&'a str> {
    n.child_by_field_name("operator").map(|o| o.kind())
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    fn collect_imports(&mut self, n: Node, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        if n.kind() == "import_spec" {
            if let Some(p) = n.child_by_field_name("path") {
                let path = self.str_value(p);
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
            self.collect_imports(c, d + 1);
        }
    }

    // shortcut: strips the delimiters only, escapes stay as written; upgrade if a rule needs decoded text.
    fn str_value(&self, n: Node) -> String {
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

    fn arg(&self, n: Node, d: u32) -> Arg {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return Arg::Other;
        }
        let n = unwrap(n);
        match n.kind() {
            _ if is_string(n) => Arg::Str(self.str_value(n)),
            "int_literal" => self
                .text(n)
                .replace('_', "")
                .parse()
                .map_or(Arg::Other, Arg::Int),
            "unary_expression" if op_of(n) == Some("-") => {
                match n.child_by_field_name("operand").map(|o| self.arg(o, d + 1)) {
                    Some(Arg::Int(v)) => Arg::Int(-v),
                    _ => Arg::Other,
                }
            }
            "selector_expression" => self
                .selector(n)
                .map_or(Arg::Other, |(p, s)| Arg::Name(format!("{p}.{s}"))),
            "composite_literal" => self.composite_arg(n, d + 1),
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

    fn composite_arg(&self, n: Node, d: u32) -> Arg {
        let ty = n.child_by_field_name("type").map(|t| t.kind());
        let els = Self::elements(n);
        match ty {
            Some("slice_type" | "array_type") => {
                Arg::List(els.into_iter().map(|e| self.arg(e, d + 1)).collect())
            }
            Some("qualified_type") => Arg::Obj(
                els.into_iter()
                    .filter_map(|e| self.keyed(e))
                    .map(|(k, v)| (k, self.arg(v, d + 1)))
                    .collect(),
            ),
            _ => Arg::Other,
        }
    }

    /// `pkg.T` or `*pkg.T` as a type: "path.T".
    fn type_name(&self, t: Node) -> Option<String> {
        let t = match t.kind() {
            "pointer_type" => t.named_child(0)?,
            _ => t,
        };
        if t.kind() != "qualified_type" {
            return None;
        }
        let p = t.child_by_field_name("package")?;
        let nm = t.child_by_field_name("name")?;
        self.qualified(p, nm)
            .map(|(path, ty)| format!("{path}.{ty}"))
    }

    /// The library type of `pkg.T{...}` or `&pkg.T{...}`.
    fn literal_type(&self, e: Node) -> Option<String> {
        let e = unwrap(e);
        (e.kind() == "composite_literal")
            .then(|| self.type_name(e.child_by_field_name("type")?))
            .flatten()
    }

    /// The library type of a value: a literal, or `x.Clone()` on a name `x` of known type, as
    /// `Clone` returns the type it is called on.
    fn value_type(&self, e: Node) -> Option<String> {
        self.literal_type(e).or_else(|| {
            let call = unwrap(e);
            let f = call.child_by_field_name("function")?;
            let x = f.child_by_field_name("operand")?;
            let no_args = call
                .child_by_field_name("arguments")
                .is_some_and(|a| a.named_child_count() == 0);
            (call.kind() == "call_expression"
                && f.kind() == "selector_expression"
                && x.kind() == "identifier"
                && no_args
                && f.child_by_field_name("field")
                    .is_some_and(|n| self.text(n) == "Clone"))
            .then(|| self.vars.get(&self.text(x)).cloned())
            .flatten()
        })
    }

    /// Notes the types of declared names, and reads `v.Field = value` on a typed `v` as a field.
    fn declare(&mut self, n: Node, func: &Option<String>, d: u32) {
        let all = |f: &str| -> Vec<Node> {
            let mut c = n.walk();
            let v: Vec<Node> = n.children_by_field_name(f, &mut c).collect();
            match v.as_slice() {
                [l] if l.kind() == "expression_list" => named(*l),
                _ => v,
            }
        };
        match n.kind() {
            "parameter_declaration" | "var_spec" => {
                let ty = n
                    .child_by_field_name("type")
                    .and_then(|t| self.type_name(t));
                let values = all("value");
                for (i, name) in all("name").into_iter().enumerate() {
                    let t = ty
                        .clone()
                        .or_else(|| values.get(i).and_then(|v| self.value_type(*v)));
                    match t {
                        Some(t) => self.vars.insert(self.text(name), t),
                        None => self.vars.remove(&self.text(name)),
                    };
                }
            }
            _ => {
                let (left, right) = (all("left"), all("right"));
                for (l, r) in left.into_iter().zip(right) {
                    if l.kind() == "identifier" {
                        // A name given a value of no known library type forgets its old type.
                        match self.value_type(r) {
                            Some(t) => self.vars.insert(self.text(l), t),
                            None => self.vars.remove(&self.text(l)),
                        };
                        continue;
                    }
                    let (Some(op), Some(field)) = (
                        l.child_by_field_name("operand"),
                        l.child_by_field_name("field"),
                    ) else {
                        continue;
                    };
                    if let Some(ty) = (op.kind() == "identifier")
                        .then(|| self.vars.get(&self.text(op)))
                        .flatten()
                    {
                        let value = self.arg(r, d + 1);
                        self.facts.fields.push(Field {
                            name: format!("{ty}.{}", self.text(field)),
                            value,
                            function: func.clone(),
                            line: line(l),
                            end_line: r.end_position().row as u32 + 1,
                            span: r.byte_range(),
                        });
                    }
                }
            }
        }
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            "comment" => {
                if let Some(dir) = self.text(n).strip_prefix("//go:") {
                    self.facts
                        .directives
                        .push((format!("go:{}", dir.trim_end()), line(n)));
                }
                return;
            }
            "import_spec" => {
                if let Some(p) = n.child_by_field_name("path") {
                    let path = self.str_value(p);
                    push_use(
                        &mut self.facts,
                        UseKind::Import,
                        path.clone(),
                        path,
                        n,
                        func,
                    );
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
                self.facts.functions.extend(f.clone());
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            _ if is_string(n) => {
                let value = self.str_value(n);
                self.facts.strings.push(StrLit {
                    value,
                    line: line(n),
                    function: func.clone(),
                    in_use,
                    span: n.byte_range(),
                });
                return;
            }
            "qualified_type" => {
                if let (Some(p), Some(nm)) = (
                    n.child_by_field_name("package"),
                    n.child_by_field_name("name"),
                ) && let Some((path, name)) = self.qualified(p, nm)
                {
                    let c = format!("{}.{name}", pkg_name(&path));
                    push_use(
                        &mut self.facts,
                        UseKind::Ref,
                        format!("{path}.{name}"),
                        c,
                        n,
                        func,
                    );
                }
                return;
            }
            "selector_expression" => {
                if let Some((path, name)) = self.selector(n) {
                    let c = format!("{}.{name}", pkg_name(&path));
                    push_use(
                        &mut self.facts,
                        UseKind::Ref,
                        format!("{path}.{name}"),
                        c,
                        n,
                        func,
                    );
                    return;
                }
            }
            "call_expression" => return self.call(n, func, d),
            "parameter_declaration"
            | "var_spec"
            | "short_var_declaration"
            | "assignment_statement" => self.declare(n, func, d),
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
                                let value = self.arg(v, d + 1);
                                self.facts.fields.push(Field {
                                    name: format!("{path}.{ty}.{key}"),
                                    value,
                                    function: func.clone(),
                                    line: line(e),
                                    end_line: e.end_position().row as u32 + 1,
                                    span: v.byte_range(),
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let f = n.child_by_field_name("function");
        let sel = f.filter(|f| f.kind() == "selector_expression");
        let target = sel.and_then(|s| {
            let name = self.text(s.child_by_field_name("field")?);
            Some(match self.selector(s) {
                Some((path, name)) => (
                    format!("{}.{name}", pkg_name(&path)),
                    format!("{path}.{name}"),
                ),
                None => (format!("?.{name}"), format!("?.{name}")),
            })
        });
        let idx = target
            .map(|(canon, sym)| push_use(&mut self.facts, UseKind::Call, sym, canon, n, func));
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .map(|a| named(a))
            .unwrap_or_default();
        if let Some(i) = idx {
            let vals = args
                .iter()
                .filter(|a| a.kind() != "comment")
                .map(|a| self.arg(*a, d + 1))
                .collect();
            self.facts.uses[i].args = vals;
        }
        // A call on an imported package has nothing else to read in its callee; otherwise walk it.
        match (f, sel) {
            (Some(_), Some(s)) if self.selector(s).is_some() => {}
            (Some(_), Some(s)) => {
                if let Some(op) = s.child_by_field_name("operand") {
                    self.walk(op, func, None, d + 1);
                }
            }
            (Some(f), None) => self.walk(f, func, None, d + 1),
            _ => {}
        }
        for a in args {
            self.walk(
                a,
                func,
                if is_string(unwrap(a)) { idx } else { None },
                d + 1,
            );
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

    /// `v.Field = value` on a variable or parameter of a library type is the same field fact.
    #[test]
    fn assigned_fields_are_facts() {
        let src = "package p\nimport \"crypto/tls\"\nfunc a(p *tls.Config) {\n\tp.MaxVersion = tls.VersionTLS12\n}\nfunc b() {\n\tc := &tls.Config{}\n\tc.CurvePreferences = []tls.CurveID{\n\t\ttls.CurveP256,\n\t}\n\tvar v tls.Config\n\tv.MinVersion = tls.VersionTLS13\n\tother.CurvePreferences = nil\n}\n";
        let f = extract(Lang::Go, src.as_bytes());
        let got: Vec<_> = f
            .fields
            .iter()
            .map(|x| (x.name.as_str(), x.line, x.end_line))
            .collect();
        assert_eq!(
            got,
            [
                ("crypto/tls.Config.MaxVersion", 4, 4),
                ("crypto/tls.Config.CurvePreferences", 8, 10),
                ("crypto/tls.Config.MinVersion", 12, 12),
            ]
        );
        assert_eq!(
            f.fields[1].value,
            Arg::List(vec![Arg::Name("crypto/tls.CurveP256".into())])
        );
    }

    /// A name declared again with a value of no library type is no longer a `tls.Config`.
    #[test]
    fn a_redeclared_name_forgets_its_type() {
        let src = "package p\nimport \"crypto/tls\"\nfunc a() {\n\tc := &tls.Config{}\n\t_ = c\n}\nfunc b(c *Other) {\n\tc.MaxVersion = tls.VersionTLS12\n}\nfunc d() {\n\tc := load()\n\tc.MaxVersion = tls.VersionTLS12\n}\nfunc e() {\n\tvar c = &tls.Config{}\n\tc = load()\n\tc.MaxVersion = tls.VersionTLS12\n}\n";
        let f = extract(Lang::Go, src.as_bytes());
        assert!(f.fields.is_empty(), "{:?}", f.fields);
    }

    /// F13: `c = c.Clone()` and `d := c.Clone()` keep the `tls.Config` type: `Clone` returns
    /// the type it is called on.
    #[test]
    fn a_clone_keeps_the_type() {
        let src = "package p\nimport \"crypto/tls\"\nfunc a(base *tls.Config) {\n\tc := &tls.Config{}\n\tc = c.Clone()\n\tc.MaxVersion = tls.VersionTLS12\n\td := base.Clone()\n\td.MinVersion = tls.VersionTLS13\n\te := c.Other()\n\te.MaxVersion = tls.VersionTLS12\n}\n";
        let f = extract(Lang::Go, src.as_bytes());
        let got: Vec<_> = f.fields.iter().map(|x| (x.name.as_str(), x.line)).collect();
        assert_eq!(
            got,
            [
                ("crypto/tls.Config.MaxVersion", 6),
                ("crypto/tls.Config.MinVersion", 8),
            ]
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
    fn a_call_on_a_local_has_an_unknown_type_symbol() {
        let f = extract(
            Lang::Go,
            b"package k\nimport \"crypto/rsa\"\nfunc f(c T) { c.Do(1); rsa.GenerateKey(nil, -1); rsa.GenerateKey(nil, ^1) }",
        );
        let u = f.uses.iter().find(|u| u.symbol == "?.Do").unwrap();
        assert!(matches!(u.kind, UseKind::Call));
        assert_eq!(u.canonical, "?.Do");
        assert_eq!(u.args, vec![Arg::Int(1)]);
        let g: Vec<_> = f
            .uses
            .iter()
            .filter(|u| u.symbol == "crypto/rsa.GenerateKey")
            .collect();
        assert_eq!(g[0].args[1], Arg::Int(-1));
        assert_eq!(g[1].args[1], Arg::Other);
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!(
            "package k\nvar x = {}1{}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        let f = extract(Lang::Go, src.as_bytes());
        assert!(f.partial);
    }

    #[test]
    fn extensions() {
        assert_eq!(lang_of("a.go"), Some(Lang::Go));
        assert_eq!(lang_of("a.tsx"), Some(Lang::TypeScript));
        assert_eq!(lang_of("a.mjs"), Some(Lang::JavaScript));
        assert_eq!(lang_of("a.txt"), None);
    }

    #[test]
    fn functions_use_the_spelling_of_use_function() {
        let src = "package p\nfunc A() {}\nfunc (s *Server) Start() { f := func() {}; _ = f }\nfunc B() {}\n";
        let f = extract(Lang::Go, src.as_bytes());
        let want: std::collections::BTreeSet<String> = ["A", "Server.Start", "B"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(f.functions, want);
        assert!(extract(Lang::Go, b"").functions.is_empty());
        assert_eq!(crate::lang::functions("a.txt", src.as_bytes()), None);
        assert_eq!(crate::lang::functions("a.go", src.as_bytes()), Some(want));
    }
}
