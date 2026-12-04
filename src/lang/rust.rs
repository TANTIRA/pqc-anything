//! Rust extractor: one walk of the tree-sitter tree, `use` table built first.
//! Macro bodies are not parsed (stated limit: "Rust macro bodies").

use super::{Arg, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, push_use};
use std::cell::Cell;
use std::collections::HashMap;
use tree_sitter::Node;

pub fn extract(source: &[u8]) -> SourceFacts {
    let Some(tree) = super::parse(tree_sitter_rust::LANGUAGE.into(), source) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        imports: HashMap::new(),
        owner: None,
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
    /// Local name to the full `::` path it stands for.
    imports: HashMap<String, String>,
    /// The impl (or trait) whose body is being walked, until the next `fn` takes it.
    owner: Option<String>,
    too_deep: Cell<bool>,
    facts: SourceFacts,
}

fn is_comment(n: Node) -> bool {
    matches!(n.kind(), "line_comment" | "block_comment")
}

fn is_string(n: Node) -> bool {
    matches!(n.kind(), "string_literal" | "raw_string_literal")
}

fn is_local(first: &str) -> bool {
    matches!(first, "crate" | "self" | "super" | "Self")
}

fn unwrap(mut n: Node) -> Node {
    while matches!(
        n.kind(),
        "parenthesized_expression" | "reference_expression"
    ) {
        match n.child_by_field_name("value").or_else(|| n.named_child(0)) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

/// What a reader writes: the last two path elements, "RsaPrivateKey::new".
fn canon(symbol: &str) -> String {
    let mut it = symbol.rsplitn(3, "::");
    match (it.next(), it.next()) {
        (Some(name), Some(owner)) => format!("{owner}::{name}"),
        _ => symbol.to_string(),
    }
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    // shortcut: strips the quotes only, escapes stay as written; upgrade if a rule needs decoded text.
    fn str_value(&self, n: Node) -> String {
        let t = self.text(n);
        let t = t.strip_prefix('b').unwrap_or(&t);
        let t = match t.strip_prefix('r') {
            Some(r) => r.trim_matches('#'),
            None => t,
        };
        t.strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .unwrap_or(t)
            .to_string()
    }

    /// Segments of `a::b::c`; None when the node is not a plain path.
    fn segments(&self, mut n: Node) -> Option<Vec<String>> {
        let mut segs = vec![];
        loop {
            match n.kind() {
                "scoped_identifier" | "scoped_type_identifier" => {
                    segs.push(self.text(n.child_by_field_name("name")?));
                    match n.child_by_field_name("path") {
                        Some(p) => n = p,
                        None => break,
                    }
                }
                // Generic arguments and brackets are dropped: `A::<T>::f` and `<A>::f` read as `A::f`.
                "generic_type" | "generic_type_with_turbofish" | "qualified_type" => {
                    n = n.child_by_field_name("type")?
                }
                "bracketed_type" => n = n.named_child(0)?,
                "identifier" | "type_identifier" | "crate" | "self" | "super" => {
                    segs.push(self.text(n));
                    break;
                }
                _ => return None,
            }
        }
        segs.reverse();
        Some(segs)
    }

    /// The path with its first name resolved through `use`; true when `use` resolved it.
    fn resolve(&self, segs: &[String]) -> (String, bool) {
        match segs.first().filter(|f| !is_local(f)) {
            Some(f) if self.imports.contains_key(f) => {
                let mut s = self.imports[f].clone();
                for t in &segs[1..] {
                    s.push_str("::");
                    s.push_str(t);
                }
                (s, true)
            }
            _ => (segs.join("::"), false),
        }
    }

    /// Each (local name, full path) a `use` argument brings. A glob has no local name.
    /// A path that starts with `crate`, `self` or `super` is local and brings nothing.
    fn flatten(&self, n: Node, prefix: &[String], out: &mut Vec<(Option<String>, String)>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        let with = |p: Option<Node>| -> Option<Vec<String>> {
            let mut v = prefix.to_vec();
            if let Some(p) = p {
                // `self` inside a group stands for the prefix itself.
                if p.kind() != "self" {
                    v.extend(self.segments(p)?);
                }
            }
            Some(v)
        };
        let mut push = |local: Option<String>, v: Vec<String>| {
            if v.first().is_some_and(|f| !is_local(f)) {
                out.push((local, v.join("::")));
            }
        };
        match n.kind() {
            "use_as_clause" => {
                let alias = n.child_by_field_name("alias").map(|a| self.text(a));
                if let (Some(v), Some(a)) = (with(n.child_by_field_name("path")), alias) {
                    push(Some(a), v);
                }
            }
            "use_list" => {
                for c in named(n) {
                    self.flatten(c, prefix, out, d + 1);
                }
            }
            "scoped_use_list" => {
                if let (Some(v), Some(l)) = (
                    with(n.child_by_field_name("path")),
                    n.child_by_field_name("list"),
                ) {
                    self.flatten(l, &v, out, d + 1);
                }
            }
            "use_wildcard" => {
                if let Some(v) = with(n.named_child(0)) {
                    push(None, v);
                }
            }
            _ => {
                if let Some(v) = with(Some(n)) {
                    let local = v.last().cloned();
                    push(local, v);
                }
            }
        }
    }

    fn use_entries(&self, n: Node) -> Vec<(Option<String>, String)> {
        let mut out = vec![];
        if let Some(a) = n.child_by_field_name("argument") {
            self.flatten(a, &[], &mut out, 0);
        }
        out
    }

    fn collect_imports(&mut self, n: Node, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        if n.kind() == "use_declaration" {
            for (local, path) in self.use_entries(n) {
                if let Some(l) = local {
                    self.imports.insert(l, path);
                }
            }
            return;
        }
        for c in named(n) {
            self.collect_imports(c, d + 1);
        }
    }

    fn arg(&self, n: Node, d: u32) -> Arg {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return Arg::Other;
        }
        let n = unwrap(n);
        match n.kind() {
            _ if is_string(n) => Arg::Str(self.str_value(n)),
            "integer_literal" => {
                // Plain decimal only: a type suffix is cut off, `0x10` fails to parse.
                let t = self.text(n);
                let end = t.find(['i', 'u']).unwrap_or(t.len());
                t[..end]
                    .replace('_', "")
                    .parse()
                    .map_or(Arg::Other, Arg::Int)
            }
            "unary_expression" if n.child(0).map(|o| o.kind()) == Some("-") => {
                match n.named_child(0).map(|o| self.arg(o, d + 1)) {
                    Some(Arg::Int(v)) => Arg::Int(-v),
                    _ => Arg::Other,
                }
            }
            "identifier" | "scoped_identifier" => match self.segments(n) {
                Some(s) => match self.resolve(&s) {
                    (p, true) => Arg::Name(p),
                    (p, false) if s.len() > 1 => Arg::Name(p),
                    _ => Arg::Other,
                },
                None => Arg::Other,
            },
            "array_expression" | "tuple_expression" => Arg::List(
                named(n)
                    .into_iter()
                    .filter(|e| !is_comment(*e))
                    .map(|e| self.arg(e, d + 1))
                    .collect(),
            ),
            _ => Arg::Other,
        }
    }

    /// The impl type's name: `Foo` for `impl<T> Foo<T>` and `impl Tr for Foo`.
    fn owner_name(&self, n: Node) -> Option<String> {
        let mut t = if n.kind() == "impl_item" {
            n.child_by_field_name("type")?
        } else {
            n.child_by_field_name("name")?
        };
        while let Some(i) = t
            .child_by_field_name("type")
            .filter(|_| t.kind() == "generic_type")
        {
            t = i;
        }
        Some(self.text(t.child_by_field_name("name").unwrap_or(t)))
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            _ if is_comment(n) => return,
            // shortcut: macro bodies and attributes are token trees, not parsed; upgrade if rules need them.
            "macro_invocation" | "attribute_item" | "inner_attribute_item" => return,
            "use_declaration" => {
                // `pub use` re-exports the name to other files: a reference, reported like one.
                let kind = match named(n).iter().any(|c| c.kind() == "visibility_modifier") {
                    true => UseKind::Ref,
                    false => UseKind::Import,
                };
                for (_, path) in self.use_entries(n) {
                    push_use(&mut self.facts, kind.clone(), path.clone(), path, n, func);
                }
                return;
            }
            "impl_item" | "trait_item" => {
                let outer = self.owner.take();
                self.owner = self.owner_name(n);
                for c in named(n) {
                    self.walk(c, func, None, d + 1);
                }
                self.owner = outer;
                return;
            }
            "function_item" => {
                let name = n.child_by_field_name("name");
                let outer = self.owner.take();
                let f = name
                    .map(|x| self.text(x))
                    .map(|nm| match &outer {
                        Some(o) => format!("{o}::{nm}"),
                        None => nm,
                    })
                    .or_else(|| func.clone());
                if let (Some(nm), Some(_)) = (&f, name) {
                    self.facts.functions.insert(nm.clone());
                }
                for c in named(n) {
                    if Some(c.id()) != name.map(|x| x.id()) {
                        self.walk(c, &f, None, d + 1);
                    }
                }
                self.owner = outer;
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
            "identifier" | "type_identifier" | "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(s) = self.segments(n) {
                    // A written path (`rsa::RsaPublicKey`) names its crate as a call does.
                    let written = s.len() > 1 && !is_local(&s[0]);
                    let (sym, resolved) = self.resolve(&s);
                    if resolved || written {
                        let c = canon(&sym);
                        push_use(&mut self.facts, UseKind::Ref, sym, c, n, func);
                    }
                    return;
                }
            }
            "call_expression" => return self.call(n, func, d),
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let f = n.child_by_field_name("function").map(|f| {
            if f.kind() == "generic_function" {
                f.child_by_field_name("function").unwrap_or(f)
            } else {
                f
            }
        });
        let target = f.and_then(|f| match f.kind() {
            "identifier" | "scoped_identifier" => {
                let s = self.resolve(&self.segments(f)?).0;
                Some((canon(&s), s))
            }
            "field_expression" => {
                let u = format!("?.{}", self.text(f.child_by_field_name("field")?));
                Some((u.clone(), u))
            }
            _ => None,
        });
        let idx = target
            .map(|(canon, sym)| push_use(&mut self.facts, UseKind::Call, sym, canon, n, func));
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| !is_comment(*a))
            .collect();
        if let Some(i) = idx {
            self.facts.uses[i].args = args.iter().map(|a| self.arg(*a, d + 1)).collect();
        }
        // A path callee has nothing else to read; the object of a method call may hold calls; other callees are walked.
        match (f, idx) {
            (Some(f), Some(_)) if f.kind() == "field_expression" => {
                if let Some(o) = f.child_by_field_name("value") {
                    self.walk(o, func, None, d + 1);
                }
            }
            (Some(f), None) => self.walk(f, func, None, d + 1),
            _ => {}
        }
        for a in args {
            let v = unwrap(a);
            self.walk(v, func, if is_string(v) { idx } else { None }, d + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    const SRC: &str = r#"
use rsa::RsaPrivateKey as K;
use aws_lc_rs::kem::{self, ML_KEM_768};
struct S;
impl S { fn make(&self) -> K { K::new(&mut rand::thread_rng(), 2048).unwrap() } }
fn provider() { let _ = rustls::crypto::ring::default_provider(); let _ = kem::DecapsulationKey::generate(&ML_KEM_768); }
// K::new(&mut rng, 1024)
"#;

    fn facts() -> SourceFacts {
        extract(Lang::Rust, SRC.as_bytes())
    }

    fn call(f: &SourceFacts, sym: &str) -> Use {
        f.uses
            .iter()
            .find(|u| u.kind == UseKind::Call && u.symbol == sym)
            .unwrap_or_else(|| panic!("no call {sym}"))
            .clone()
    }

    #[test]
    fn use_alias() {
        let f = facts();
        let u = call(&f, "rsa::RsaPrivateKey::new");
        assert_eq!(u.canonical, "RsaPrivateKey::new");
        assert_eq!(u.function.as_deref(), Some("S::make"));
        assert_eq!(u.args[1], Arg::Int(2048));
        assert_eq!(u.line, 5);
        // The commented-out call is not a use; `unwrap` is a method on an unknown value.
        assert_eq!(
            f.uses
                .iter()
                .filter(|u| u.symbol == "rsa::RsaPrivateKey::new")
                .count(),
            1
        );
        assert_eq!(call(&f, "?.unwrap").function.as_deref(), Some("S::make"));
    }

    #[test]
    fn path_call_without_use() {
        let u = call(&facts(), "rustls::crypto::ring::default_provider");
        assert_eq!(u.canonical, "ring::default_provider");
        assert_eq!(u.function.as_deref(), Some("provider"));
    }

    /// A written path and a `pub use` are references; a plain `use` stays an import, and a local
    /// name, a `crate::` path or a `Self::` path is not a reference.
    #[test]
    fn written_paths_and_re_exports_are_references() {
        let src = "pub use rsa::RsaPublicKey as P;\nuse md5::Md5;\nfn f(k: &rsa::RsaPublicKey, x: crate::rsa::K) -> T { g(&ring::agreement::X25519, Self::Y) }\n";
        let f = extract(Lang::Rust, src.as_bytes());
        let mut got: Vec<_> = f
            .uses
            .iter()
            .filter(|u| u.kind != UseKind::Call)
            .map(|u| (u.kind.clone(), u.symbol.as_str(), u.line))
            .collect();
        got.sort_by_key(|g| (g.2, g.1.to_string()));
        assert_eq!(
            got,
            [
                (UseKind::Ref, "rsa::RsaPublicKey", 1),
                (UseKind::Import, "md5::Md5", 2),
                (UseKind::Ref, "ring::agreement::X25519", 3),
                (UseKind::Ref, "rsa::RsaPublicKey", 3),
            ]
        );
    }

    #[test]
    fn grouped_use_and_reference() {
        let f = facts();
        let u = call(&f, "aws_lc_rs::kem::DecapsulationKey::generate");
        assert_eq!(u.args[0], Arg::Name("aws_lc_rs::kem::ML_KEM_768".into()));
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Ref && u.symbol == "aws_lc_rs::kem::ML_KEM_768")
        );
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "aws_lc_rs::kem")
        );
    }

    #[test]
    fn comments_give_nothing() {
        let src = format!("{SRC}\n/* K::new(1) */\n/// md5::compute(x)\nfn z() {{}}\n");
        let f = extract(Lang::Rust, src.as_bytes());
        assert_eq!(f.uses, facts().uses);
        assert_eq!(f.strings, facts().strings);
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{SRC}\nfn (:");
        let f = extract(Lang::Rust, src.as_bytes());
        assert!(f.partial);
        assert!(f.uses.iter().any(|u| u.symbol == "rsa::RsaPrivateKey::new"));
        assert!(!facts().partial);
    }

    #[test]
    fn use_forms() {
        let f = extract(
            Lang::Rust,
            b"use a::{b::{c as d, e}, f::*, self as z};\nuse crate::loc::L;\nuse super::M;\nfn g() { d(); e(); z::q(); L::new(); crate::x::y(); h(); }",
        );
        for s in ["a::b::c", "a::b::e", "a::q"] {
            call(&f, s);
        }
        call(&f, "L::new");
        call(&f, "crate::x::y");
        call(&f, "h");
        // A glob binds nothing; a local path gives no import.
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "a::f")
        );
        assert!(
            !f.uses
                .iter()
                .any(|u| u.symbol.contains("loc") || u.symbol == "super::M")
        );
    }

    #[test]
    fn numbers_strings_and_macros() {
        let f = extract(
            Lang::Rust,
            br##"use m;
fn t() { m::f(-1, 2048usize, 2048_u32, 1_000, 0x10, -x, "s", r#"raw"#, !1); println!("{}", m::hidden("no")); }"##,
        );
        assert_eq!(
            call(&f, "m::f").args,
            vec![
                Arg::Int(-1),
                Arg::Int(2048),
                Arg::Int(2048),
                Arg::Int(1000),
                Arg::Other,
                Arg::Other,
                Arg::Str("s".into()),
                Arg::Str("raw".into()),
                Arg::Other
            ]
        );
        assert!(!f.uses.iter().any(|u| u.symbol == "m::hidden"));
        assert!(f.strings.iter().all(|s| s.value != "no"));
        assert_eq!(
            f.strings[0].in_use,
            f.uses.iter().position(|u| u.symbol == "m::f")
        );
    }

    #[test]
    fn turbofish_and_bracketed_paths() {
        let f = extract(
            Lang::Rust,
            b"use rsa::pkcs1v15::SigningKey;\nfn g() { SigningKey::<Sha256>::new(k); rsa::pkcs1v15::SigningKey::<Sha256>::new(k); <rsa::RsaPrivateKey>::new(); <T as Tr>::f(); }",
        );
        let n = |s: &str| {
            f.uses
                .iter()
                .filter(|u| u.kind == UseKind::Call && u.symbol == s)
                .count()
        };
        assert_eq!(n("rsa::pkcs1v15::SigningKey::new"), 2);
        assert_eq!(n("rsa::RsaPrivateKey::new"), 1);
        assert_eq!(n("T::f"), 1);
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!(
            "fn f() {{ let x = {}1{}; }}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert!(extract(Lang::Rust, src.as_bytes()).partial);
    }

    #[test]
    fn functions_use_the_spelling_of_use_function() {
        let src = "fn a() { fn inner() {} }\nstruct S;\nimpl S { fn m() {} }\n";
        let f = extract(Lang::Rust, src.as_bytes());
        let want: std::collections::BTreeSet<String> = ["a", "inner", "S::m"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(f.functions, want);
        assert!(extract(Lang::Rust, b"").functions.is_empty());
        assert_eq!(crate::lang::functions("a.txt", src.as_bytes()), None);
        assert_eq!(crate::lang::functions("a.rs", src.as_bytes()), Some(want));
    }
}
