//! Python extractor: one walk of the tree-sitter tree, import table built first.

use super::{Arg, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, push_use};
use std::cell::Cell;
use std::collections::HashMap;
use tree_sitter::Node;

pub fn extract(source: &[u8]) -> SourceFacts {
    let Some(tree) = super::parse(tree_sitter_python::LANGUAGE.into(), source) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        imports: HashMap::new(),
        cls: None,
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
    /// Local name to the full dotted path it stands for.
    imports: HashMap<String, String>,
    /// The class whose body is being walked, until the next `def` takes it.
    cls: Option<String>,
    too_deep: Cell<bool>,
    facts: SourceFacts,
}

fn is_import(n: Node) -> bool {
    matches!(n.kind(), "import_statement" | "import_from_statement")
}

/// A string without `{}` parts; an f-string is not a literal.
fn is_plain_string(n: Node) -> bool {
    n.kind() == "string" && !named(n).iter().any(|c| c.kind() == "interpolation")
}

fn unwrap(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

/// What a reader writes: the last module element and the name, "rsa.generate_private_key".
fn canon(symbol: &str) -> String {
    let mut it = symbol.rsplitn(3, '.');
    match (it.next(), it.next()) {
        (Some(name), Some(module)) => format!("{module}.{name}"),
        _ => symbol.to_string(),
    }
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    // shortcut: strips the quotes only, escapes stay as written; upgrade if a rule needs decoded text.
    fn str_value(&self, n: Node) -> String {
        let start = n
            .child(0)
            .filter(|c| c.kind() == "string_start")
            .map_or(n.start_byte(), |c| c.end_byte());
        let end = n
            .child(n.child_count().saturating_sub(1))
            .filter(|c| c.kind() == "string_end")
            .map_or(n.end_byte(), |c| c.start_byte());
        String::from_utf8_lossy(self.src.get(start..end).unwrap_or_default()).into_owned()
    }

    /// (name, alias) of a `dotted_name` or `aliased_import`.
    fn entry(&self, e: Node) -> (String, Option<String>) {
        if e.kind() != "aliased_import" {
            return (self.text(e), None);
        }
        let get = |f| e.child_by_field_name(f).map(|x| self.text(x));
        (get("name").unwrap_or_default(), get("alias"))
    }

    /// For each name an import statement brings: (local name, path it stands for, symbol of the import).
    /// A relative import brings nothing: its module is not known from one file.
    fn import_entries(&self, n: Node) -> Vec<(String, String, String)> {
        let items = named(n).into_iter().filter(|e| {
            matches!(
                e.kind(),
                "dotted_name" | "aliased_import" | "wildcard_import"
            )
        });
        if n.kind() == "import_statement" {
            return items
                .map(|e| match self.entry(e) {
                    (path, Some(alias)) => (alias, path.clone(), path),
                    (path, None) => {
                        let first = path.split('.').next().unwrap_or("").to_string();
                        (first.clone(), first, path)
                    }
                })
                .collect();
        }
        let Some(m) = n
            .child_by_field_name("module_name")
            .filter(|m| m.kind() == "dotted_name")
        else {
            return vec![];
        };
        let module = self.text(m);
        items
            .filter(|e| e.id() != m.id())
            .map(|e| {
                if e.kind() == "wildcard_import" {
                    return (String::new(), String::new(), module.clone());
                }
                let (name, alias) = self.entry(e);
                let full = format!("{module}.{name}");
                (alias.unwrap_or(name), full.clone(), full)
            })
            .collect()
    }

    fn collect_imports(&mut self, n: Node, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        if is_import(n) {
            for (local, path, _) in self.import_entries(n) {
                if !local.is_empty() {
                    self.imports.insert(local, path);
                }
            }
            return;
        }
        for c in named(n) {
            self.collect_imports(c, d + 1);
        }
    }

    /// `a.b.c` whose first name is imported: the full dotted path.
    fn resolve(&self, mut n: Node) -> Option<String> {
        let mut tail = vec![];
        while n.kind() == "attribute" {
            tail.push(self.text(n.child_by_field_name("attribute")?));
            n = n.child_by_field_name("object")?;
        }
        if n.kind() != "identifier" {
            return None;
        }
        let mut s = self.imports.get(&self.text(n))?.clone();
        for t in tail.iter().rev() {
            s.push('.');
            s.push_str(t);
        }
        Some(s)
    }

    fn arg(&self, n: Node, d: u32) -> Arg {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return Arg::Other;
        }
        let n = unwrap(n);
        match n.kind() {
            "string" if is_plain_string(n) => Arg::Str(self.str_value(n)),
            "integer" => self
                .text(n)
                .replace('_', "")
                .parse()
                .map_or(Arg::Other, Arg::Int),
            "unary_operator"
                if n.child_by_field_name("operator").map(|o| o.kind()) == Some("-") =>
            {
                match n
                    .child_by_field_name("argument")
                    .map(|o| self.arg(o, d + 1))
                {
                    Some(Arg::Int(v)) => Arg::Int(-v),
                    _ => Arg::Other,
                }
            }
            "identifier" | "attribute" => self.resolve(n).map_or(Arg::Other, Arg::Name),
            "list" | "tuple" => {
                Arg::List(named(n).into_iter().map(|e| self.arg(e, d + 1)).collect())
            }
            _ => Arg::Other,
        }
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            "comment" => return,
            _ if is_import(n) => {
                for (_, _, sym) in self.import_entries(n) {
                    push_use(
                        &mut self.facts,
                        UseKind::Import,
                        sym.clone(),
                        canon(&sym),
                        n,
                        func,
                    );
                }
                return;
            }
            "function_definition" | "class_definition" => {
                let name = n.child_by_field_name("name").map(|x| self.text(x));
                let is_class = n.kind() == "class_definition";
                let outer = self.cls.take();
                let f = match (&name, &outer, is_class) {
                    (Some(nm), Some(c), false) => Some(format!("{c}.{nm}")),
                    (Some(nm), _, false) => Some(nm.clone()),
                    _ => func.clone(),
                };
                if !is_class && name.is_some() {
                    self.facts.functions.extend(f.clone());
                }
                if is_class {
                    self.cls = name;
                }
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                self.cls = outer;
                return;
            }
            "string" if is_plain_string(n) => {
                // A string that is a whole statement is a docstring, not data.
                if n.parent()
                    .is_none_or(|p| p.kind() != "expression_statement")
                {
                    let value = self.str_value(n);
                    self.facts.strings.push(StrLit {
                        value,
                        line: line(n),
                        function: func.clone(),
                        in_use,
                        span: n.byte_range(),
                    });
                }
                return;
            }
            "attribute" => {
                if let Some(sym) = self.resolve(n) {
                    let c = canon(&sym);
                    push_use(&mut self.facts, UseKind::Ref, sym, c, n, func);
                    return;
                }
            }
            "call" => return self.call(n, func, d),
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let f = n.child_by_field_name("function");
        let target = f.and_then(|f| match f.kind() {
            "identifier" | "attribute" => Some(match self.resolve(f) {
                Some(s) => (canon(&s), s),
                None if f.kind() == "attribute" => {
                    let u = format!("?.{}", self.text(f.child_by_field_name("attribute")?));
                    (u.clone(), u)
                }
                None => {
                    let t = self.text(f);
                    (t.clone(), t)
                }
            }),
            _ => None,
        });
        let idx = target
            .map(|(canon, sym)| push_use(&mut self.facts, UseKind::Call, sym, canon, n, func));
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .filter(|a| a.kind() == "argument_list")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() != "comment")
            .collect();
        if let Some(i) = idx {
            let (mut pos, mut kw) = (vec![], vec![]);
            for a in &args {
                match (
                    a.kind(),
                    a.child_by_field_name("name"),
                    a.child_by_field_name("value"),
                ) {
                    ("keyword_argument", Some(k), Some(v)) => {
                        kw.push((self.text(k), self.arg(v, d + 1)))
                    }
                    ("keyword_argument", ..) => {}
                    _ => pos.push(self.arg(*a, d + 1)),
                }
            }
            self.facts.uses[i].args = pos;
            self.facts.uses[i].kwargs = kw;
        }
        // A resolved callee has nothing else to read; an unknown object may hold calls; other callees are walked.
        match (f, idx) {
            (Some(f), None) => self.walk(f, func, None, d + 1),
            (Some(f), Some(_)) if f.kind() == "attribute" && self.resolve(f).is_none() => {
                if let Some(o) = f.child_by_field_name("object") {
                    self.walk(o, func, None, d + 1);
                }
            }
            _ => {}
        }
        for a in args {
            let v = if a.kind() == "keyword_argument" {
                a.child_by_field_name("value")
            } else {
                Some(a)
            };
            if let Some(v) = v.map(unwrap) {
                self.walk(v, func, if is_plain_string(v) { idx } else { None }, d + 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    const SRC: &str = r#"
import hashlib, os
from cryptography.hazmat.primitives.asymmetric import rsa as r
from cryptography.hazmat.primitives import hashes
class Signer:
    def make(self):
        return r.generate_private_key(public_exponent=65537, key_size=2048)
def pick(name):
    return getattr(hashes, name)()
def old(x): return hashlib.md5(x)
ctx.set_ecdh_curve("prime256v1")
alg = os.environ["ALG"]
"#;

    fn facts() -> SourceFacts {
        extract(Lang::Python, SRC.as_bytes())
    }

    fn call(f: &SourceFacts, sym: &str) -> Use {
        f.uses
            .iter()
            .find(|u| u.kind == UseKind::Call && u.symbol == sym)
            .unwrap_or_else(|| panic!("no call {sym}"))
            .clone()
    }

    #[test]
    fn from_import_alias_and_kwargs() {
        let u = call(
            &facts(),
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        );
        assert_eq!(u.canonical, "rsa.generate_private_key");
        assert_eq!(u.function.as_deref(), Some("Signer.make"));
        assert!(u.kwargs.contains(&("key_size".to_string(), Arg::Int(2048))));
        assert!(
            u.kwargs
                .contains(&("public_exponent".to_string(), Arg::Int(65537)))
        );
        assert_eq!(u.line, 7);
    }

    #[test]
    fn plain_import() {
        let f = facts();
        let u = call(&f, "hashlib.md5");
        assert_eq!(u.canonical, "hashlib.md5");
        assert_eq!(u.function.as_deref(), Some("old"));
        let i = f.uses.iter().find(|u| u.symbol == "hashlib").unwrap();
        assert_eq!(i.kind, UseKind::Import);
        assert_eq!(i.function, None);
    }

    #[test]
    fn getattr_keeps_the_module() {
        let u = call(&facts(), "getattr");
        assert_eq!(
            u.args[0],
            Arg::Name("cryptography.hazmat.primitives.hashes".into())
        );
        assert_eq!(u.args[1], Arg::Other);
        assert_eq!(u.function.as_deref(), Some("pick"));
    }

    #[test]
    fn method_on_an_unknown_object() {
        let u = call(&facts(), "?.set_ecdh_curve");
        assert_eq!(u.args[0], Arg::Str("prime256v1".into()));
        assert_eq!(u.function, None);
        let f = facts();
        let i = f.uses.iter().position(|x| x == &u).unwrap();
        assert_eq!(f.strings[0].in_use, Some(i));
    }

    #[test]
    fn docstrings_and_comments_give_nothing() {
        let src = format!("{SRC}\n\"\"\"rsa.generate_private_key\"\"\"\n# md5\n");
        let f = extract(Lang::Python, src.as_bytes());
        assert_eq!(f.uses, facts().uses);
        assert_eq!(f.strings, facts().strings);
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{SRC}\ndef (:");
        let f = extract(Lang::Python, src.as_bytes());
        assert!(f.partial);
        assert!(f.uses.iter().any(|u| u.symbol == "hashlib.md5"));
        assert!(!facts().partial);
    }

    #[test]
    fn numbers_and_fstrings() {
        let f = extract(
            Lang::Python,
            b"import m\nm.f(-1, ~1, 0x10, 1_000, f'a{b}', -x)\n",
        );
        assert_eq!(
            call(&f, "m.f").args,
            vec![
                Arg::Int(-1),
                Arg::Other,
                Arg::Other,
                Arg::Int(1000),
                Arg::Other,
                Arg::Other
            ]
        );
        assert!(f.strings.is_empty());
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!("x = {}1{}", "(".repeat(100_000), ")".repeat(100_000));
        assert!(extract(Lang::Python, src.as_bytes()).partial);
    }

    #[test]
    fn functions_use_the_spelling_of_use_function() {
        let src = "def a():\n    def inner():\n        pass\nclass C:\n    def m(self):\n        pass\nf = lambda: 1\n";
        let f = extract(Lang::Python, src.as_bytes());
        let want: std::collections::BTreeSet<String> = ["a", "inner", "C.m"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(f.functions, want);
        assert!(extract(Lang::Python, b"").functions.is_empty());
        assert_eq!(crate::lang::functions("a.txt", src.as_bytes()), None);
        assert_eq!(crate::lang::functions("a.py", src.as_bytes()), Some(want));
    }
}
