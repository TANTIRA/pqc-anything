//! JavaScript and TypeScript extractor: one walk of the tree-sitter tree, import table built first.

use super::go::MAX_DEPTH;
use super::{Arg, SourceFacts, StrLit, Use, UseKind};
use crate::rules::Lang;
use std::cell::Cell;
use std::collections::HashMap;
use tree_sitter::{Node, Parser};

// shortcut: Lang::TypeScript always uses the TypeScript grammar, so a .tsx file with JSX parses
// partially; upgrade when `extract` receives the file extension.
pub fn extract(lang: Lang, source: &[u8]) -> SourceFacts {
    let language = match lang {
        Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        _ => tree_sitter_javascript::LANGUAGE.into(),
    };
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .expect("the grammar matches the tree-sitter version");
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
        cls: None,
        too_deep: Cell::new(false),
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    ex.collect_imports(root, 0);
    ex.walk(root, &None, None, 0);
    ex.facts.partial |= ex.too_deep.get();
    ex.facts
}

struct Ex<'a> {
    src: &'a [u8],
    /// Local name to the full dotted path it stands for.
    imports: HashMap<String, String>,
    /// The class whose body is being walked, until a method takes it.
    cls: Option<String>,
    too_deep: Cell<bool>,
    facts: SourceFacts,
}

fn named(n: Node) -> Vec<Node> {
    n.named_children(&mut n.walk()).collect()
}

fn line(n: Node) -> u32 {
    n.start_position().row as u32 + 1
}

/// Parentheses and the TypeScript wrappers `as`, `satisfies` and `!` hide the real expression.
fn unwrap(mut n: Node) -> Node {
    while matches!(
        n.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

/// A template string without `${}` parts is a literal.
fn is_plain_string(n: Node) -> bool {
    n.kind() == "string"
        || (n.kind() == "template_string"
            && !named(n).iter().any(|c| c.kind() == "template_substitution"))
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    // shortcut: strips the quotes only, escapes stay as written; upgrade if a rule needs decoded text.
    fn str_value(&self, n: Node) -> String {
        let r = n.byte_range();
        let inner = self.src.get(r.start + 1..r.end.saturating_sub(1));
        String::from_utf8_lossy(inner.unwrap_or_default()).into_owned()
    }

    /// The module of an import or require, without a `node:` prefix.
    fn module(&self, n: Node) -> String {
        let m = self.str_value(n);
        m.strip_prefix("node:").map_or(m.clone(), str::to_string)
    }

    /// `x = require('m')`: the local name and the module.
    fn require(&self, n: Node) -> Option<(String, String)> {
        let v = n.child_by_field_name("value")?;
        let name = n
            .child_by_field_name("name")
            .filter(|x| x.kind() == "identifier")?;
        let f = v
            .child_by_field_name("function")
            .filter(|f| self.text(*f) == "require")?;
        let arg = v.child_by_field_name("arguments")?.named_child(0)?;
        (v.kind() == "call_expression" && f.kind() == "identifier" && arg.kind() == "string")
            .then(|| (self.text(name), self.module(arg)))
    }

    /// For each name an import statement brings: (local name, path it stands for).
    /// `import 'm'` brings no name: its local name is empty.
    fn import_entries(&self, n: Node) -> Vec<(String, String)> {
        let Some(src) = n.child_by_field_name("source") else {
            return vec![];
        };
        let m = self.module(src);
        let Some(clause) = named(n).into_iter().find(|c| c.kind() == "import_clause") else {
            return vec![(String::new(), m)];
        };
        let mut out = vec![];
        for c in named(clause) {
            match c.kind() {
                "identifier" => out.push((self.text(c), m.clone())),
                "namespace_import" => {
                    if let Some(i) = named(c).first() {
                        out.push((self.text(*i), m.clone()));
                    }
                }
                "named_imports" => {
                    for s in named(c)
                        .into_iter()
                        .filter(|s| s.kind() == "import_specifier")
                    {
                        let get = |f| s.child_by_field_name(f).map(|x| self.text(x));
                        let Some(name) = get("name") else { continue };
                        out.push((get("alias").unwrap_or(name.clone()), format!("{m}.{name}")));
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn collect_imports(&mut self, n: Node, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        if n.kind() == "import_statement" {
            for (local, path) in self.import_entries(n) {
                if !local.is_empty() {
                    self.imports.insert(local, path);
                }
            }
            return;
        }
        if let Some((local, module)) = self.require(n) {
            self.imports.insert(local, module);
        }
        for c in named(n) {
            self.collect_imports(c, d + 1);
        }
    }

    /// `a.b.c` whose first name is imported: the full dotted path.
    fn resolve(&self, mut n: Node) -> Option<String> {
        let mut tail = vec![];
        while n.kind() == "member_expression" {
            tail.push(self.text(n.child_by_field_name("property")?));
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
            _ if is_plain_string(n) => Arg::Str(self.str_value(n)),
            "number" => self
                .text(n)
                .replace('_', "")
                .parse()
                .map_or(Arg::Other, Arg::Int),
            "unary_expression"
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
            "identifier" | "member_expression" => self.resolve(n).map_or(Arg::Other, Arg::Name),
            "array" => Arg::List(named(n).into_iter().map(|e| self.arg(e, d + 1)).collect()),
            "object" => Arg::Obj(
                named(n)
                    .into_iter()
                    .filter(|p| p.kind() == "pair")
                    .filter_map(|p| {
                        let k = p.child_by_field_name("key")?;
                        let key = match k.kind() {
                            "string" => self.str_value(k),
                            "property_identifier" | "number" => self.text(k),
                            _ => return None,
                        };
                        Some((key, self.arg(p.child_by_field_name("value")?, d + 1)))
                    })
                    .collect(),
            ),
            _ => Arg::Other,
        }
    }

    fn push_use(&mut self, kind: UseKind, symbol: String, n: Node, func: &Option<String>) -> usize {
        self.facts.uses.push(Use {
            kind,
            canonical: symbol.clone(),
            symbol,
            args: vec![],
            kwargs: vec![],
            function: func.clone(),
            line: line(n),
        });
        self.facts.uses.len() - 1
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            "comment" => return,
            "import_statement" => {
                for (_, path) in self.import_entries(n) {
                    self.push_use(UseKind::Import, path, n, func);
                }
                return;
            }
            "variable_declarator" => {
                if let Some((_, module)) = self.require(n) {
                    self.push_use(UseKind::Import, module, n, func);
                    return;
                }
                let is_fn = n.child_by_field_name("value").is_some_and(|v| {
                    matches!(
                        v.kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    )
                });
                let name = n
                    .child_by_field_name("name")
                    .filter(|x| x.kind() == "identifier");
                let f = match name {
                    Some(nm) if is_fn => Some(self.text(nm)),
                    _ => func.clone(),
                };
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            "function_declaration" | "generator_function_declaration" => {
                let f = n.child_by_field_name("name").map(|x| self.text(x));
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            "class_declaration" | "class" => {
                let outer = self.cls.take();
                self.cls = n.child_by_field_name("name").map(|x| self.text(x));
                for c in named(n) {
                    self.walk(c, func, None, d + 1);
                }
                self.cls = outer;
                return;
            }
            "method_definition" => {
                let f = match (n.child_by_field_name("name"), self.cls.take()) {
                    (Some(nm), Some(c)) => {
                        let f = Some(format!("{c}.{}", self.text(nm)));
                        self.cls = Some(c);
                        f
                    }
                    (Some(nm), None) => Some(self.text(nm)),
                    (None, c) => {
                        self.cls = c;
                        func.clone()
                    }
                };
                let c = self.cls.take();
                for k in named(n) {
                    self.walk(k, &f, None, d + 1);
                }
                self.cls = c;
                return;
            }
            // Only the value of a property is read: its key is a name, not data.
            "pair" => {
                if let Some(v) = n.child_by_field_name("value") {
                    self.walk(v, func, None, d + 1);
                }
                return;
            }
            _ if is_plain_string(n) => {
                let value = self.str_value(n);
                self.facts.strings.push(StrLit {
                    value,
                    line: line(n),
                    function: func.clone(),
                    in_use,
                });
                return;
            }
            "member_expression" => {
                if let Some(sym) = self.resolve(n) {
                    self.push_use(UseKind::Ref, sym, n, func);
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
        let f = n.child_by_field_name("function");
        let target = f.and_then(|f| match f.kind() {
            "identifier" | "member_expression" => Some(match self.resolve(f) {
                Some(s) => s,
                None if f.kind() == "member_expression" => {
                    format!("?.{}", self.text(f.child_by_field_name("property")?))
                }
                None => self.text(f),
            }),
            _ => None,
        });
        let idx = target.map(|sym| self.push_use(UseKind::Call, sym, n, func));
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .filter(|a| a.kind() == "arguments")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() != "comment")
            .collect();
        if let Some(i) = idx {
            self.facts.uses[i].args = args.iter().map(|a| self.arg(*a, d + 1)).collect();
        }
        // A resolved callee has nothing else to read; an unknown object may hold calls; other callees are walked.
        match (f, idx) {
            (Some(f), None) => self.walk(f, func, None, d + 1),
            (Some(f), Some(_)) if f.kind() == "member_expression" && self.resolve(f).is_none() => {
                if let Some(o) = f.child_by_field_name("object") {
                    self.walk(o, func, None, d + 1);
                }
            }
            _ => {}
        }
        for a in args {
            let a = unwrap(a);
            self.walk(a, func, if is_plain_string(a) { idx } else { None }, d + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    const SRC: &str = r#"
const crypto = require('crypto');
import { createSign as cs } from 'node:crypto';
import tls from 'tls';
class Keys { make() { return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); } }
function sign(alg) { return cs(alg); }
const s = tls.createServer({ ecdhCurve: 'X25519', maxVersion: 'TLSv1.2' });
const c = crypto.createCipheriv('aes-128-gcm', key, iv);
const e = crypto.createSign(process.env.ALG);
"#;

    fn facts() -> SourceFacts {
        extract(Lang::JavaScript, SRC.as_bytes())
    }

    fn calls(f: &SourceFacts, sym: &str) -> Vec<Use> {
        f.uses
            .iter()
            .filter(|u| u.kind == UseKind::Call && u.symbol == sym)
            .cloned()
            .collect()
    }

    fn call(f: &SourceFacts, sym: &str) -> Use {
        calls(f, sym)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("no call {sym}"))
    }

    #[test]
    fn require_and_object_argument() {
        let u = call(&facts(), "crypto.generateKeyPairSync");
        assert_eq!(u.canonical, "crypto.generateKeyPairSync");
        assert_eq!(u.function.as_deref(), Some("Keys.make"));
        assert_eq!(u.args[0], Arg::Str("rsa".into()));
        assert_eq!(
            u.args[1],
            Arg::Obj(vec![("modulusLength".into(), Arg::Int(2048))])
        );
        assert_eq!(u.line, 5);
    }

    #[test]
    fn named_import_alias_without_node_prefix() {
        let f = facts();
        let u = calls(&f, "crypto.createSign")
            .into_iter()
            .find(|u| u.function.as_deref() == Some("sign"))
            .unwrap();
        assert_eq!(u.args[0], Arg::Other);
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "crypto.createSign")
        );
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "crypto")
        );
    }

    #[test]
    fn default_import() {
        let u = call(&facts(), "tls.createServer");
        assert_eq!(
            u.args[0],
            Arg::Obj(vec![
                ("ecdhCurve".into(), Arg::Str("X25519".into())),
                ("maxVersion".into(), Arg::Str("TLSv1.2".into())),
            ])
        );
    }

    #[test]
    fn string_argument() {
        let f = facts();
        let u = call(&f, "crypto.createCipheriv");
        assert_eq!(u.args[0], Arg::Str("aes-128-gcm".into()));
        let i = f.uses.iter().position(|x| x == &u).unwrap();
        assert!(
            f.strings
                .iter()
                .any(|s| s.value == "aes-128-gcm" && s.in_use == Some(i))
        );
    }

    #[test]
    fn environment_argument_is_other() {
        let f = facts();
        let u = calls(&f, "crypto.createSign")
            .into_iter()
            .find(|u| u.function.is_none())
            .unwrap();
        assert_eq!(u.args[0], Arg::Other);
    }

    #[test]
    fn typescript_parses() {
        let src = "import { createHash } from 'crypto';\nexport function h(x: string): string { return createHash('md5').update(x).digest('hex'); }";
        let f = extract(Lang::TypeScript, src.as_bytes());
        assert!(!f.partial);
        let u = call(&f, "crypto.createHash");
        assert_eq!(u.args[0], Arg::Str("md5".into()));
        assert_eq!(u.function.as_deref(), Some("h"));
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{SRC}\nfunction (:");
        let f = extract(Lang::JavaScript, src.as_bytes());
        assert!(f.partial);
        assert!(!calls(&f, "crypto.createCipheriv").is_empty());
        assert!(!facts().partial);
    }

    #[test]
    fn numbers_templates_and_namespace_imports() {
        let f = extract(
            Lang::JavaScript,
            b"import * as m from 'm';\nconst f = () => m.f(-1, ~1, 0x10, 1_000, `a${b}`, `plain`, -x, [1, 'a'], { 'k': 1, 2: 3, ...z, [w]: 4 });\n",
        );
        let u = call(&f, "m.f");
        assert_eq!(u.function.as_deref(), Some("f"));
        assert_eq!(
            u.args,
            vec![
                Arg::Int(-1),
                Arg::Other,
                Arg::Other,
                Arg::Int(1000),
                Arg::Other,
                Arg::Str("plain".into()),
                Arg::Other,
                Arg::List(vec![Arg::Int(1), Arg::Str("a".into())]),
                Arg::Obj(vec![("k".into(), Arg::Int(1)), ("2".into(), Arg::Int(3))]),
            ]
        );
    }

    #[test]
    fn method_on_an_unknown_object() {
        let f = extract(Lang::JavaScript, b"ctx.setEcdhCurve('prime256v1');\n");
        let u = call(&f, "?.setEcdhCurve");
        assert_eq!(u.args[0], Arg::Str("prime256v1".into()));
    }

    #[test]
    fn function_expression_takes_the_variable_name() {
        let f = extract(Lang::JavaScript, b"const g = function () { h.k(1); };\n");
        assert_eq!(call(&f, "?.k").function.as_deref(), Some("g"));
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!("x = {}1{}", "(".repeat(100_000), ")".repeat(100_000));
        assert!(extract(Lang::JavaScript, src.as_bytes()).partial);
    }
}
