//! JavaScript and TypeScript extractor: one walk of the tree-sitter tree, import table built first.

use super::{Arg, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, parse, push_use};
use crate::rules::Lang;
use std::cell::Cell;
use std::collections::HashMap;
use tree_sitter::Node;

pub fn extract(lang: Lang, source: &[u8]) -> SourceFacts {
    let mut tree = parse(
        match lang {
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            _ => tree_sitter_javascript::LANGUAGE.into(),
        },
        source,
    );
    // `extract` gets no file name: a TypeScript file with errors is tried again as TSX.
    if lang == Lang::TypeScript
        && tree.as_ref().is_none_or(|t| t.root_node().has_error())
        && let Some(t) = parse(tree_sitter_typescript::LANGUAGE_TSX.into(), source)
            .filter(|t| !t.root_node().has_error())
    {
        tree = Some(t);
    }
    let Some(tree) = tree else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        imports: HashMap::new(),
        consts: HashMap::new(),
        cls: None,
        too_deep: Cell::new(false),
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    ex.collect_imports(root, 0);
    ex.collect_consts(root);
    ex.walk(root, &None, None, 0);
    ex.facts.too_deep = ex.too_deep.get();
    ex.facts.partial |= ex.facts.too_deep;
    ex.facts
}

struct Ex<'a> {
    src: &'a [u8],
    /// Local name to the full dotted path it stands for.
    imports: HashMap<String, String>,
    /// Top-level `const NAME = '<literal>'` of the file: name to the literal.
    // shortcut: a parameter or local of the same name still reads as the literal (a false finding,
    // never a missed one); track scopes if that shows up.
    consts: HashMap<String, String>,
    /// The class whose body is being walked, until a method takes it.
    cls: Option<String>,
    too_deep: Cell<bool>,
    facts: SourceFacts,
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
        match m.strip_prefix("node:") {
            Some(s) => s.to_string(),
            None => m,
        }
    }

    /// `require('m')` or `import('m')`, with an `await` in front: the module.
    fn require_module(&self, n: Node) -> Option<String> {
        let n = if n.kind() == "await_expression" {
            n.named_child(0)?
        } else {
            n
        };
        let f = n.child_by_field_name("function")?;
        let arg = n.child_by_field_name("arguments")?.named_child(0)?;
        (n.kind() == "call_expression"
            && (f.kind() == "import" || (f.kind() == "identifier" && self.text(f) == "require"))
            && arg.kind() == "string")
            .then(|| self.module(arg))
    }

    /// For each name a declarator binds from a module: (local name, path it stands for).
    fn bindings(&self, n: Node) -> Vec<(String, String)> {
        let (Some(name), Some(v)) = (
            n.child_by_field_name("name"),
            n.child_by_field_name("value"),
        ) else {
            return vec![];
        };
        if name.kind() == "identifier" {
            let path = self.require_module(v).or_else(|| self.resolve(v));
            return path.map(|p| (self.text(name), p)).into_iter().collect();
        }
        let Some(m) = self
            .require_module(v)
            .filter(|_| name.kind() == "object_pattern")
        else {
            return vec![];
        };
        named(name)
            .into_iter()
            .filter_map(|p| match p.kind() {
                "shorthand_property_identifier_pattern" => {
                    Some((self.text(p), format!("{m}.{}", self.text(p))))
                }
                "pair_pattern" => {
                    let key = self.text(p.child_by_field_name("key")?);
                    let local = p
                        .child_by_field_name("value")
                        .filter(|v| v.kind() == "identifier")?;
                    Some((self.text(local), format!("{m}.{key}")))
                }
                _ => None,
            })
            .collect()
    }

    /// For each name an import statement brings: (local name, path it stands for).
    /// `import 'm'` brings no name: its local name is empty.
    fn import_entries(&self, n: Node) -> Vec<(String, String)> {
        let clause = named(n)
            .into_iter()
            .find(|c| matches!(c.kind(), "import_clause" | "import_require_clause"));
        let Some(src) = n
            .child_by_field_name("source")
            .or_else(|| clause?.child_by_field_name("source"))
        else {
            return vec![];
        };
        let m = self.module(src);
        let Some(clause) = clause else {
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
        if n.kind() == "variable_declarator" {
            self.imports.extend(self.bindings(n));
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
        let mut s = match n.kind() {
            "identifier" => self.imports.get(&self.text(n))?.clone(),
            "call_expression" => self.require_module(n)?,
            _ => return None,
        };
        for t in tail.iter().rev() {
            s.push('.');
            s.push_str(t);
        }
        Some(s)
    }

    fn collect_consts(&mut self, root: Node) {
        for top in named(root) {
            let decl = match top.kind() {
                "export_statement" => top.child_by_field_name("declaration"),
                _ => Some(top),
            };
            let Some(decl) = decl.filter(|x| x.kind() == "lexical_declaration") else {
                continue;
            };
            if decl
                .child_by_field_name("kind")
                .map(|k| self.text(k))
                .as_deref()
                != Some("const")
            {
                continue;
            }
            for v in named(decl)
                .into_iter()
                .filter(|v| v.kind() == "variable_declarator")
            {
                if let (Some(name), Some(value)) = (
                    v.child_by_field_name("name")
                        .filter(|x| x.kind() == "identifier"),
                    v.child_by_field_name("value")
                        .map(unwrap)
                        .filter(|x| is_plain_string(*x)),
                ) {
                    self.consts.insert(self.text(name), self.str_value(value));
                }
            }
        }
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
            "identifier" | "member_expression" => match self.resolve(n) {
                Some(s) => Arg::Name(s),
                None => self
                    .consts
                    .get(&self.text(n))
                    .map_or(Arg::Other, |v| Arg::Str(v.clone())),
            },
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

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            "comment" => return,
            "import_statement" => {
                for (_, path) in self.import_entries(n) {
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
            "variable_declarator" => {
                if let Some(module) = n
                    .child_by_field_name("value")
                    .and_then(|v| self.require_module(v))
                {
                    push_use(
                        &mut self.facts,
                        UseKind::Import,
                        module.clone(),
                        module,
                        n,
                        func,
                    );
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
                if let (Some(nm), true) = (name, is_fn) {
                    self.facts.functions.insert(self.text(nm));
                }
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            "function_declaration" | "generator_function_declaration" => {
                let f = n.child_by_field_name("name").map(|x| self.text(x));
                self.facts.functions.extend(f.clone());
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
                let c = self.cls.take();
                let f = match (n.child_by_field_name("name"), &c) {
                    (Some(nm), Some(c)) => Some(format!("{c}.{}", self.text(nm))),
                    (Some(nm), None) => Some(self.text(nm)),
                    (None, _) => func.clone(),
                };
                if n.child_by_field_name("name").is_some() {
                    self.facts.functions.extend(f.clone());
                }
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
                    span: n.byte_range(),
                });
                return;
            }
            "member_expression" => {
                if let Some(sym) = self.resolve(n) {
                    push_use(&mut self.facts, UseKind::Ref, sym.clone(), sym, n, func);
                    return;
                }
            }
            "call_expression" | "new_expression" => return self.call(n, func, d),
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let f = n
            .child_by_field_name("function")
            .or_else(|| n.child_by_field_name("constructor"));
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
        let idx =
            target.map(|sym| push_use(&mut self.facts, UseKind::Call, sym.clone(), sym, n, func));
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
            // In a chain over several lines the call is on the line of its name, `.createHash(`.
            if let Some(p) = f.and_then(|f| f.child_by_field_name("property")) {
                self.facts.uses[i].line = line(p);
            }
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

    /// A top-level `const` string is read as its literal, in JavaScript and TypeScript alike.
    #[test]
    fn file_constants_are_read_as_literals() {
        for (lang, src) in [
            (
                Lang::JavaScript,
                "const crypto = require('crypto');\nconst T = 'ec';\nlet U = 'rsa';\nfunction f() { crypto.generateKeyPair(T, {}); crypto.generateKeyPair(U, {}); }\n",
            ),
            (
                Lang::TypeScript,
                "import * as crypto from 'crypto';\nexport const T = 'ec' as const;\nlet U = 'rsa';\nfunction f() { crypto.generateKeyPair(T, {}); crypto.generateKeyPair(U, {}); }\n",
            ),
        ] {
            let f = extract(lang, src.as_bytes());
            let args: Vec<_> = calls(&f, "crypto.generateKeyPair")
                .into_iter()
                .map(|u| u.args[0].clone())
                .collect();
            assert_eq!(args, [Arg::Str("ec".into()), Arg::Other], "{src}");
        }
    }

    #[test]
    fn a_chained_call_is_on_the_line_of_its_name() {
        let f = extract(
            Lang::JavaScript,
            b"import * as c from 'crypto';\nconst h = c\n  .createHash(\n    'sha1',\n  );\n",
        );
        assert_eq!(call(&f, "crypto.createHash").line, 3);
    }

    fn one(src: &str, lang: Lang, sym: &str) -> Use {
        let f = extract(lang, src.as_bytes());
        assert!(!f.partial, "{src}");
        call(&f, sym)
    }

    #[test]
    fn require_and_import_forms() {
        let js = Lang::JavaScript;
        for src in [
            "const { createHash } = require('crypto'); createHash('md5');",
            "const { createHash: ch } = require('crypto'); ch('md5');",
            "require('crypto').createHash('md5');",
            "const ch = require('crypto').createHash; ch('md5');",
            "async function f() { const { createHash } = await import('crypto'); createHash('md5'); }",
        ] {
            assert_eq!(
                one(src, js, "crypto.createHash").args[0],
                Arg::Str("md5".into())
            );
        }
        let u = one(
            "const { generateKeyPairSync: gk } = require('node:crypto'); gk('rsa');",
            js,
            "crypto.generateKeyPairSync",
        );
        assert_eq!(u.args[0], Arg::Str("rsa".into()));
        let ts = "import crypto = require('crypto');\ncrypto.createHash('md5');";
        assert_eq!(
            one(ts, Lang::TypeScript, "crypto.createHash").args[0],
            Arg::Str("md5".into())
        );
    }

    #[test]
    fn tsx_parses() {
        let src = "import { createHash } from 'crypto';\nexport function C() { const h = createHash('md5'); return <div>{h}</div>; }";
        let u = one(src, Lang::TypeScript, "crypto.createHash");
        assert_eq!(u.function.as_deref(), Some("C"));
    }

    #[test]
    fn new_expression_is_a_call() {
        let src = "import https from 'https';\nimport { SignJWT } from 'jose';\nconst a = new https.Agent({ minVersion: 'TLSv1' });\nconst j = new SignJWT({});";
        let f = extract(Lang::JavaScript, src.as_bytes());
        assert_eq!(
            call(&f, "https.Agent").args[0],
            Arg::Obj(vec![("minVersion".into(), Arg::Str("TLSv1".into()))])
        );
        call(&f, "jose.SignJWT");
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!("x = {}1{}", "(".repeat(100_000), ")".repeat(100_000));
        assert!(extract(Lang::JavaScript, src.as_bytes()).partial);
    }

    #[test]
    fn functions_use_the_spelling_of_use_function() {
        let src = "function a() {}\nclass K { m() {} }\nconst g = () => 1;\nconst h = function () {};\n[1].map(() => 2);\n";
        let f = extract(Lang::JavaScript, src.as_bytes());
        let want: std::collections::BTreeSet<String> = ["a", "K.m", "g", "h"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(f.functions, want);
        assert!(extract(Lang::JavaScript, b"").functions.is_empty());
        assert_eq!(crate::lang::functions("a.txt", src.as_bytes()), None);
        assert_eq!(crate::lang::functions("a.js", src.as_bytes()), Some(want));
    }
}
