//! Java extractor: one walk of the tree-sitter tree, import table built first.
//! A type brought by a wildcard import keeps its written name; each candidate full name goes in
//! `Use::also`, in file order.

use super::{Arg, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, push_use};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub fn extract(source: &[u8]) -> SourceFacts {
    let Some(tree) = super::parse(tree_sitter_java::LANGUAGE.into(), source) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        imports: HashMap::new(),
        statics: HashSet::new(),
        consts: HashMap::new(),
        const_reads: vec![],
        wildcards: vec![],
        cls: None,
        too_deep: Cell::new(false),
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    // Imports stand only at the top of a file.
    for n in named(root)
        .into_iter()
        .filter(|n| n.kind() == "import_declaration")
    {
        let (path, wildcard, is_static) = ex.import(n);
        match path.rsplit_once('.') {
            // shortcut: `import static a.b.C.*;` brings members no table names; read them if a rule needs one.
            _ if wildcard && is_static => {}
            _ if wildcard => {
                if !ex.wildcards.contains(&path) {
                    ex.wildcards.push(path)
                }
            }
            Some((_, last)) => {
                if is_static {
                    ex.statics.insert(last.to_string());
                }
                ex.imports.insert(last.to_string(), path.clone());
            }
            None => {}
        }
    }
    let mut consts = HashMap::new();
    ex.constants(root, &mut consts, 0);
    ex.consts = consts
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    ex.walk(root, &None, None, 0);
    // A constant's literal belongs to the first call that reads it: the call's rule covers it.
    for (name, idx) in std::mem::take(&mut ex.const_reads) {
        let (value, at) = &ex.consts[&name];
        if let Some(s) = ex.facts.strings.iter_mut().find(|s| {
            s.in_use.is_none() && s.line == *at && s.function.is_none() && s.value == *value
        }) {
            s.in_use = Some(idx);
        }
    }
    ex.facts.too_deep = ex.too_deep.get();
    ex.facts.partial |= ex.facts.too_deep;
    ex.facts
}

struct Ex<'a> {
    src: &'a [u8],
    /// Simple name (a type, or a member of a static import) to its full name.
    imports: HashMap<String, String>,
    /// Simple names brought by `import static a.b.C.NAME;`.
    statics: HashSet<String>,
    /// `static final String` fields of the file whose value is a literal (or literals joined by `+`).
    consts: HashMap<String, (String, u32)>,
    /// (constant, use index) for each call argument that is a file constant, in walk order.
    const_reads: Vec<(String, usize)>,
    /// Packages of `import a.b.*;`, in file order.
    wildcards: Vec<String>,
    /// The class whose body is being walked.
    cls: Option<String>,
    too_deep: Cell<bool>,
    facts: SourceFacts,
}

/// The last `k` dot-separated parts: what a reader writes.
fn tail(symbol: &str, k: usize) -> String {
    let parts: Vec<&str> = symbol.rsplitn(k + 1, '.').collect();
    let n = parts.len().min(k);
    parts[..n]
        .iter()
        .rev()
        .copied()
        .collect::<Vec<_>>()
        .join(".")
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

fn is_type_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_uppercase())
}

/// A string with no template parts.
fn is_plain_string(n: Node) -> bool {
    n.kind() == "string_literal" && !named(n).iter().any(|c| c.kind() == "string_interpolation")
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    // shortcut: strips the quotes only, escapes stay as written; upgrade if a rule needs decoded text.
    fn str_value(&self, n: Node) -> String {
        let t = self.text(n);
        let q = if t.starts_with("\"\"\"") { 3 } else { 1 };
        t.get(q..t.len().saturating_sub(q))
            .unwrap_or_default()
            .to_string()
    }

    /// (path, wildcard, static) of an import declaration.
    fn import(&self, n: Node) -> (String, bool, bool) {
        let path = named(n)
            .into_iter()
            .find(|c| matches!(c.kind(), "scoped_identifier" | "identifier"))
            .map(|c| self.text(c))
            .unwrap_or_default();
        let mut c = n.walk();
        let kids: Vec<Node> = n.children(&mut c).collect();
        let wildcard = kids.iter().any(|c| c.kind() == "asterisk");
        let is_static = kids.iter().any(|c| c.kind() == "static");
        (path, wildcard, is_static)
    }

    /// A name written as `a.b.C` (identifiers and field accesses only), as written.
    fn dotted(&self, n: Node, d: u32) -> Option<String> {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return None;
        }
        match n.kind() {
            "identifier" | "type_identifier" => Some(self.text(n)),
            "field_access" | "scoped_identifier" | "scoped_type_identifier" => {
                let parts: Vec<Node> = named(n);
                if parts.iter().all(|p| {
                    matches!(
                        p.kind(),
                        "identifier"
                            | "type_identifier"
                            | "field_access"
                            | "scoped_identifier"
                            | "scoped_type_identifier"
                    )
                }) {
                    let mut out = vec![];
                    for p in parts {
                        out.push(self.dotted(p, d + 1)?);
                    }
                    Some(out.join("."))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// A written name to (symbol, also): an imported first part is replaced by its full name; a
    /// type name that no import names takes one candidate per wildcard import. `None` for a
    /// name that starts with a variable.
    fn resolve(&self, written: &str) -> Option<(String, Vec<String>)> {
        let (first, rest) = match written.split_once('.') {
            Some((f, r)) => (f, Some(r)),
            None => (written, None),
        };
        let join = |head: &str| match rest {
            Some(r) => format!("{head}.{r}"),
            None => head.to_string(),
        };
        if let Some(full) = self.imports.get(first) {
            return Some((join(full), vec![]));
        }
        if is_type_name(first) {
            let also = self
                .wildcards
                .iter()
                .map(|w| format!("{w}.{written}"))
                .collect();
            return Some((written.to_string(), also));
        }
        // A lower-case first part with more parts is a package: `java.security.MessageDigest`.
        rest.is_some_and(|r| r.split('.').any(is_type_name))
            .then(|| (written.to_string(), vec![]))
    }

    fn arg(&self, n: Node, d: u32) -> Arg {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return Arg::Other;
        }
        let n = unwrap(n);
        match n.kind() {
            "string_literal" if is_plain_string(n) => Arg::Str(self.str_value(n)),
            "decimal_integer_literal" => self
                .text(n)
                .trim_end_matches(['l', 'L'])
                .replace('_', "")
                .parse()
                .map_or(Arg::Other, Arg::Int),
            "unary_expression"
                if n.child_by_field_name("operator").map(|o| o.kind()) == Some("-") =>
            {
                match n.child_by_field_name("operand").map(|o| self.arg(o, d + 1)) {
                    Some(Arg::Int(v)) => Arg::Int(-v),
                    _ => Arg::Other,
                }
            }
            "identifier" => {
                let t = self.text(n);
                match (self.consts.get(&t), self.imports.get(&t)) {
                    (Some((v, _)), _) => Arg::Str(v.clone()),
                    (None, Some(s)) => Arg::Name(s.clone()),
                    _ => Arg::Other,
                }
            }
            "binary_expression" => self.joined(n, d).map_or(Arg::Other, Arg::Str),
            "field_access" => self
                .dotted(n, d)
                .and_then(|w| self.resolve(&w))
                .map_or(Arg::Other, |(s, _)| Arg::Name(s)),
            _ => Arg::Other,
        }
    }

    /// `a + b` where each side is a string literal or a file constant: the joined text.
    fn joined(&self, n: Node, d: u32) -> Option<String> {
        if n.kind() != "binary_expression"
            || n.child_by_field_name("operator").map(|o| o.kind()) != Some("+")
        {
            return None;
        }
        let mut out = String::new();
        for side in ["left", "right"] {
            match self.arg(n.child_by_field_name(side)?, d + 1) {
                Arg::Str(s) => out.push_str(&s),
                _ => return None,
            }
        }
        Some(out)
    }

    /// Every `static final String NAME = <literal>;` field with the line of its value; a name
    /// declared twice maps to `None`.
    // shortcut: one table for the file, so a parameter or local that shadows a field still reads as
    // the field's literal (a false finding, never a missed one); upgrade to scoped lookup if that
    // shows up in real code.
    fn constants(&self, n: Node, out: &mut HashMap<String, Option<(String, u32)>>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        if n.kind() == "field_declaration" {
            let mods = named(n)
                .into_iter()
                .find(|c| c.kind() == "modifiers")
                .map(|m| self.text(m))
                .unwrap_or_default();
            let words: Vec<&str> = mods.split_whitespace().collect();
            let is_string = n
                .child_by_field_name("type")
                .is_some_and(|t| self.text(t) == "String");
            if is_string && words.contains(&"static") && words.contains(&"final") {
                for v in named(n)
                    .into_iter()
                    .filter(|c| c.kind() == "variable_declarator")
                {
                    let (Some(name), Some(value)) = (
                        v.child_by_field_name("name"),
                        v.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    let value = unwrap(value);
                    let s = if is_plain_string(value) {
                        Some(self.str_value(value))
                    } else {
                        // Literals only: a constant built from another constant is not read here.
                        self.joined_literals(value, d + 1)
                    };
                    let at = line(value);
                    let name = self.text(name);
                    let dup = out.contains_key(&name);
                    out.insert(name, if dup { None } else { s.map(|s| (s, at)) });
                }
            }
            return;
        }
        for c in named(n) {
            self.constants(c, out, d + 1);
        }
    }

    /// `"a" + "b"` of plain literals only, before the constants are known.
    fn joined_literals(&self, n: Node, d: u32) -> Option<String> {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return None;
        }
        let n = unwrap(n);
        if is_plain_string(n) {
            return Some(self.str_value(n));
        }
        if n.kind() != "binary_expression"
            || n.child_by_field_name("operator").map(|o| o.kind()) != Some("+")
        {
            return None;
        }
        let l = self.joined_literals(n.child_by_field_name("left")?, d + 1)?;
        let r = self.joined_literals(n.child_by_field_name("right")?, d + 1)?;
        Some(l + &r)
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.too_deep.set(true);
            return;
        }
        match n.kind() {
            "line_comment" | "block_comment" => return,
            "import_declaration" => {
                let (path, _, _) = self.import(n);
                let c = tail(&path, 2);
                push_use(&mut self.facts, UseKind::Import, path, c, n, func);
                return;
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                let name = n.child_by_field_name("name").map(|x| self.text(x));
                let outer = std::mem::replace(&mut self.cls, name);
                for c in named(n) {
                    self.walk(c, func, None, d + 1);
                }
                self.cls = outer;
                return;
            }
            "method_declaration" | "constructor_declaration" => {
                let name = n.child_by_field_name("name").map(|x| self.text(x));
                let f = match (&self.cls, name) {
                    (Some(c), Some(m)) => Some(format!("{c}.{m}")),
                    (None, m) => m,
                    (_, None) => func.clone(),
                };
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            "string_literal" if is_plain_string(n) => {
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
            "field_access" => {
                if let Some((sym, also)) = self.dotted(n, d).and_then(|w| self.resolve(&w)) {
                    let i = push_use(
                        &mut self.facts,
                        UseKind::Ref,
                        sym.clone(),
                        tail(&sym, 2),
                        n,
                        func,
                    );
                    self.facts.uses[i].also = also;
                    return;
                }
            }
            // A member brought by `import static`, written alone: `initialize(ML_KEM_768)`.
            "identifier" if self.statics.contains(&self.text(n)) => {
                let sym = self.imports[&self.text(n)].clone();
                let c = tail(&sym, 2);
                push_use(&mut self.facts, UseKind::Ref, sym, c, n, func);
                return;
            }
            "method_invocation" | "object_creation_expression" => return self.call(n, func, d),
            _ => {}
        }
        // The literals of a joined argument belong to the call, as a plain literal does.
        let keep = in_use.filter(|_| n.kind() == "binary_expression");
        for c in named(n) {
            self.walk(c, func, keep, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let mut walk_first: Vec<Node> = vec![];
        let (sym, also, canon) = if n.kind() == "object_creation_expression" {
            // `new C(...)`: the type, without its type arguments.
            let mut t = n.child_by_field_name("type");
            if let Some(g) = t.filter(|t| t.kind() == "generic_type") {
                t = g.named_child(0);
            }
            if let Some(o) = n.child_by_field_name("object") {
                walk_first.push(o);
            }
            match t
                .and_then(|t| self.dotted(t, d))
                .and_then(|w| self.resolve(&w))
            {
                Some((s, a)) => {
                    let c = tail(&s, 1);
                    (s, a, c)
                }
                None => {
                    let w = t.map(|t| self.text(t)).unwrap_or_default();
                    (w.clone(), vec![], w)
                }
            }
        } else {
            let m = n
                .child_by_field_name("name")
                .map(|x| self.text(x))
                .unwrap_or_default();
            match n.child_by_field_name("object") {
                None => match self.imports.get(&m) {
                    Some(s) => (s.clone(), vec![], tail(s, 2)),
                    None => (m.clone(), vec![], m),
                },
                Some(o) => match self.dotted(o, d).and_then(|w| self.resolve(&w)) {
                    Some((s, a)) => {
                        let s = format!("{s}.{m}");
                        let a = a.into_iter().map(|x| format!("{x}.{m}")).collect();
                        let c = tail(&s, 2);
                        (s, a, c)
                    }
                    None => {
                        walk_first.push(o);
                        let u = format!("?.{m}");
                        (u.clone(), vec![], u)
                    }
                },
            }
        };
        let idx = push_use(&mut self.facts, UseKind::Call, sym, canon, n, func);
        self.facts.uses[idx].also = also;
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| !matches!(a.kind(), "line_comment" | "block_comment"))
            .collect();
        self.facts.uses[idx].args = args.iter().map(|a| self.arg(*a, d + 1)).collect();
        for o in walk_first {
            self.walk(o, func, None, d + 1);
        }
        for a in args {
            let v = unwrap(a);
            if v.kind() == "identifier" {
                let t = self.text(v);
                if self.consts.contains_key(&t) {
                    self.const_reads.push((t, idx));
                }
            }
            let joined = matches!(self.arg(v, d + 1), Arg::Str(_));
            let iu = (is_plain_string(v) || joined).then_some(idx);
            self.walk(v, func, iu, d + 1);
        }
        // An anonymous class body.
        for b in named(n).into_iter().filter(|c| c.kind() == "class_body") {
            self.walk(b, func, None, d + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    const SRC: &str = r#"package app;

import java.security.KeyPairGenerator;
import javax.crypto.*;
import java.security.spec.NamedParameterSpec;

class Keys {
    Object make() throws Exception {
        return KeyPairGenerator.getInstance("RSA");
    }
    void old(byte[] k) throws Exception {
        Cipher c = Cipher.getInstance("DES");
        c.init(1, null);
        Object g = KeyPairGenerator.getInstance("ML-KEM");
        g.initialize(NamedParameterSpec.ML_KEM_768);
    }
}
"#;

    fn facts() -> SourceFacts {
        extract(Lang::Java, SRC.as_bytes())
    }

    fn call(f: &SourceFacts, sym: &str) -> Use {
        f.uses
            .iter()
            .find(|u| u.kind == UseKind::Call && u.symbol == sym)
            .unwrap_or_else(|| panic!("no call {sym}: {:#?}", f.uses))
            .clone()
    }

    #[test]
    fn explicit_import_resolves() {
        let f = facts();
        let u = call(&f, "java.security.KeyPairGenerator.getInstance");
        assert_eq!(u.args[0], Arg::Str("RSA".into()));
        assert_eq!(u.function.as_deref(), Some("Keys.make"));
        assert_eq!(u.canonical, "KeyPairGenerator.getInstance");
        assert!(u.also.is_empty());
        assert_eq!(u.line, 9);
        let i = f.uses.iter().position(|x| x == &u).unwrap();
        assert!(
            f.strings
                .iter()
                .any(|s| s.value == "RSA" && s.in_use == Some(i))
        );
        let imp = f
            .uses
            .iter()
            .find(|u| u.kind == UseKind::Import && u.symbol == "java.security.KeyPairGenerator");
        assert!(imp.is_some(), "{:#?}", f.uses);
    }

    #[test]
    fn wildcard_import_fills_also() {
        let f = facts();
        let u = call(&f, "Cipher.getInstance");
        assert_eq!(u.also, ["javax.crypto.Cipher.getInstance"]);
        assert_eq!(u.args[0], Arg::Str("DES".into()));
        assert_eq!(u.function.as_deref(), Some("Keys.old"));
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "javax.crypto")
        );
        // A call on a local object, and a constant of an imported type as an argument and a reference.
        let init = call(&f, "?.initialize");
        assert_eq!(
            init.args[0],
            Arg::Name("java.security.spec.NamedParameterSpec.ML_KEM_768".into())
        );
        assert!(f.uses.iter().any(|u| u.kind == UseKind::Ref
            && u.symbol == "java.security.spec.NamedParameterSpec.ML_KEM_768"
            && u.canonical == "NamedParameterSpec.ML_KEM_768"));
    }

    #[test]
    fn new_resolves_like_a_type() {
        let f = extract(
            Lang::Java,
            b"import java.util.*;\nimport a.b.Box;\nclass A { void f() { new Box(1); new Thing(); } }\n",
        );
        assert_eq!(call(&f, "a.b.Box").args, [Arg::Int(1)]);
        assert_eq!(call(&f, "Thing").also, ["java.util.Thing"]);
    }

    #[test]
    fn a_static_import_written_alone_is_a_reference() {
        let f = extract(
            Lang::Java,
            b"import static java.security.spec.NamedParameterSpec.ML_KEM_1024;\nclass A { void f(Object g) { g.initialize(ML_KEM_1024); int ML = 1; } }\n",
        );
        let r: Vec<_> = f.uses.iter().filter(|u| u.kind == UseKind::Ref).collect();
        assert_eq!(r.len(), 1, "{:#?}", f.uses);
        assert_eq!(
            r[0].symbol,
            "java.security.spec.NamedParameterSpec.ML_KEM_1024"
        );
        assert_eq!(r[0].line, 2);
    }

    #[test]
    fn file_constants_and_joined_literals_are_read() {
        let src = r#"import javax.crypto.Cipher;
class A {
    private static final String ALG = "RSA";
    static final String MODE = "/CBC" + "/PKCS5Padding";
    private final String notStatic = "DES";
    static String notFinal = "DES";
    void f(String v) throws Exception {
        Cipher.getInstance(ALG);
        Cipher.getInstance("AES" + MODE);
        Cipher.getInstance("SHA256with" + "ECDSA");
        Cipher.getInstance(notStatic);
        Cipher.getInstance(notFinal);
        Cipher.getInstance("AES" + v);
    }
}
"#;
        let f = extract(Lang::Java, src.as_bytes());
        let args: Vec<Arg> = f
            .uses
            .iter()
            .filter(|u| u.symbol == "javax.crypto.Cipher.getInstance")
            .map(|u| u.args[0].clone())
            .collect();
        assert_eq!(
            args,
            [
                Arg::Str("RSA".into()),
                Arg::Str("AES/CBC/PKCS5Padding".into()),
                Arg::Str("SHA256withECDSA".into()),
                Arg::Other,
                Arg::Other,
                Arg::Other,
            ]
        );
        // A constant's literal belongs to the first call that reads it, so the screen skips it.
        let rsa = f.strings.iter().find(|s| s.value == "RSA").unwrap();
        assert_eq!(rsa.in_use.map(|i| f.uses[i].line), Some(8));
        // The literals of a joined argument belong to its call, so the screen skips them.
        let ecdsa = f.strings.iter().find(|s| s.value == "ECDSA").unwrap();
        assert!(ecdsa.in_use.is_some());
        let v = f.strings.iter().filter(|s| s.line == 13).count();
        assert_eq!(v, 1);
        assert!(
            f.strings
                .iter()
                .find(|s| s.line == 13)
                .unwrap()
                .in_use
                .is_none()
        );
    }

    #[test]
    fn a_constant_declared_twice_is_not_read() {
        let src = "class A { static final String X = \"RSA\"; void f() { g(X); } }\nclass B { static final String X = \"DES\"; }\n";
        let f = extract(Lang::Java, src.as_bytes());
        assert_eq!(
            f.uses.iter().find(|u| u.symbol == "g").unwrap().args,
            [Arg::Other]
        );
    }

    #[test]
    fn comments_give_nothing() {
        let src = format!(
            "{SRC}\n// KeyPairGenerator.getInstance(\"RSA\")\n/** Cipher.getInstance(\"DES\") */\n/* MD5 */\n"
        );
        let f = extract(Lang::Java, src.as_bytes());
        assert_eq!(f.uses, facts().uses);
        assert_eq!(f.strings, facts().strings);
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{SRC}\nclass B {{ void f( {{ \n");
        let f = extract(Lang::Java, src.as_bytes());
        assert!(f.partial);
        assert!(
            f.uses
                .iter()
                .any(|u| u.symbol == "java.security.KeyPairGenerator.getInstance")
        );
        assert!(!facts().partial);
    }

    #[test]
    fn long_dotted_and_call_chains_stop_and_are_partial() {
        let dotted = format!("class A {{ Object x = A{}; }}", ".b".repeat(20_000));
        assert!(extract(Lang::Java, dotted.as_bytes()).partial);
        let arg = format!("class A {{ void f() {{ g(A{}); }} }}", ".b".repeat(20_000));
        assert!(extract(Lang::Java, arg.as_bytes()).partial);
        let calls = format!("class A {{ void f() {{ a{}; }} }}", ".b()".repeat(20_000));
        assert!(extract(Lang::Java, calls.as_bytes()).partial);
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        let src = format!(
            "class A {{ int x = {}1{}; }}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert!(extract(Lang::Java, src.as_bytes()).partial);
    }
}
