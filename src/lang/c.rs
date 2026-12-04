//! C and C++ extractor: one walk of the tree-sitter tree, the grammar chosen by the language.
//! `#include` is an import use; a call keeps its callee as written (`Botan::RSA_PrivateKey`), and a
//! call through a field or pointer is `?.name`. Macros are not expanded: a `#define` body is not read.

use super::{Arg, Lang, MAX_DEPTH, SourceFacts, StrLit, UseKind, line, named, push_use};
use tree_sitter::Node;

pub fn extract(lang: Lang, source: &[u8]) -> SourceFacts {
    let grammar = if lang == Lang::Cpp {
        tree_sitter_cpp::LANGUAGE
    } else {
        tree_sitter_c::LANGUAGE
    };
    let Some(tree) = super::parse(grammar.into(), source) else {
        return SourceFacts {
            partial: true,
            ..Default::default()
        };
    };
    let root = tree.root_node();
    let mut ex = Ex {
        src: source,
        cls: None,
        facts: SourceFacts {
            partial: root.has_error(),
            ..Default::default()
        },
    };
    ex.walk(root, &None, None, 0);
    ex.facts
}

struct Ex<'a> {
    src: &'a [u8],
    /// The C++ class whose body is being walked.
    cls: Option<String>,
    facts: SourceFacts,
}

/// Parentheses and casts are read through; iterative, so a deep stack of them costs no stack.
fn unwrap(mut n: Node) -> Node {
    loop {
        let inner = match n.kind() {
            "parenthesized_expression" => n.named_child(0),
            "cast_expression" => n.child_by_field_name("value"),
            _ => None,
        };
        match inner {
            Some(c) => n = c,
            None => return n,
        }
    }
}

fn is_string(n: Node) -> bool {
    matches!(
        n.kind(),
        "string_literal" | "raw_string_literal" | "concatenated_string"
    )
}

impl<'a> Ex<'a> {
    fn text(&self, n: Node) -> String {
        String::from_utf8_lossy(&self.src[n.byte_range()]).into_owned()
    }

    /// A name as written, without the spaces a reader may put around `::`, and without a leading
    /// `::` (the global scope: `::EVP_md5` is `EVP_md5`).
    fn name(&self, n: Node) -> String {
        let s: String = self.text(n).split_whitespace().collect();
        s.strip_prefix("::").map_or(s.clone(), str::to_string)
    }

    // shortcut: escapes stay as written, and a macro between adjacent literals (`"a" PRIu64 "b"`)
    // gives `None`; upgrade if a rule needs either.
    fn str_value(&self, n: Node) -> Option<String> {
        match n.kind() {
            "string_literal" => {
                let t = self.text(n);
                let (a, b) = (t.find('"')?, t.rfind('"')?);
                Some(t.get(a + 1..b).unwrap_or_default().to_string())
            }
            "raw_string_literal" => Some(
                named(n)
                    .into_iter()
                    .find(|c| c.kind() == "raw_string_content")
                    .map(|c| self.text(c))
                    .unwrap_or_default(),
            ),
            "concatenated_string" => named(n)
                .into_iter()
                .map(|c| self.str_value(c))
                .collect::<Option<String>>(),
            _ => None,
        }
    }

    fn arg(&self, n: Node) -> Arg {
        let n = unwrap(n);
        match n.kind() {
            _ if is_string(n) => self.str_value(n).map_or(Arg::Other, Arg::Str),
            "number_literal" => {
                let t = self.text(n).replace('\'', "");
                let t = t.trim_end_matches(['u', 'U', 'l', 'L']);
                let v = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    Some(h) => i64::from_str_radix(h, 16).ok(),
                    None => t.parse().ok(),
                };
                v.map_or(Arg::Other, Arg::Int)
            }
            "identifier" | "qualified_identifier" | "null" | "nullptr" => Arg::Name(self.name(n)),
            _ => Arg::Other,
        }
    }

    /// The name a function definition declares: through pointer and reference declarators.
    /// A C++ `reference_declarator` has no fields: its inner declarator is its named child.
    fn declared(&self, def: Node) -> Option<String> {
        let mut d = def.child_by_field_name("declarator")?;
        while d.kind() != "function_declarator" {
            d = d
                .child_by_field_name("declarator")
                .or_else(|| d.named_child(0))?;
        }
        let name = self.name(d.child_by_field_name("declarator")?);
        Some(match &self.cls {
            Some(c) if !name.contains("::") => format!("{c}::{name}"),
            _ => name,
        })
    }

    fn walk(&mut self, n: Node, func: &Option<String>, in_use: Option<usize>, d: u32) {
        if d > MAX_DEPTH {
            self.facts.partial = true;
            self.facts.too_deep = true;
            return;
        }
        match n.kind() {
            "comment" => return,
            "preproc_include" => {
                if let Some(p) = n.child_by_field_name("path") {
                    let path = self.text(p).trim_matches(['<', '>', '"']).to_string();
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
            "class_specifier" | "struct_specifier" if n.child_by_field_name("body").is_some() => {
                let name = n.child_by_field_name("name").map(|x| self.name(x));
                let outer = std::mem::replace(&mut self.cls, name);
                for c in named(n) {
                    self.walk(c, func, None, d + 1);
                }
                self.cls = outer;
                return;
            }
            "function_definition" => {
                let f = self.declared(n).or_else(|| func.clone());
                for c in named(n) {
                    self.walk(c, &f, None, d + 1);
                }
                return;
            }
            _ if is_string(n) => {
                if let Some(value) = self.str_value(n) {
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
            "call_expression" => return self.call(n, func, d),
            _ => {}
        }
        for c in named(n) {
            self.walk(c, func, None, d + 1);
        }
    }

    fn call(&mut self, n: Node, func: &Option<String>, d: u32) {
        let callee = n.child_by_field_name("function").map(unwrap);
        let sym = match callee {
            Some(c) if matches!(c.kind(), "identifier" | "qualified_identifier") => self.name(c),
            Some(c) if c.kind() == "template_function" => c
                .child_by_field_name("name")
                .map(|x| self.name(x))
                .unwrap_or_default(),
            Some(c) if c.kind() == "field_expression" => {
                let f = c.child_by_field_name("field").map(|x| self.name(x));
                format!("?.{}", f.unwrap_or_default())
            }
            _ => "?".to_string(),
        };
        let idx = push_use(&mut self.facts, UseKind::Call, sym.clone(), sym, n, func);
        let args: Vec<Node> = n
            .child_by_field_name("arguments")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.kind() != "comment")
            .collect();
        self.facts.uses[idx].args = args.iter().map(|a| self.arg(*a)).collect();
        // The callee may hold calls of its own: `make()->run()`.
        if let Some(c) = callee {
            self.walk(c, func, None, d + 1);
        }
        for a in args {
            let v = unwrap(a);
            let iu = is_string(v).then_some(idx);
            self.walk(v, func, iu, d + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    const C_SRC: &str = r#"#include <openssl/rsa.h>
#include "local.h"

int make(RSA *rsa, BIGNUM *e) {
    return RSA_generate_key_ex(rsa, 2048, e, NULL);
}

void groups(SSL_CTX *ctx, struct s *p) {
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:" "X25519");
    p->ops->set((long)4096, NID_X9_62_prime256v1, 0x10);
}
"#;

    fn call(f: &SourceFacts, sym: &str) -> Use {
        f.uses
            .iter()
            .find(|u| u.kind == UseKind::Call && u.symbol == sym)
            .unwrap_or_else(|| panic!("no call {sym}: {:#?}", f.uses))
            .clone()
    }

    #[test]
    fn include_and_call() {
        let f = extract(Lang::C, C_SRC.as_bytes());
        assert!(!f.partial);
        let imports: Vec<_> = f
            .uses
            .iter()
            .filter(|u| u.kind == UseKind::Import)
            .map(|u| (u.symbol.as_str(), u.line))
            .collect();
        assert_eq!(imports, [("openssl/rsa.h", 1), ("local.h", 2)]);
        let u = call(&f, "RSA_generate_key_ex");
        assert_eq!(u.args[1], Arg::Int(2048));
        assert_eq!(u.args[0], Arg::Name("rsa".into()));
        assert_eq!(u.args[3], Arg::Name("NULL".into()));
        assert_eq!((u.function.as_deref(), u.line), (Some("make"), 5));
        assert_eq!(u.canonical, "RSA_generate_key_ex");
        // Adjacent literals are one string, and it belongs to its call.
        let g = call(&f, "SSL_CTX_set1_groups_list");
        assert_eq!(g.args[1], Arg::Str("X25519MLKEM768:X25519".into()));
        let i = f.uses.iter().position(|x| x == &g).unwrap();
        assert!(
            f.strings
                .iter()
                .any(|s| s.value == "X25519MLKEM768:X25519" && s.in_use == Some(i) && s.line == 9)
        );
        // A call through a pointer; a cast is read through; hex is a number.
        let p = call(&f, "?.set");
        assert_eq!(
            p.args,
            [
                Arg::Int(4096),
                Arg::Name("NID_X9_62_prime256v1".into()),
                Arg::Int(16)
            ]
        );
        assert_eq!(p.function.as_deref(), Some("groups"));
    }

    #[test]
    fn cpp_qualified_call() {
        let src = "#include <botan/rsa.h>\nclass Server { void stop() { close(1); } };\nvoid Server::start() {\n  auto k = Botan::RSA_PrivateKey(rng, 2048);\n}\n";
        let f = extract(Lang::Cpp, src.as_bytes());
        assert!(!f.partial);
        let u = call(&f, "Botan::RSA_PrivateKey");
        assert_eq!(u.args[1], Arg::Int(2048));
        assert_eq!((u.function.as_deref(), u.line), (Some("Server::start"), 4));
        assert_eq!(call(&f, "close").function.as_deref(), Some("Server::stop"));
        assert!(
            f.uses
                .iter()
                .any(|u| u.kind == UseKind::Import && u.symbol == "botan/rsa.h")
        );
    }

    #[test]
    fn a_global_scope_call_is_the_plain_name() {
        let f = extract(Lang::Cpp, b"const EVP_MD *m() { return ::EVP_md5(); }\n");
        assert_eq!(call(&f, "EVP_md5").line, 1);
        let f = extract(
            Lang::Cpp,
            b"void f() { Botan:: RSA_PrivateKey(rng, 2048); }\n",
        );
        assert_eq!(call(&f, "Botan::RSA_PrivateKey").args[1], Arg::Int(2048));
    }

    #[test]
    fn a_reference_return_keeps_the_function_name() {
        let src = "std::string& S::get() { RSA_new(); }\nclass T { T& operator=(const T& o) { RSA_free(r); return *this; } };\n";
        let f = extract(Lang::Cpp, src.as_bytes());
        assert_eq!(call(&f, "RSA_new").function.as_deref(), Some("S::get"));
        assert_eq!(
            call(&f, "RSA_free").function.as_deref(),
            Some("T::operator=")
        );
    }

    #[test]
    fn comments_give_nothing() {
        let src = format!("{C_SRC}\n// RSA_new(); \"RSA\"\n/* EVP_md5() */\n");
        let f = extract(Lang::C, src.as_bytes());
        let base = extract(Lang::C, C_SRC.as_bytes());
        assert_eq!(f.uses, base.uses);
        assert_eq!(f.strings, base.strings);
    }

    #[test]
    fn a_syntax_error_does_not_lose_the_rest() {
        let src = format!("{C_SRC}\nvoid broken( {{ RSA_new(\n");
        let f = extract(Lang::C, src.as_bytes());
        assert!(f.partial);
        assert!(f.uses.iter().any(|u| u.symbol == "RSA_generate_key_ex"));
    }

    #[test]
    fn deep_nesting_stops_and_is_partial() {
        for lang in [Lang::C, Lang::Cpp] {
            let parens = format!("int x = {}1{};", "(".repeat(100_000), ")".repeat(100_000));
            assert!(extract(lang, parens.as_bytes()).partial);
            let fields = format!("void f() {{ a{}(); }}", "->b".repeat(20_000));
            assert!(extract(lang, fields.as_bytes()).partial);
            let calls = format!("void f() {{ a{}; }}", "()".repeat(20_000));
            assert!(extract(lang, calls.as_bytes()).partial);
            let sums = format!("int x = 1{};", "+1".repeat(20_000));
            assert!(extract(lang, sums.as_bytes()).partial);
            let args = format!(
                "void f() {{ g({}1{}); }}",
                "h(".repeat(20_000),
                ")".repeat(20_000)
            );
            assert!(extract(lang, args.as_bytes()).partial);
        }
    }
}
