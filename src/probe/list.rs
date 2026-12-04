//! The list of endpoints to probe: typed on the command line, read from a
//! target file, or taken from `config.yaml`. Only named hosts are ever listed.

use super::{Endpoint, Protocol};
use crate::config::{Control, address_key};
use crate::tree::{SIZE_CAP, Tree};
use std::io::Read;
use std::net::Ipv6Addr;
use std::path::Path;

/// "host:port" or "[v6]:port" => (host, port). Refuses ranges, CIDR blocks, wildcards.
pub fn parse_target(text: &str) -> Result<(String, u16), String> {
    let bad = |why: &str| {
        Err(format!("{text:?} is not an endpoint; {why}")) // error-advice: inner
    };
    // ASCII only: international names are written in punycode, and this keeps
    // direction marks and look-alike characters out of the list.
    if text.chars().any(|c| !c.is_ascii_graphic()) {
        return bad("remove the space, control or non-ASCII character it holds");
    }
    if text.contains(['*', '/', '?', ',', '{', '}']) {
        return bad("name one host, since ranges, CIDR blocks and wildcards are not accepted");
    }
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return bad("write it as [v6]:port");
        };
        if h.parse::<Ipv6Addr>().is_err() {
            return bad("put an IPv6 address between the brackets");
        }
        (h, p)
    } else {
        let Some((h, p)) = text.rsplit_once(':') else {
            return bad("write it as host:port");
        };
        if h.contains([':', '[', ']']) {
            return bad("write an IPv6 address as [v6]:port");
        }
        // An IPv4 range such as 10.0.0.1-20.
        if h.contains('-')
            && h.chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '-')
        {
            return bad("name one address, since address ranges are not accepted");
        }
        (h, p)
    };
    if host.is_empty() {
        return bad("name the host before the port");
    }
    match port.parse::<u16>() {
        Ok(p) if p > 0 && port.bytes().all(|b| b.is_ascii_digit()) => Ok((host.to_string(), p)),
        _ => bad("give the port as one number from 1 to 65535"),
    }
}

/// Reads at most `SIZE_CAP` bytes; a larger file is refused before it is held whole.
fn read_capped(file: &Path) -> Result<Vec<u8>, String> {
    let err = |e: &dyn std::fmt::Display| {
        format!(
            "{}: {e}; check the path and that you can read the file",
            crate::report::text::shown_path(file)
        )
    };
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(SIZE_CAP + 1).read_to_end(&mut bytes))
        .map_err(|e| err(&e))?;
    if bytes.len() as u64 > SIZE_CAP {
        return Err(format!(
            "{}: larger than {SIZE_CAP} bytes; give a smaller file",
            crate::report::text::shown_path(file)
        ));
    }
    Ok(bytes)
}

/// The addresses of a target file, in file order. Errors name the line: "line 3: ...".
pub fn read_targets(file: &Path) -> Result<Vec<String>, String> {
    let text = String::from_utf8(read_capped(file)?).map_err(|_| {
        format!(
            "{}: not valid UTF-8; save it as UTF-8 text",
            crate::report::text::shown_path(file)
        )
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        parse_target(line).map_err(|e| format!("line {}: {e}", i + 1))?; // error-advice: inner
        out.push(line.to_string());
    }
    Ok(out)
}

/// Why the list of endpoints could not be made. `Display` is the CLI's message.
#[derive(Debug)]
pub enum ListError {
    /// `--ca` with `--ssh`.
    CaWithSsh,
    /// The `--targets` file: unreadable, too large, not UTF-8, or a bad line.
    Targets(String),
    /// `--ssh` with nothing typed and no `--targets`.
    SshNeedsList,
    /// The `--ca` file could not be read.
    CliCa(String),
    /// A listed address is not `host:port` or `[v6]:port`.
    BadAddress(String),
    /// A config endpoint's `ca` file could not be read from the tree.
    CaUnreadable {
        address: String,
        path: String,
        reason: String,
    },
    NoEndpoints,
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CaWithSsh => {
                f.write_str("--ca is for TLS endpoints and cannot be used with --ssh; drop --ca")
            }
            Self::SshNeedsList => {
                f.write_str("--ssh needs endpoints typed on the command line or in --targets; type host:port or give --targets <file>")
            }
            Self::Targets(m) | Self::CliCa(m) | Self::BadAddress(m) => f.write_str(m),
            Self::CaUnreadable {
                address,
                path,
                reason,
            } => write!(
                f,
                "{address}: cannot read ca file {path:?}: {reason}; check the `ca` path in config.yaml"
            ),
            Self::NoEndpoints => f.write_str(
                "no endpoints to probe; type host:port, give --targets <file>, or list \
endpoints under an asset in .pqc-anything/config.yaml",
            ),
        }
    }
}

impl std::error::Error for ListError {}

pub struct ListInput<'a> {
    pub typed: &'a [String],
    pub targets: Option<&'a Path>,
    pub ssh: bool,
    pub ca: Option<&'a Path>,
}

/// Typed endpoints, then the target file; or, when both are empty, every endpoint of
/// config.yaml in file order, one per address (the first entry of an address speaks).
/// `tree` supplies config `ca` files.
pub fn endpoints(
    input: &ListInput,
    control: &Control,
    tree: &dyn Tree,
) -> Result<Vec<Endpoint>, ListError> {
    if input.ssh && input.ca.is_some() {
        return Err(ListError::CaWithSsh);
    }
    let mut listed: Vec<String> = input.typed.to_vec();
    if let Some(f) = input.targets {
        listed.extend(read_targets(f).map_err(ListError::Targets)?);
    }
    if listed.is_empty() {
        if input.ssh {
            return Err(ListError::SshNeedsList);
        }
        for e in control.assets.iter().flat_map(|a| &a.endpoints) {
            if !listed
                .iter()
                .any(|l| address_key(l) == address_key(&e.address))
            {
                listed.push(e.address.clone());
            }
        }
    }
    let protocol = if input.ssh {
        Protocol::Ssh
    } else {
        Protocol::Tls
    };
    let cli_ca = (input.ca.map(read_capped).transpose()).map_err(ListError::CliCa)?;
    let mut out = Vec::new();
    for address in listed {
        let (host, port) = parse_target(&address).map_err(ListError::BadAddress)?;
        let found = control.assets.iter().find_map(|a| {
            a.endpoints
                .iter()
                .find(|e| address_key(&e.address) == address_key(&address))
                .map(|e| (a, e))
        });
        let (asset, server_name, ca) = match found {
            Some((a, e)) => {
                let ca = match (&e.ca, input.ssh) {
                    (Some(p), false) => {
                        Some(tree.read(p).map_err(|err| ListError::CaUnreadable {
                            address: address.clone(),
                            path: p.clone(),
                            reason: err.to_string(),
                        })?)
                    }
                    _ => None,
                };
                let name = e.server_name.clone().unwrap_or_else(|| host.clone());
                (Some(a), name, ca)
            }
            None => (None, host.clone(), cli_ca.clone()),
        };
        out.push(Endpoint {
            address,
            server_name,
            host,
            port,
            ca,
            asset: asset.map(|a| a.name.clone()),
            min_category: control.min_category_for(asset),
            protocol,
        });
    }
    if out.is_empty() {
        return Err(ListError::NoEndpoints);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_control;
    use crate::tree::{Entry, EntryKind};
    use std::collections::HashMap;

    const SKETCH: &str = include_str!("../../tests/fixtures/config/sketch.yaml");

    struct MemTree {
        entries: Vec<Entry>,
        files: HashMap<String, Vec<u8>>,
    }

    impl MemTree {
        fn new(files: &[(&str, &str)]) -> MemTree {
            MemTree {
                entries: files
                    .iter()
                    .map(|(p, t)| Entry {
                        path: p.to_string(),
                        kind: EntryKind::File,
                        size: t.len() as u64,
                    })
                    .collect(),
                files: files
                    .iter()
                    .map(|(p, t)| (p.to_string(), t.as_bytes().to_vec()))
                    .collect(),
            }
        }
    }

    impl Tree for MemTree {
        fn entries(&self) -> &[Entry] {
            &self.entries
        }
        fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn is_git(&self) -> bool {
            false
        }
    }

    /// The sketch without the first entry's private root: web roots.
    fn web_root_sketch() -> String {
        let line = "        ca: \"certs/internal-root.pem\"            # optional; default: public web roots\n";
        assert!(SKETCH.contains(line));
        SKETCH.replacen(line, "", 1)
    }

    fn setup(config: &str, extra: &[(&str, &str)]) -> (Control, MemTree) {
        let mut files = vec![(".pqc-anything/config.yaml", config)];
        files.extend_from_slice(extra);
        let tree = MemTree::new(&files);
        (load_control(&tree, None).unwrap(), tree)
    }

    fn input(typed: &[String]) -> ListInput<'_> {
        ListInput {
            typed,
            targets: None,
            ssh: false,
            ca: None,
        }
    }

    fn file_with(text: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("targets.txt");
        std::fs::write(&p, text).unwrap();
        (d, p)
    }

    #[test]
    fn parse_target_forms() {
        assert_eq!(
            parse_target("api.example.com:443").unwrap(),
            ("api.example.com".to_string(), 443)
        );
        assert_eq!(parse_target("[::1]:22").unwrap(), ("::1".to_string(), 22));
        assert_eq!(
            parse_target("10.0.0.1:8443").unwrap(),
            ("10.0.0.1".to_string(), 8443)
        );
        assert_eq!(
            parse_target("a-b.test:65535").unwrap(),
            ("a-b.test".to_string(), 65535)
        );
    }

    #[test]
    fn ranges_and_wildcards_are_refused() {
        for t in [
            "10.0.0.0/24:443",
            "10.0.0.0/24",
            "*.example.com:443",
            "10.0.0.1-20:443",
            "host:443-445",
            "host",
            "host:0",
            "host:70000",
            "host :443",
            "a b:443",
            ":443",
            "[::1/64]:22",
            "::1:22",
            "host:+443",
            "a\u{202e}b:443",
        ] {
            assert!(parse_target(t).is_err(), "{t:?} was accepted");
        }
    }

    #[test]
    fn target_file_forms() {
        let (_d, p) = file_with(
            "\u{feff}# list\r\nb.test:443  # db\r\n\r\n[::1]:22\r\na.test:443\r\nb.test:443\r\n"
                .as_bytes(),
        );
        assert_eq!(
            read_targets(&p).unwrap(),
            ["b.test:443", "[::1]:22", "a.test:443", "b.test:443"]
        );
    }

    #[test]
    fn a_bad_line_names_its_number() {
        let (_d, p) = file_with(b"a.test:443\n\n10.0.0.0/8\nb.test:443\n");
        let e = read_targets(&p).unwrap_err();
        assert!(e.starts_with("line 3:"), "{e}");
    }

    #[test]
    fn an_oversized_target_file_is_refused() {
        let (_d, p) = file_with(&vec![b'#'; SIZE_CAP as usize + 1]);
        assert!(read_targets(&p).is_err());
        // exactly at the cap is read
        let (_d, p) = file_with(&vec![b'#'; SIZE_CAP as usize]);
        assert!(read_targets(&p).unwrap().is_empty());
    }

    #[test]
    fn config_endpoints_by_default() {
        let (control, tree) = setup(&web_root_sketch(), &[]);
        let list = endpoints(&input(&[]), &control, &tree).unwrap();
        assert_eq!(list.len(), 1);
        let e = &list[0];
        assert_eq!(e.address, "api.example.com:443");
        assert_eq!((e.host.as_str(), e.port), ("api.example.com", 443));
        assert_eq!(e.asset.as_deref(), Some("api-tls"));
        assert_eq!(e.server_name, "api.example.com");
        let asset = control.assets.iter().find(|a| a.name == "api-tls");
        assert_eq!(e.min_category, control.min_category_for(asset));
        assert_eq!(e.protocol, Protocol::Tls);
        assert!(e.ca.is_none());
    }

    #[test]
    fn a_typed_address_in_config_takes_its_settings() {
        let (control, tree) = setup(&web_root_sketch(), &[]);
        let (_d, ca) = file_with(b"PEM");
        let typed = [
            "api.example.com:443".to_string(),
            "other.test:443".to_string(),
        ];
        let inp = ListInput {
            ca: Some(&ca),
            ..input(&typed)
        };
        let list = endpoints(&inp, &control, &tree).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].asset.as_deref(), Some("api-tls"));
        assert!(list[0].ca.is_none());
        assert_eq!(list[1].asset, None);
        assert_eq!(list[1].ca.as_deref(), Some(&b"PEM"[..]));
        assert_eq!(list[1].min_category, control.min_category_for(None));
    }

    #[test]
    fn ssh_needs_listed_endpoints() {
        let (control, tree) = setup(SKETCH, &[]);
        let inp = ListInput {
            ssh: true,
            ..input(&[])
        };
        let e = endpoints(&inp, &control, &tree).unwrap_err();
        assert!(matches!(e, ListError::SshNeedsList), "{e:?}");
        assert!(e.to_string().contains("--ssh"), "{e}");
        let typed = ["h.test:22".to_string()];
        let inp = ListInput {
            ssh: true,
            ..input(&typed)
        };
        assert_eq!(
            endpoints(&inp, &control, &tree).unwrap()[0].protocol,
            Protocol::Ssh
        );
    }

    #[test]
    fn config_ca_is_read_from_the_tree() {
        let (control, tree) = setup(SKETCH, &[("certs/internal-root.pem", "ROOT")]);
        let list = endpoints(&input(&[]), &control, &tree).unwrap();
        assert_eq!(list[0].ca.as_deref(), Some(&b"ROOT"[..]));
        let (control, tree) = setup(SKETCH, &[]);
        let e = endpoints(&input(&[]), &control, &tree).unwrap_err();
        match &e {
            ListError::CaUnreadable { address, path, .. } => {
                assert_eq!(address, "api.example.com:443");
                assert_eq!(path, "certs/internal-root.pem");
            }
            other => panic!("{other:?}"),
        }
        assert!(e.to_string().contains("internal-root.pem"), "{e}");
    }

    #[test]
    fn no_endpoints_is_an_error() {
        let (control, tree) = setup("policy: nist\n", &[]);
        let e = endpoints(&input(&[]), &control, &tree).unwrap_err();
        assert!(matches!(e, ListError::NoEndpoints), "{e:?}");
        assert_eq!(
            e.to_string(),
            "no endpoints to probe; type host:port, give --targets <file>, or list endpoints \
under an asset in .pqc-anything/config.yaml"
        );
    }

    #[test]
    fn config_match_ignores_host_case_and_port_spelling() {
        let (control, tree) = setup(&web_root_sketch(), &[]);
        let typed = ["API.Example.com:0443".to_string()];
        let list = endpoints(&input(&typed), &control, &tree).unwrap();
        assert_eq!(list[0].asset.as_deref(), Some("api-tls"));
    }

    #[test]
    fn a_given_ca_must_be_readable_and_not_used_with_ssh() {
        let (control, tree) = setup(&web_root_sketch(), &[]);
        let missing = std::path::PathBuf::from("/nonexistent/ca.pem");
        // every address is configured, yet a bad --ca is still an error
        let typed = ["api.example.com:443".to_string()];
        let inp = ListInput {
            ca: Some(&missing),
            ..input(&typed)
        };
        assert!(endpoints(&inp, &control, &tree).is_err());
        let (_d, ca) = file_with(b"PEM");
        let typed = ["h.test:22".to_string()];
        let inp = ListInput {
            ssh: true,
            ca: Some(&ca),
            ..input(&typed)
        };
        let e = endpoints(&inp, &control, &tree).unwrap_err().to_string();
        assert!(e.contains("--ca") && e.contains("--ssh"), "{e}");
    }

    #[test]
    fn a_ten_line_target_file_gives_ten_endpoints_in_order() {
        let names: Vec<String> = (0..10)
            .map(|i| format!("h{}.test:{}", 9 - i, 8000 + i))
            .collect();
        let (_d, p) = file_with(names.join("\n").as_bytes());
        let (control, tree) = setup("policy: nist\n", &[]);
        let inp = ListInput {
            targets: Some(&p),
            ..input(&[])
        };
        let got: Vec<String> = endpoints(&inp, &control, &tree)
            .unwrap()
            .into_iter()
            .map(|e| e.address)
            .collect();
        assert_eq!(got, names);
    }
}
