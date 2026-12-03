use super::{Protocol, Row};
use crate::config::{Control, address_key};
use crate::model::{Dimension, Posture};
use serde::Serialize;

/// One endpoint expectation compared with its reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub dimension: Dimension,
    pub expected: Posture,
    pub read: Option<Posture>,
    pub met: bool,
    pub above: bool,
}

/// For each TLS row whose endpoint is listed in config: one Check per dimension.
pub fn add_checks(rows: &mut [Row], control: &Control, as_of: &str) {
    for row in rows.iter_mut().filter(|r| r.protocol == Protocol::Tls) {
        let (Some(tls), Some(asset)) = (&row.tls, &row.asset) else {
            continue;
        };
        let key = address_key(&row.endpoint);
        // The config spelling may differ in case or port form, and expectations match it exactly.
        let listed = control
            .assets
            .iter()
            .find(|a| &a.name == asset)
            .and_then(|a| {
                let ep = a
                    .endpoints
                    .iter()
                    .find(|e| address_key(&e.address) == key)?;
                Some((a, ep.address.as_str()))
            });
        let Some((asset, address)) = listed else {
            continue;
        };
        row.checks = [
            (Dimension::KeyExchange, &tls.key_exchange),
            (Dimension::Signature, &tls.signature),
        ]
        .into_iter()
        .map(|(dimension, reading)| {
            let expected = asset.endpoint_expectation(address, dimension.clone(), as_of);
            let read = reading.posture.clone();
            // Not assessed meets only a classical expectation.
            let met = match &read {
                Some(p) => *p >= expected,
                None => expected == Posture::Classical,
            };
            let above = read.as_ref().is_some_and(|p| *p > expected);
            Check {
                dimension,
                expected,
                read,
                met,
                above,
            }
        })
        .collect();
    }
}

/// 1 when `expect` and a check is not met; else 3 when a row has an error or nothing
/// could be read from it; else 0.
pub fn exit_code(rows: &[Row], expect: bool) -> u8 {
    if expect && rows.iter().flat_map(|r| &r.checks).any(|c| !c.met) {
        1
    } else if rows.iter().any(unreadable) {
        3
    } else {
        0
    }
}

/// An error row, a row with no reading at all, or a TLS row where neither dimension could be
/// assessed.
pub fn unreadable(row: &Row) -> bool {
    row.error.is_some()
        || (row.tls.is_none() && row.ssh.is_none())
        || row
            .tls
            .as_ref()
            .is_some_and(|t| t.key_exchange.posture.is_none() && t.signature.posture.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_control;
    use crate::probe::ssh::SshReading;
    use crate::probe::tls::{DimReading, TlsReading};
    use crate::tree::open_dir;
    use std::path::Path;

    fn sketch() -> Control {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config");
        let tree = open_dir(&dir).unwrap();
        load_control(&*tree, Some(&dir.join("sketch.yaml"))).unwrap()
    }

    fn dim(p: Option<Posture>) -> DimReading {
        DimReading {
            posture: p,
            negotiated: None,
            algorithm: None,
            category: None,
            offered: Vec::new(),
            handshakes: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn tls_row(
        endpoint: &str,
        asset: Option<&str>,
        kx: Option<Posture>,
        sig: Option<Posture>,
    ) -> Row {
        Row {
            endpoint: endpoint.to_string(),
            protocol: Protocol::Tls,
            asset: asset.map(String::from),
            time: String::new(),
            error: None,
            tls: Some(TlsReading {
                key_exchange: dim(kx),
                signature: dim(sig),
                lowest_version: None,
                chain: Vec::new(),
                notes: Vec::new(),
            }),
            ssh: None,
            checks: Vec::new(),
        }
    }

    fn api(kx: Option<Posture>, sig: Option<Posture>) -> Row {
        let control = sketch();
        let name = control.assets[0].name.clone();
        tls_row("api.example.com:443", Some(&name), kx, sig)
    }

    fn checks_of(mut row: Row, as_of: &str) -> Vec<Check> {
        add_checks(std::slice::from_mut(&mut row), &sketch(), as_of);
        row.checks
    }

    fn kx_check(c: &[Check]) -> &Check {
        c.iter()
            .find(|c| c.dimension == Dimension::KeyExchange)
            .unwrap()
    }

    #[test]
    fn the_expectation_in_force_is_used() {
        let row = api(Some(Posture::PqPreferred), Some(Posture::Classical));
        let c = checks_of(row.clone(), "2026-12-04");
        let k = kx_check(&c);
        assert_eq!(k.expected, Posture::PqPreferred);
        assert!(k.met && !k.above);
        let c = checks_of(row, "2030-06-01");
        let k = kx_check(&c);
        assert_eq!(k.expected, Posture::PqRequired);
        assert!(!k.met);
    }

    #[test]
    fn above_is_reported() {
        let c = checks_of(
            api(Some(Posture::PqRequired), Some(Posture::Classical)),
            "2026-12-04",
        );
        let k = kx_check(&c);
        assert!(k.met && k.above);
    }

    #[test]
    fn signature_defaults_to_classical() {
        let c = checks_of(
            api(Some(Posture::PqPreferred), Some(Posture::Classical)),
            "2026-12-04",
        );
        let s = c
            .iter()
            .find(|c| c.dimension == Dimension::Signature)
            .unwrap();
        assert_eq!(s.expected, Posture::Classical);
        assert!(s.met && !s.above);
    }

    #[test]
    fn not_assessed_meets_only_classical() {
        let c = checks_of(api(None, None), "2026-12-04");
        let k = kx_check(&c);
        assert!(!k.met && !k.above && k.read.is_none());
        let s = c
            .iter()
            .find(|c| c.dimension == Dimension::Signature)
            .unwrap();
        assert!(s.met && !s.above);
    }

    #[test]
    fn unlisted_and_ssh_rows_get_no_checks() {
        let control = sketch();
        let name = control.assets[0].name.clone();
        let mut rows = vec![
            tls_row(
                "other.example.com:443",
                Some(&name),
                Some(Posture::PqRequired),
                None,
            ),
            tls_row("api.example.com:443", None, Some(Posture::PqRequired), None),
            Row {
                protocol: Protocol::Ssh,
                tls: None,
                ssh: Some(SshReading {
                    identification: String::new(),
                    kex: Vec::new(),
                    host_key: Vec::new(),
                    pq_kex: Vec::new(),
                    posture: Posture::Classical,
                    notes: Vec::new(),
                }),
                ..tls_row("api.example.com:443", Some(&name), None, None)
            },
        ];
        add_checks(&mut rows, &control, "2026-12-04");
        assert!(rows.iter().all(|r| r.checks.is_empty()));
    }

    #[test]
    fn exit_codes() {
        let ok = api(Some(Posture::PqPreferred), Some(Posture::Classical));
        let bad = api(Some(Posture::Classical), Some(Posture::Classical));
        let err = Row {
            error: Some("refused".into()),
            tls: None,
            ..tls_row("e:1", None, None, None)
        };
        let run = |rows: &[Row], expect| {
            let mut rows = rows.to_vec();
            add_checks(&mut rows, &sketch(), "2026-12-04");
            (exit_code(&rows, expect), exit_code(&rows, !expect))
        };
        assert_eq!(run(std::slice::from_ref(&ok), true), (0, 0));
        assert_eq!(run(std::slice::from_ref(&bad), true), (1, 0));
        assert_eq!(run(&[err.clone(), bad.clone()], true), (1, 3));
        assert_eq!(run(std::slice::from_ref(&err), true), (3, 3));
        // Nothing could be read, with no error text: still 3, never 0.
        let silent = tls_row("s:1", None, None, None);
        assert_eq!(run(&[silent], false), (3, 3));
        // No error and no reading at all: the text says "nothing was read", so 3.
        let empty = Row {
            tls: None,
            ..tls_row("n:1", None, None, None)
        };
        assert_eq!(run(&[empty], false), (3, 3));
    }
}
