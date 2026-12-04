//! In scope, the recorded posture, `live` and `capable`: the design under
//! "Expectations and the recorded posture".

pub use crate::config::is_date;
use crate::config::{Asset, Control, WitnessKind};
use crate::model::{Dimension, Finding, Kind, Label, Observer, PathClass, Posture};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordState {
    Open,
    Capable,
    Live,
}

pub struct Recorded {
    pub posture: Posture,
    pub live: bool,
}

/// Date of a day count from 1970-01-01 (Hinnant's civil-from-days).
fn civil(days: i64) -> String {
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

/// `YYYY-MM-DD`, UTC.
pub fn today() -> String {
    now_utc()[..10].to_string()
}

/// `YYYY-MM-DDTHH:MM:SSZ`, UTC.
pub fn now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let s = secs % 86_400;
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        civil((secs / 86_400) as i64),
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// A finding of `asset` that puts it in scope of `dim`: in a `product` path, not waived.
pub(crate) fn holds(asset: &Asset, dim: &Dimension, f: &Finding) -> bool {
    f.asset.as_deref() == Some(asset.name.as_str())
        && f.path_class == PathClass::Product
        && !f.labels.contains(&Label::Waived)
        // Legacy uses, capabilities and PQC uses below the minimum carry a tier; a plain
        // PQC use does not. A selection in a persisted asset keeps stage 3 open.
        && ((f.dimension.as_ref() == Some(dim) && f.tier.is_some())
            || (*dim == Dimension::StoredData && asset.persisted && f.kind == Kind::Selection))
}

// `findings` is always the whole scan; each function looks only at the findings of `asset`.
pub fn in_scope(asset: &Asset, dim: Dimension, findings: &[Finding]) -> bool {
    findings.iter().any(|f| holds(asset, &dim, f))
}

pub fn recorded(asset: &Asset, dim: Dimension, findings: &[Finding], as_of: &str) -> Recorded {
    let expected = asset
        .expect
        .get(&dim)
        .cloned()
        .unwrap_or(Posture::Classical);
    // A client's endpoints are its peers: a probe of them says nothing about the client.
    let client = asset
        .witness
        .as_ref()
        .is_some_and(|w| w.kind == WitnessKind::Client);
    let probed = dim != Dimension::StoredData && !asset.endpoints.is_empty() && !client;
    if !probed {
        return Recorded {
            posture: expected,
            live: false,
        };
    }
    let lowest = asset
        .endpoints
        .iter()
        .map(|e| asset.endpoint_expectation(&e.address, dim.clone(), as_of))
        .min()
        .unwrap_or(Posture::Classical);
    // A finding a TLS probe cannot see (a client, code signing) makes the posture the lower of
    // the endpoints' and the asset expectation; at a tie the endpoints still show it live.
    let unseen = findings
        .iter()
        .any(|f| holds(asset, &dim, f) && !f.observers.contains(&Observer::TlsProbe));
    if unseen && expected < lowest {
        Recorded {
            posture: expected,
            live: false,
        }
    } else {
        Recorded {
            posture: lowest,
            live: true,
        }
    }
}

pub fn state(r: &Recorded) -> RecordState {
    match (r.posture < Posture::PqPreferred, r.live) {
        (true, _) => RecordState::Open,
        (false, true) => RecordState::Live,
        (false, false) => RecordState::Capable,
    }
}

/// True when a finding that keeps `asset` in scope of `dim` can be seen by one of `observers`.
pub fn observable(
    asset: &Asset,
    dim: Dimension,
    findings: &[Finding],
    observers: &[Observer],
) -> bool {
    findings
        .iter()
        .any(|f| holds(asset, &dim, f) && f.observers.iter().any(|o| observers.contains(o)))
}

/// A signature finding is transitional where its asset's recorded posture is `pq-offered`
/// or `pq-preferred`.
pub fn add_transitional_labels(findings: &mut [Finding], control: &Control, as_of: &str) {
    let hits: Vec<bool> = findings
        .iter()
        .map(|f| {
            let asset = f
                .asset
                .as_deref()
                .and_then(|n| control.assets.iter().find(|a| a.name == n));
            f.dimension == Some(Dimension::Signature)
                && f.tier.is_some()
                && asset.is_some_and(|a| {
                    matches!(
                        recorded(a, Dimension::Signature, findings, as_of).posture,
                        Posture::PqOffered | Posture::PqPreferred
                    )
                })
        })
        .collect();
    for (f, hit) in findings.iter_mut().zip(hits) {
        if hit && !f.labels.contains(&Label::Transitional) {
            f.labels.push(Label::Transitional);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{RELEASE_OBSERVERS, blank, classify};
    use crate::config::{Endpoint, Witness, WitnessKind, load_control};
    use crate::model::{KeySize, Primitive};
    use crate::tree::{Entry, EntryKind, Tree};

    struct One(Vec<Entry>, String);
    impl Tree for One {
        fn entries(&self) -> &[Entry] {
            &self.0
        }
        fn read(&self, _: &str) -> std::io::Result<Vec<u8>> {
            Ok(self.1.clone().into_bytes())
        }
        fn is_git(&self) -> bool {
            false
        }
    }

    fn sketch() -> Control {
        let text = include_str!("../tests/fixtures/config/sketch.yaml");
        let entry = Entry {
            path: ".pqc-anything/config.yaml".into(),
            kind: EntryKind::File,
            size: text.len() as u64,
        };
        load_control(&One(vec![entry], text.into()), None).unwrap()
    }

    fn asset(name: &str) -> Asset {
        let mut a = Asset::new(name);
        a.paths = vec!["src/**".into()];
        a
    }

    fn ep(address: &str, kx: Option<Posture>) -> Endpoint {
        Endpoint {
            address: address.into(),
            server_name: None,
            ca: None,
            expect: kx
                .map(|p| (Dimension::KeyExchange, p))
                .into_iter()
                .collect(),
            from: None,
        }
    }

    /// A classified finding of `kind` and `primitive` in asset `a`, seen by `observers`.
    fn found(a: &Asset, kind: Kind, p: Primitive, observers: &[Observer]) -> Finding {
        let mut c = Control::defaults();
        c.assets = vec![a.clone()];
        let mut f = blank(kind, p, Some("RSA"), "src/a.rs");
        f.observers = observers.to_vec();
        classify(&mut f, &c, "2026-12-03");
        f
    }

    #[test]
    fn recorded_posture() {
        use Posture::*;
        let kx = Dimension::KeyExchange;
        let mut witnessed = asset("w");
        witnessed.witness = Some(Witness {
            kind: WitnessKind::Handshake,
            start: "s".into(),
            address: None,
            ca: None,
            file: None,
            dimension: None,
            timeout_seconds: None,
        });
        witnessed.expect.insert(kx.clone(), PqPreferred);
        let r = recorded(&witnessed, kx.clone(), &[], "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (PqPreferred, false));
        assert!(matches!(state(&r), RecordState::Capable));

        let c = sketch();
        let api = c.assets.iter().find(|a| a.name == "api-tls").unwrap();
        let r = recorded(api, kx.clone(), &[], "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (PqPreferred, true));
        assert!(matches!(state(&r), RecordState::Live));

        let mut two = asset("two");
        two.endpoints = vec![ep("a:443", Some(PqPreferred)), ep("b:443", None)];
        let r = recorded(&two, kx.clone(), &[], "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (Classical, true));
        assert!(matches!(state(&r), RecordState::Open));

        // endpoints say pq-required, the build says classical, and a code-signing finding
        // that a TLS probe cannot see: the claim is the build's
        let mut signing = asset("signing");
        signing.endpoints = vec![ep("a:443", Some(PqRequired))];
        signing.endpoints[0]
            .expect
            .insert(Dimension::Signature, PqRequired);
        let seen = [found(
            &signing,
            Kind::LegacyUse,
            Primitive::Signature,
            &[Observer::File],
        )];
        let r = recorded(&signing, Dimension::Signature, &seen, "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (Classical, false));
        // the same endpoints with nothing unseen: live at the endpoints' posture
        let r = recorded(&signing, Dimension::Signature, &[], "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (PqRequired, true));
        // a finding the probe sees does not lower it
        let probed = [found(
            &signing,
            Kind::LegacyUse,
            Primitive::Signature,
            &[Observer::TlsProbe],
        )];
        assert_eq!(
            recorded(&signing, Dimension::Signature, &probed, "2026-12-03").posture,
            PqRequired
        );

        // stored data always comes from the asset expectation
        let mut data = asset("data");
        data.endpoints = vec![ep("a:443", Some(PqRequired))];
        data.expect.insert(Dimension::StoredData, PqPreferred);
        let r = recorded(&data, Dimension::StoredData, &[], "2026-12-03");
        assert_eq!((r.posture, r.live), (PqPreferred, false));

        let r = recorded(&asset("none"), kx, &[], "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (Classical, false));
        assert!(matches!(state(&r), RecordState::Open));
    }

    #[test]
    fn scope() {
        let a = asset("a");
        let kx = Dimension::KeyExchange;
        let legacy = found(&a, Kind::LegacyUse, Primitive::KeyEstablishment, &[]);
        assert!(in_scope(&a, kx.clone(), std::slice::from_ref(&legacy)));
        assert!(in_scope(
            &a,
            kx.clone(),
            &[found(&a, Kind::Capability, Primitive::Protocol, &[])]
        ));
        assert!(!in_scope(
            &a,
            Dimension::Signature,
            std::slice::from_ref(&legacy)
        ));
        let mut waived = legacy.clone();
        waived.labels.push(Label::Waived);
        assert!(!in_scope(&a, kx.clone(), &[waived]));
        let mut test = legacy.clone();
        test.path_class = PathClass::Test;
        assert!(!in_scope(&a, kx.clone(), &[test]));
        let mut elsewhere = legacy.clone();
        elsewhere.asset = Some("other".into());
        assert!(!in_scope(&a, kx.clone(), &[elsewhere]));
        // a hash has no dimension
        assert!(!in_scope(
            &a,
            kx,
            &[found(&a, Kind::LegacyUse, Primitive::Hash, &[])]
        ));

        let mut p = asset("p");
        p.persisted = true;
        let sd = Dimension::StoredData;
        let mut unknown_size = found(&p, Kind::Selection, Primitive::SymmetricCipher, &[]);
        unknown_size.key_size = Some(KeySize::Unknown);
        assert!(in_scope(&p, sd.clone(), &[unknown_size]));
        let no_algorithm = found(&p, Kind::Selection, Primitive::Protocol, &[]);
        assert!(in_scope(
            &p,
            sd.clone(),
            std::slice::from_ref(&no_algorithm)
        ));
        // the same selection in an asset that is not persisted is not stored data
        assert!(!in_scope(
            &a,
            sd,
            &[found(&a, Kind::Selection, Primitive::Protocol, &[])]
        ));
    }

    #[test]
    fn an_unseen_finding_lowers_only_to_the_asset_expectation() {
        use Posture::*;
        let kx = Dimension::KeyExchange;
        let mut a = asset("a");
        a.endpoints = vec![ep("a:443", Some(PqPreferred))];
        let unseen = [found(
            &a,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            &[Observer::Command],
        )];
        // the asset expects what the endpoints do: live at that posture
        a.expect.insert(kx.clone(), PqPreferred);
        let r = recorded(&a, kx.clone(), &unseen, "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (PqPreferred, true));
        assert!(matches!(state(&r), RecordState::Live));
        // the asset expects less: capable at the asset expectation
        a.expect.insert(kx.clone(), PqOffered);
        let r = recorded(&a, kx, &unseen, "2026-12-03");
        assert_eq!((r.posture, r.live), (PqOffered, false));
    }

    #[test]
    fn a_client_asset_is_never_live() {
        use Posture::*;
        let kx = Dimension::KeyExchange;
        let mut a = asset("client");
        a.witness = Some(Witness {
            kind: WitnessKind::Client,
            start: "s".into(),
            address: None,
            ca: None,
            file: None,
            dimension: None,
            timeout_seconds: None,
        });
        a.endpoints = vec![ep("a:443", Some(PqRequired))];
        a.expect.insert(kx.clone(), PqPreferred);
        let r = recorded(&a, kx, &[], "2026-12-03");
        assert_eq!((r.posture.clone(), r.live), (PqPreferred, false));
        assert!(matches!(state(&r), RecordState::Capable));
    }

    #[test]
    fn observable_by_the_release_observers() {
        let a = asset("a");
        let kx = Dimension::KeyExchange;
        let unseen = found(&a, Kind::LegacyUse, Primitive::KeyEstablishment, &[]);
        assert!(!observable(
            &a,
            kx.clone(),
            std::slice::from_ref(&unseen),
            RELEASE_OBSERVERS
        ));
        // Decision 16: a finding only a `command` witness can see counts.
        let command = found(
            &a,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            &[Observer::Command],
        );
        assert!(observable(
            &a,
            kx.clone(),
            &[unseen.clone(), command],
            RELEASE_OBSERVERS
        ));
        let tls = found(
            &a,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            &[Observer::Handshake, Observer::TlsProbe],
        );
        assert!(observable(&a, kx, &[unseen, tls], RELEASE_OBSERVERS));
    }

    #[test]
    fn real_findings_an_nginx_list_and_an_sshd_list_are_observable() {
        use crate::ontology::Ontology;
        use crate::scan::config_packs::{nginx_findings, sshd_findings};
        let o = Ontology::embedded();
        let nist = o.policy("nist").unwrap();
        let (mut web, mut ssh) = (asset("web"), asset("ssh"));
        web.paths = vec!["web/**".into()];
        ssh.paths = vec!["ssh/**".into()];
        let mut c = Control::defaults();
        c.assets = vec![web.clone(), ssh.clone()];
        let conf = "server {\n  ssl_ecdh_curve X25519;\n}\n";
        let kex = "KexAlgorithms curve25519-sha256\n";
        let mut all = nginx_findings("web/nginx.conf", conf, &o, nist, 1).findings;
        all.extend(sshd_findings("ssh/sshd_config", kex, &o, nist, 1).findings);
        all.iter_mut().for_each(|f| classify(f, &c, "2026-12-03"));
        let kx = Dimension::KeyExchange;
        assert!(in_scope(&web, kx.clone(), &all) && in_scope(&ssh, kx.clone(), &all));
        assert!(observable(&web, kx.clone(), &all, RELEASE_OBSERVERS));
        // Decision 16: the SSH probe is one of the observers.
        assert!(observable(&ssh, kx, &all, RELEASE_OBSERVERS));
    }

    #[test]
    fn an_nginx_asset_with_an_ssl_ciphers_finding_and_endpoints_is_live() {
        use crate::ontology::Ontology;
        use crate::scan::config_packs::nginx_findings;
        let o = Ontology::embedded();
        let mut web = asset("web");
        web.endpoints = vec![ep("a:443", Some(Posture::PqPreferred))];
        let mut c = Control::defaults();
        c.assets = vec![web.clone()];
        let conf = "server {\n  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}\n";
        let mut all =
            nginx_findings("src/nginx.conf", conf, &o, o.policy("nist").unwrap(), 1).findings;
        all.iter_mut().for_each(|f| classify(f, &c, "2026-12-03"));
        let kx = Dimension::KeyExchange;
        assert!(in_scope(&web, kx.clone(), &all), "{all:?}");
        let r = recorded(&web, kx, &all, "2026-12-03");
        assert_eq!((r.posture, r.live), (Posture::PqPreferred, true));
    }

    #[test]
    fn transitional() {
        let mut c = Control::defaults();
        let mut a = asset("a");
        c.assets = vec![a.clone()];
        let mut f = found(&a, Kind::LegacyUse, Primitive::Signature, &[]);
        for (posture, labelled) in [
            (Posture::PqPreferred, true),
            (Posture::Classical, false),
            (Posture::PqRequired, false),
        ] {
            a.expect.insert(Dimension::Signature, posture);
            c.assets = vec![a.clone()];
            f.labels.clear();
            let mut all = [f.clone()];
            add_transitional_labels(&mut all, &c, "2026-12-03");
            add_transitional_labels(&mut all, &c, "2026-12-03"); // twice: still one label
            assert_eq!(
                all[0].labels,
                if labelled {
                    vec![Label::Transitional]
                } else {
                    vec![]
                }
            );
        }
    }

    #[test]
    fn dates() {
        assert!(is_date("2030-01-01") && !is_date("2030-13-01") && !is_date("30-1-1"));
        assert!(is_date(&today()));
        assert_eq!(civil(0), "1970-01-01");
        assert_eq!(civil(11_016), "2000-02-29");
        assert_eq!(civil(19_782), "2024-02-29");
        assert_eq!(civil(20_790), "2026-12-03");
    }

    #[test]
    fn now_utc_has_the_shape() {
        let t = now_utc();
        assert_eq!(t.len(), 20, "{t}");
        assert_eq!(&t[10..11], "T");
        assert!(t.ends_with('Z'));
        assert!(t.starts_with(&today()), "{t}");
    }
}
