//! The target check: `scan --check-targets`. The design under "Target dates".

use crate::classify::RELEASE_OBSERVERS;
use crate::config::{Control, Target};
use crate::model::{Dimension, Kind, Label, PathClass, Posture};
use crate::record::{holds, in_scope, observable, recorded};
use crate::report::text::word;
use crate::scan::{NotAssessed, ScanResult};
use serde::Serialize;

/// The outcome for `control.targets[target]`. `missed` and `capable_only` stay empty before the
/// date; `left_out` lists the in-scope assets that nothing in this release can observe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetResult {
    pub target: usize,
    pub due: bool,
    pub missed: Vec<String>,
    pub capable_only: Vec<String>,
    pub left_out: Vec<String>,
}

const NOTHING_OBSERVED: &str = "nothing could be observed";

/// The posture a target asks for: its own, else the default of its dimension.
pub fn wanted(t: &Target) -> Posture {
    t.posture.clone().unwrap_or(match t.dimension {
        Dimension::Signature => Posture::PqRequired,
        _ => Posture::PqPreferred,
    })
}

pub fn check_targets(result: &ScanResult, control: &Control, as_of: &str) -> Vec<TargetResult> {
    let findings = &result.findings;
    let mut out = vec![];
    for (i, t) in control.targets.iter().enumerate() {
        let dim = t.dimension.clone();
        let want = wanted(t);
        // A target is missed once its date has passed.
        let due = t.date.as_str() < as_of;
        let mut r = TargetResult {
            target: i,
            due,
            missed: vec![],
            capable_only: vec![],
            left_out: vec![],
        };
        let assets: Vec<_> = control
            .assets
            .iter()
            .filter(|a| t.asset.as_ref().is_none_or(|n| *n == a.name))
            .filter(|a| in_scope(a, dim.clone(), findings))
            .collect();
        for a in &assets {
            if !observable(a, dim.clone(), findings, RELEASE_OBSERVERS) {
                r.left_out.push(a.name.clone());
            } else if due {
                let rec = recorded(a, dim.clone(), findings, as_of);
                if rec.posture < want {
                    r.missed.push(format!(
                        "{}: recorded {}, target {}",
                        a.name,
                        word(&rec.posture),
                        word(&want)
                    ));
                } else if !rec.live {
                    r.capable_only.push(a.name.clone());
                }
            }
        }
        if due && t.asset.is_none() {
            for f in findings.iter().filter(|f| {
                f.asset.is_none()
                    && f.kind == Kind::LegacyUse
                    && f.dimension.as_ref() == Some(&dim)
                    && f.path_class == PathClass::Product
                    && !f.labels.contains(&Label::Waived)
            }) {
                let why = format!("{}: legacy use with no asset", f.path);
                if !r.missed.contains(&why) {
                    r.missed.push(why);
                }
            }
        }
        if due && !assets.is_empty() && r.left_out.len() == assets.len() {
            r.missed.push(NOTHING_OBSERVED.to_string());
        }
        out.push(r);
    }
    out
}

/// Lists each left-out asset as not assessed, once per dimension.
pub fn add_not_assessed(result: &mut ScanResult, control: &Control, checked: &[TargetResult]) {
    for c in checked {
        let dim = &control.targets[c.target].dimension;
        for name in &c.left_out {
            let what = format!("{name}: {} cannot be observed in this release", word(dim));
            let Some(a) = control.assets.iter().find(|a| a.name == *name) else {
                continue;
            };
            if result.not_assessed.iter().any(|n| n.what == what) {
                continue;
            }
            let mut paths: Vec<String> = result
                .findings
                .iter()
                .filter(|f| holds(a, dim, f))
                .map(|f| f.path.clone())
                .collect();
            paths.sort();
            paths.dedup();
            result.not_assessed.push(NotAssessed {
                what,
                paths,
                closes_with: "a witness or probe of a later release that observes this \
                              dimension of the running service"
                    .to_string(),
                unreadable: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{blank, classify};
    use crate::config::{Asset, Endpoint, Target};
    use crate::model::{Finding, Observer, Primitive};
    use crate::scan::Stages;

    const TLS: &[Observer] = &[Observer::Handshake, Observer::TlsProbe];
    const LATER: &str = "2028-06-01";

    fn endpoint(kx: Posture) -> Endpoint {
        Endpoint {
            address: "a:443".into(),
            server_name: None,
            ca: None,
            expect: [(Dimension::KeyExchange, kx)].into(),
            from: None,
        }
    }

    /// An asset `name` that owns `<name>/**`.
    fn asset(name: &str) -> Asset {
        let mut a = Asset::new(name);
        a.paths = vec![format!("{name}/**")];
        a
    }

    fn target(dimension: Dimension, date: &str) -> Target {
        Target {
            dimension,
            date: date.into(),
            posture: None,
            asset: None,
        }
    }

    fn control(assets: Vec<Asset>, target: Target) -> Control {
        let mut c = Control::defaults();
        c.assets = assets;
        c.targets = vec![target];
        c
    }

    /// A classified finding at `path`, seen by `observers`.
    fn found(c: &Control, kind: Kind, p: Primitive, path: &str, seen: &[Observer]) -> Finding {
        let mut f = blank(kind, p, Some("RSA"), path);
        f.observers = seen.to_vec();
        classify(&mut f, c, LATER);
        f
    }

    fn result(findings: Vec<Finding>) -> ScanResult {
        ScanResult {
            as_of: LATER.into(),
            findings,
            not_assessed: vec![],
            screened_only: vec![],
            agility: vec![],
            stages: Stages {
                stage1_unclassified: 0,
                stage2: vec![],
                stage3: vec![],
                stage4_scattered: vec![],
                stage4_unknown: 0,
            },
        }
    }

    fn kx_target() -> Target {
        target(Dimension::KeyExchange, "2028-01-01")
    }

    /// One asset `api-tls` with a TLS-visible legacy key exchange, checked at `as_of`.
    fn api(configure: impl Fn(&mut Asset)) -> (Control, ScanResult) {
        let mut a = asset("api-tls");
        configure(&mut a);
        let c = control(vec![a], kx_target());
        let f = found(
            &c,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            "api-tls/s.go",
            TLS,
        );
        (c, result(vec![f]))
    }

    fn check(c: &Control, r: &ScanResult) -> TargetResult {
        let mut all = check_targets(r, c, LATER);
        assert_eq!(all.len(), 1);
        all.remove(0)
    }

    #[test]
    fn a_future_date_is_not_due() {
        let (c, r) = api(|_| {});
        let t = &check_targets(&r, &c, "2027-12-31")[0];
        assert!(!t.due);
        assert!(t.missed.is_empty() && t.capable_only.is_empty(), "{t:?}");
    }

    #[test]
    fn met_by_a_live_record() {
        let (c, r) = api(|a| a.endpoints = vec![endpoint(Posture::PqPreferred)]);
        let t = check(&c, &r);
        assert!(t.due);
        assert_eq!(
            t,
            TargetResult {
                target: 0,
                due: true,
                missed: vec![],
                capable_only: vec![],
                left_out: vec![]
            }
        );
    }

    #[test]
    fn met_by_a_capable_record_and_marked() {
        let (c, r) = api(|a| {
            a.expect
                .insert(Dimension::KeyExchange, Posture::PqPreferred);
        });
        let t = check(&c, &r);
        assert!(t.missed.is_empty(), "{t:?}");
        assert_eq!(t.capable_only, ["api-tls"]);
    }

    #[test]
    fn missed_when_the_record_is_below() {
        let (c, r) = api(|a| a.endpoints = vec![endpoint(Posture::Classical)]);
        let t = check(&c, &r);
        assert_eq!(t.missed.len(), 1, "{t:?}");
        assert!(t.missed[0].contains("api-tls"), "{t:?}");
        assert!(t.capable_only.is_empty());
    }

    #[test]
    fn missed_by_an_unclassified_finding() {
        let c = control(vec![], kx_target());
        let f = found(
            &c,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            "lib/x.go",
            TLS,
        );
        assert!(f.asset.is_none());
        let t = check(&c, &result(vec![f]));
        assert_eq!(t.missed.len(), 1, "{t:?}");
        assert!(t.missed[0].contains("lib/x.go"), "{t:?}");
    }

    #[test]
    fn a_waived_finding_takes_the_asset_out_of_scope() {
        let (c, mut r) = api(|a| a.endpoints = vec![endpoint(Posture::Classical)]);
        r.findings[0].labels.push(Label::Waived);
        let t = check(&c, &r);
        assert!(t.missed.is_empty() && t.left_out.is_empty(), "{t:?}");
        // an unclassified waived finding is no miss either
        let c = control(vec![], kx_target());
        let mut f = found(
            &c,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            "lib/x.go",
            TLS,
        );
        f.labels.push(Label::Waived);
        assert!(check(&c, &result(vec![f])).missed.is_empty());
    }

    #[test]
    fn an_asset_limit_applies() {
        let (mut c, r) = api(|a| a.endpoints = vec![endpoint(Posture::Classical)]);
        c.targets[0].asset = Some("other".into());
        let t = check(&c, &r);
        assert!(
            t.missed.is_empty() && t.capable_only.is_empty() && t.left_out.is_empty(),
            "{t:?}"
        );
        c.targets[0].asset = Some("api-tls".into());
        assert_eq!(check(&c, &r).missed.len(), 1);
    }

    #[test]
    fn what_cannot_be_observed_is_left_out() {
        // `ssh` only has an ssh-kex finding; `api-tls` is met, so the target is not a miss.
        let mut api = asset("api-tls");
        api.endpoints = vec![endpoint(Posture::PqPreferred)];
        let c = control(vec![api, asset("ssh")], kx_target());
        let seen = found(
            &c,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            "api-tls/s.go",
            TLS,
        );
        let ssh = found(
            &c,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            "ssh/sshd_config",
            &[Observer::SshProbe],
        );
        let t = check(&c, &result(vec![seen, ssh]));
        assert_eq!(t.left_out, ["ssh"]);
        assert!(t.missed.is_empty(), "{t:?}");
    }

    #[test]
    fn nothing_observable_is_a_miss() {
        let mut p = asset("records");
        p.persisted = true;
        let c = control(vec![p], target(Dimension::StoredData, "2028-01-01"));
        let f = found(
            &c,
            Kind::Selection,
            Primitive::SymmetricCipher,
            "records/c.go",
            &[],
        );
        let t = check(&c, &result(vec![f]));
        assert_eq!(t.left_out, ["records"]);
        assert_eq!(t.missed, ["nothing could be observed"]);
    }

    #[test]
    fn signature_default_is_pq_required() {
        let mut a = asset("signer");
        a.expect.insert(Dimension::Signature, Posture::PqPreferred);
        let c = control(vec![a], target(Dimension::Signature, "2028-01-01"));
        let f = found(
            &c,
            Kind::LegacyUse,
            Primitive::Signature,
            "signer/s.go",
            TLS,
        );
        let r = result(vec![f]);
        let t = check(&c, &r);
        assert_eq!(t.missed.len(), 1, "{t:?}");
        // an explicit pq-preferred target is met by the same record
        let mut c = c;
        c.targets[0].posture = Some(Posture::PqPreferred);
        assert!(check(&c, &r).missed.is_empty());
    }

    #[test]
    fn an_unobservable_asset_is_listed_as_not_assessed() {
        let c = control(vec![asset("ssh")], kx_target());
        let ssh = found(
            &c,
            Kind::LegacyUse,
            Primitive::KeyEstablishment,
            "ssh/sshd_config",
            &[Observer::SshProbe],
        );
        let mut r = result(vec![ssh]);
        let checked = check_targets(&r, &c, LATER);
        add_not_assessed(&mut r, &c, &checked);
        add_not_assessed(&mut r, &c, &checked); // twice: still one entry
        assert_eq!(r.not_assessed.len(), 1, "{:?}", r.not_assessed);
        let n = &r.not_assessed[0];
        assert!(
            n.what.contains("ssh") && n.what.contains("key_exchange"),
            "{n:?}"
        );
        assert_eq!(n.paths, ["ssh/sshd_config"]);
        assert!(!n.closes_with.is_empty());
    }
}
