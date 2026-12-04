//! Dimension, tier, stage and labels of a finding, from the table in the design
//! under "The migration flow".

use crate::config::Control;
use crate::model::{Dimension, Finding, Kind, Label, Observer, Primitive};

/// What this build can observe: the four witnesses and the TLS and SSH probes (decision 16).
pub const RELEASE_OBSERVERS: &[Observer] = &[
    Observer::Handshake,
    Observer::Client,
    Observer::File,
    Observer::Command,
    Observer::TlsProbe,
    Observer::SshProbe,
];

fn add(f: &mut Finding, l: Label) {
    if !f.labels.contains(&l) {
        f.labels.push(l);
    }
}

/// Whole years from `as_of` to `deadline`, both `YYYY-MM-DD`; never below 0.
fn years_left(as_of: &str, deadline: &str) -> i64 {
    let y = |s: &str| s.get(..4).and_then(|t| t.parse::<i64>().ok()).unwrap_or(0);
    let before_anniversary = deadline.get(5..) < as_of.get(5..);
    (y(deadline) - y(as_of) - i64::from(before_anniversary)).max(0)
}

/// Sets asset, dimension, tier, stage and labels. Rewrites a PqcUse below the minimum category
/// so that it takes the dimension, tier and stage of a legacy use of the same primitive.
pub fn classify(f: &mut Finding, control: &Control, as_of: &str) {
    let asset = control.asset_of(&f.path);
    let persisted = asset.is_some_and(|a| a.persisted);
    let algorithm = f
        .algorithm
        .as_deref()
        .and_then(|n| control.ontology.algorithm(n));
    let below_min = f.kind == Kind::PqcUse
        && f.category
            .or(algorithm.and_then(|a| a.category))
            .is_some_and(|c| c < control.min_category_for(asset));
    // The row of the table for a legacy use of this primitive.
    let legacy_row = || match f.primitive {
        Primitive::Protocol => (Some(Dimension::KeyExchange), Some(1), Some(2)),
        Primitive::KeyEstablishment | Primitive::PublicKeyEncryption if persisted => {
            (Some(Dimension::StoredData), Some(1), Some(3))
        }
        Primitive::KeyEstablishment | Primitive::PublicKeyEncryption => {
            (Some(Dimension::KeyExchange), Some(1), Some(2))
        }
        Primitive::Signature => (
            Some(Dimension::Signature),
            Some(if f.long_lived { 2 } else { 3 }),
            None,
        ),
        Primitive::SymmetricCipher if persisted => (Some(Dimension::StoredData), Some(4), Some(3)),
        Primitive::SymmetricCipher | Primitive::Hash => (None, Some(5), None),
    };
    let (dimension, tier, stage) = match f.kind {
        Kind::Capability => (Some(Dimension::KeyExchange), Some(1), Some(2)),
        Kind::LegacyUse => legacy_row(),
        // A PQC use keeps the dimension of its primitive; only one below the minimum is debt.
        Kind::PqcUse if below_min => legacy_row(),
        Kind::PqcUse => (legacy_row().0, None, None),
        // The design's in-scope list: any selection in a persisted asset keeps stage 3 open.
        Kind::Selection if persisted => (Some(Dimension::StoredData), None, Some(3)),
        Kind::Selection => (None, None, Some(4)),
        Kind::Dependency | Kind::TrustStore => (None, None, None),
    };
    f.asset = asset.map(|a| a.name.clone());
    f.dimension = dimension;
    f.tier = tier;
    f.stage = stage;

    if f.algorithm
        .as_deref()
        .is_some_and(|n| control.waiver_for(&f.path, n, as_of).is_some())
    {
        add(f, Label::Waived);
    }
    // Unknown algorithm: an asymmetric primitive is quantum-vulnerable.
    let vulnerable = f.kind == Kind::LegacyUse
        && algorithm.map_or(
            matches!(
                f.primitive,
                Primitive::KeyEstablishment | Primitive::PublicKeyEncryption | Primitive::Signature
            ),
            |a| a.quantum_vulnerable,
        );
    if vulnerable
        && control
            .policy
            .deprecated_after
            .as_deref()
            .is_some_and(|d| as_of > d)
    {
        add(f, Label::Deprecated);
    }
    // Overdue is decided on debt: every finding of tier 1 to 4. A capability is not debt.
    if f.kind != Kind::Capability
        && f.tier.is_some_and(|t| t <= 4)
        && let Some((x, y)) = asset.and_then(|a| a.secret_for_years.zip(a.migration_years))
        && i64::try_from(u64::from(x) + u64::from(y))
            .is_ok_and(|n| n > years_left(as_of, &control.policy.deadline))
    {
        add(f, Label::Overdue);
    }
}

#[cfg(test)]
pub(crate) fn blank(
    kind: Kind,
    primitive: Primitive,
    algorithm: Option<&str>,
    path: &str,
) -> Finding {
    use crate::model::{Evidence, PathClass};
    Finding {
        id: String::new(),
        kind,
        rule: "r".into(),
        algorithm: algorithm.map(str::to_string),
        algorithms: Vec::new(),
        primitive,
        key_size: None,
        category: None,
        capability: None,
        capability_source: None,
        long_lived: false,
        path: path.into(),
        line: 1,
        function: None,
        matched: "m".into(),
        evidence: Evidence::Source,
        path_class: PathClass::Product,
        asset: None,
        dimension: None,
        tier: None,
        stage: None,
        labels: Vec::new(),
        observers: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Asset, Waiver};
    use crate::model::{CapabilityValue, KeySize};
    use Dimension::{KeyExchange, StoredData};
    use Kind::*;
    use Primitive::*;

    fn control() -> Control {
        let mut c = Control::defaults();
        let mut np = Asset::new("np");
        np.paths = vec!["src/np/**".into()];
        let mut p = Asset::new("pers");
        p.paths = vec!["src/pers/**".into()];
        p.persisted = true;
        c.assets = vec![np, p];
        c
    }

    fn run(c: &Control, mut f: Finding) -> (Option<Dimension>, Option<u8>, Option<u8>) {
        classify(&mut f, c, "2026-12-03");
        (f.dimension, f.tier, f.stage)
    }

    fn lu(p: Primitive, path: &str) -> Finding {
        blank(LegacyUse, p, Some("RSA"), path)
    }

    #[test]
    fn the_table() {
        let c = control();
        let (np, pers, none) = ("src/np/a.rs", "src/pers/a.rs", "other/a.rs");
        assert_eq!(
            run(&c, lu(KeyEstablishment, np)),
            (Some(KeyExchange), Some(1), Some(2))
        );
        assert_eq!(
            run(&c, lu(PublicKeyEncryption, pers)),
            (Some(StoredData), Some(1), Some(3))
        );
        assert_eq!(
            run(&c, lu(KeyEstablishment, none)),
            (Some(KeyExchange), Some(1), Some(2))
        );
        assert_eq!(
            run(&c, blank(Capability, Protocol, None, np)),
            (Some(KeyExchange), Some(1), Some(2))
        );
        let mut long = lu(Signature, np);
        long.long_lived = true;
        assert_eq!(run(&c, long), (Some(Dimension::Signature), Some(2), None));
        assert_eq!(
            run(&c, lu(Signature, np)),
            (Some(Dimension::Signature), Some(3), None)
        );
        assert_eq!(
            run(&c, lu(SymmetricCipher, pers)),
            (Some(StoredData), Some(4), Some(3))
        );
        assert_eq!(run(&c, lu(SymmetricCipher, np)), (None, Some(5), None));
        assert_eq!(run(&c, lu(Hash, np)), (None, Some(5), None));
        let mut sel = blank(Selection, SymmetricCipher, Some("AES"), pers);
        sel.key_size = Some(KeySize::Unknown);
        assert_eq!(run(&c, sel), (Some(StoredData), None, Some(3)));
        assert_eq!(
            run(&c, blank(Selection, Protocol, None, np)),
            (None, None, Some(4))
        );
        // Any selection in a persisted asset keeps stage 3 open, whatever its key size or primitive.
        let mut sized = blank(Selection, SymmetricCipher, Some("AES-128"), pers);
        sized.key_size = Some(KeySize::Bits(128));
        assert_eq!(run(&c, sized), (Some(StoredData), None, Some(3)));
        assert_eq!(
            run(&c, blank(Selection, Signature, None, pers)),
            (Some(StoredData), None, Some(3))
        );
        assert_eq!(
            run(&c, blank(Dependency, Protocol, None, np)),
            (None, None, None)
        );
        assert_eq!(
            run(&c, blank(TrustStore, Protocol, None, np)),
            (None, None, None)
        );
        // a legacy use whose algorithm is unknown still takes the row of its primitive
        assert_eq!(
            run(&c, blank(LegacyUse, KeyEstablishment, None, np)),
            (Some(KeyExchange), Some(1), Some(2))
        );
        let mut pqc = blank(PqcUse, KeyEstablishment, Some("ML-KEM-768"), np);
        pqc.category = Some(3);
        let mut strict = control();
        strict.min_category = 5;
        assert_eq!(
            run(&strict, pqc.clone()),
            (Some(KeyExchange), Some(1), Some(2))
        );
        let mut lenient = control();
        lenient.min_category = 3;
        assert_eq!(run(&lenient, pqc), (Some(KeyExchange), None, None));
    }

    #[test]
    fn asset_is_assigned() {
        let c = control();
        let mut f = lu(KeyEstablishment, "src/np/a.rs");
        classify(&mut f, &c, "2026-12-03");
        assert_eq!(f.asset.as_deref(), Some("np"));
        let mut g = lu(KeyEstablishment, "other/a.rs");
        classify(&mut g, &c, "2026-12-03");
        assert_eq!(g.asset, None);
    }

    fn labels(c: &Control, mut f: Finding, as_of: &str) -> Vec<Label> {
        classify(&mut f, c, as_of);
        f.labels
    }

    #[test]
    fn labels_waived_and_deprecated() {
        let mut c = control();
        c.waivers.push(Waiver {
            path: "src/np/**".into(),
            algorithm: "RSA".into(),
            reason: "r".into(),
            owner: "o".into(),
            expires: "2027-01-01".into(),
        });
        let f = lu(KeyEstablishment, "src/np/a.rs");
        assert_eq!(labels(&c, f.clone(), "2026-12-03"), vec![Label::Waived]);
        assert!(labels(&c, f, "2027-01-02").is_empty()); // the waiver expired
        assert!(labels(&c, lu(KeyEstablishment, "src/pers/a.rs"), "2026-12-03").is_empty()); // other path
        let mut other = lu(KeyEstablishment, "src/np/a.rs");
        other.algorithm = Some("ECDH".into());
        assert!(labels(&c, other, "2026-12-03").is_empty()); // other algorithm

        let c = control();
        let f = lu(KeyEstablishment, "other/a.rs");
        assert_eq!(labels(&c, f.clone(), "2031-01-01"), vec![Label::Deprecated]);
        assert!(labels(&c, f, "2030-12-31").is_empty());
        let md5 = blank(LegacyUse, Hash, Some("MD5"), "other/a.rs");
        assert!(labels(&c, md5, "2031-01-01").is_empty()); // not quantum-vulnerable
    }

    #[test]
    fn labels_overdue() {
        let mut c = control();
        let f = lu(KeyEstablishment, "src/np/a.rs");
        // the nist deadline is 2035-12-31: 9 whole years from 2026-12-03
        c.assets[0].secret_for_years = Some(10);
        c.assets[0].migration_years = Some(2);
        assert_eq!(labels(&c, f.clone(), "2026-12-03"), vec![Label::Overdue]);
        c.assets[0].secret_for_years = Some(3);
        assert!(labels(&c, f.clone(), "2026-12-03").is_empty());
        c.assets[0].secret_for_years = None;
        c.assets[0].migration_years = None;
        assert!(labels(&c, f, "2026-12-03").is_empty());
        // debt of any kind is overdue; a tier 5 finding never is
        c.assets[1].secret_for_years = Some(10);
        c.assets[1].migration_years = Some(2);
        let mut aes = blank(LegacyUse, SymmetricCipher, Some("AES"), "src/pers/a.rs");
        aes.key_size = Some(KeySize::Bits(128));
        assert_eq!(labels(&c, aes, "2026-12-03"), vec![Label::Overdue]);
        let mut pqc = blank(
            PqcUse,
            KeyEstablishment,
            Some("ML-KEM-768"),
            "src/pers/a.rs",
        );
        pqc.category = Some(3);
        c.min_category = 5;
        assert_eq!(labels(&c, pqc.clone(), "2026-12-03"), vec![Label::Overdue]);
        c.min_category = 3; // not below the minimum: not debt
        assert!(labels(&c, pqc, "2026-12-03").is_empty());
        let md5 = blank(LegacyUse, Hash, Some("MD5"), "src/pers/a.rs");
        assert!(labels(&c, md5, "2026-12-03").is_empty());
        // a capability is not debt, whatever its value
        for v in [CapabilityValue::PqOn, CapabilityValue::ClassicalOnly] {
            let mut cap = blank(Capability, KeyEstablishment, None, "src/pers/a.rs");
            cap.capability = Some(v);
            assert!(labels(&c, cap, "2026-12-03").is_empty());
        }
        // the largest values do not overflow
        c.assets[0].secret_for_years = Some(u32::MAX);
        c.assets[0].migration_years = Some(u32::MAX);
        let f = lu(KeyEstablishment, "src/np/a.rs");
        assert_eq!(labels(&c, f, "2026-12-03"), vec![Label::Overdue]);
        assert_eq!(years_left("2026-12-03", "2035-12-31"), 9);
        assert_eq!(years_left("2026-12-03", "2035-12-03"), 9);
        assert_eq!(years_left("2026-12-03", "2035-12-02"), 8);
        assert_eq!(years_left("2040-01-01", "2035-12-31"), 0);
    }

    #[test]
    fn classify_twice_is_the_same() {
        let mut c = control();
        c.assets[0].secret_for_years = Some(10);
        c.assets[0].migration_years = Some(2);
        let mut f = lu(KeyEstablishment, "src/np/a.rs");
        classify(&mut f, &c, "2031-01-01");
        let once = f.clone();
        classify(&mut f, &c, "2031-01-01");
        assert_eq!(f, once);
        assert_eq!(f.labels.len(), 2);
    }
}
