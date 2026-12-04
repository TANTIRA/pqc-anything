//! `plan <id>`: advice for one finding, from the design's table under "plan" (decision 17).
//! The first row that fits applies. Each row's advice is fixed text. It reads files and writes nothing.

use crate::config::{Control, Counterparty};
use crate::lang::lang_of;
use crate::model::{Dimension, Finding, Kind, Observer, Posture, Primitive};
use crate::probe::Row;
use crate::rules::{Lang, RuleSet};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Eligibility {
    /// Already post-quantum: row 0, before the table (the coordinator's ruling on review I1).
    NoChange,
    NeedsClassification,
    Agent,
    AgentSideBySide,
    ManualOnly,
}

#[derive(Debug, Clone, Serialize)]
pub struct Raise {
    pub asset: String,
    pub dimension: Dimension,
    pub to: Posture,
}

#[derive(Debug, Clone, Serialize)]
pub struct Advice {
    pub id: String,
    pub row: u8,
    pub eligibility: Eligibility,
    pub stage: Option<u8>,
    pub dimension: Option<Dimension>,
    pub steps: Vec<String>,
    pub do_not_touch: Vec<String>,
    pub blocked_on: Vec<String>,
    pub questions: Vec<String>,
    pub libraries: Vec<String>,
    pub observed_by: Vec<Observer>,
    pub raise: Option<Raise>,
}

/// What `plan --probe` read from one listed endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeLine {
    pub endpoint: String,
    /// The group of the handshake that offers both kinds, PQC first.
    pub group: Option<String>,
    pub pqc: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The `plan` answer: the advice, then what `--probe` found or why it probed nothing.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub advice: Advice,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<Vec<ProbeLine>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_note: Option<String>,
}

pub const PROBE_NOT_ROW_3: &str =
    "--probe applies to key exchange in an asset that is not persisted";
pub const PROBE_NO_ENDPOINTS: &str =
    "the asset lists no endpoints in config.yaml, so --probe contacts nothing";

/// Whether the both-kinds handshake with PQC first (the third of `handshakes`) chose a PQC group.
pub fn probe_line(r: &Row) -> ProbeLine {
    let kx = r.tls.as_ref().map(|t| &t.key_exchange);
    ProbeLine {
        endpoint: r.endpoint.clone(),
        group: kx.and_then(|k| k.negotiated.clone()),
        pqc: kx.is_some_and(|k| k.handshakes.get(2).is_some_and(|h| h == "pqc")),
        error: r.error.clone(),
    }
}

fn lines(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// The language as people write it, and the library ecosystem of the ontology for it.
fn language(path: &str) -> (&'static str, Option<&'static str>) {
    match lang_of(path) {
        Some(Lang::Go) => ("Go", Some("go")),
        Some(Lang::Python) => ("Python", Some("pypi")),
        Some(Lang::JavaScript) => ("JavaScript", Some("npm")),
        Some(Lang::TypeScript) => ("TypeScript", Some("npm")),
        Some(Lang::Rust) => ("Rust", Some("crates")),
        Some(Lang::Java) => ("Java", None),
        Some(Lang::C) => ("C", None),
        Some(Lang::Cpp) => ("C++", None),
        Some(Lang::CSharp) => ("C#", None),
        None => ("this file's language", None),
    }
}

pub fn plan(f: &Finding, control: &Control, rules: &RuleSet) -> Advice {
    let asset = f
        .asset
        .as_deref()
        .and_then(|n| control.assets.iter().find(|a| a.name == n));
    let hint = rules
        .rules
        .iter()
        .find(|r| r.id == f.rule)
        .and_then(|r| r.counterparty_hint.clone());
    let mut a = Advice {
        id: f.id.clone(),
        row: 6,
        eligibility: Eligibility::ManualOnly,
        stage: f.stage,
        dimension: f.dimension.clone(),
        steps: Vec::new(),
        do_not_touch: Vec::new(),
        blocked_on: Vec::new(),
        questions: Vec::new(),
        libraries: Vec::new(),
        observed_by: f.observers.clone(),
        raise: None,
    };
    let raise_kx = |name: &str| {
        Some(Raise {
            asset: name.to_string(),
            dimension: Dimension::KeyExchange,
            to: Posture::PqPreferred,
        })
    };
    // The scan's own test for a PQC use: the kind, and the ontology at the asset's minimum.
    let min = control.min_category_for(asset);
    if f.kind == Kind::PqcUse
        && f.algorithm
            .as_deref()
            .is_some_and(|n| control.ontology.counts_as_pqc(n, &control.policy, min))
    {
        a.row = 0;
        a.eligibility = Eligibility::NoChange;
        a.stage = None;
        a.steps = lines(&["already post-quantum: nothing to migrate"]);
        return a;
    }
    let Some(asset) = asset else {
        a.row = 1;
        a.eligibility = Eligibility::NeedsClassification;
        a.steps = lines(&[
            "Add this path to an asset in .pqc-anything/config.yaml, then run plan again.",
        ]);
        a.questions.extend(hint);
        a.questions.extend(lines(&[
            "Which asset does this code belong to?",
            "Does the data or the key outlive the process (persisted: true)?",
            "Who verifies or decrypts what this code makes: only this system (counterparty: self) or others (counterparty: external)?",
        ]));
        return a;
    };
    if f.kind == Kind::Capability {
        a.row = 2;
        a.eligibility = Eligibility::Agent;
        a.steps = lines(&[
            "Upgrade the library or change the setting so that the group list offers a PQC hybrid group, such as X25519MLKEM768, first.",
            "Keep the classical group after it, for peers that do not support the PQC group yet.",
            "Remove the settings that pin the list to classical groups only.",
        ]);
        a.raise = raise_kx(&asset.name);
    } else if f.dimension == Some(Dimension::KeyExchange) && !asset.persisted {
        a.row = 3;
        a.eligibility = Eligibility::AgentSideBySide;
        a.steps = lines(&[
            "Offer the PQC hybrid group X25519MLKEM768 beside the classical group, with the PQC group first.",
            "A peer that does not support the PQC group keeps negotiating the old group.",
            "Run plan --probe to see which listed endpoints would use the PQC group today.",
        ]);
        a.do_not_touch = lines(&["the classical group: do not remove it in this change"]);
        a.raise = raise_kx(&asset.name);
    } else if f.primitive == Primitive::SymmetricCipher && asset.persisted {
        a.row = 4;
        a.eligibility = Eligibility::AgentSideBySide;
        a.steps = lines(&[
            "Add a version tag to each new record.",
            "Write new records with AES-256 under the new version tag.",
            "Read both formats: choose the cipher by the version tag.",
        ]);
        a.do_not_touch = lines(&["the old records and the old read path"]);
    } else if f.primitive == Primitive::Signature && asset.counterparty == Counterparty::SelfOwned {
        a.row = 5;
        a.eligibility = Eligibility::AgentSideBySide;
        let ml_dsa = control
            .ontology
            .algorithms()
            .iter()
            .filter(|x| x.name.starts_with("ML-DSA") && x.category.is_some_and(|c| c >= min))
            .min_by_key(|x| x.category)
            .map_or("ML-DSA".to_string(), |x| x.name.clone());
        a.steps = vec![
            format!("Sign new data with {ml_dsa} (category {min} or higher) beside the classical signature."),
            "Verify both kinds until every classical signature still in use has expired.".into(),
            "Size effects: an ML-DSA signature is 2420 to 4627 bytes and its public key 1312 to 2592 bytes; check the fields, headers and storage that hold them.".into(),
        ];
        let (name, ecosystem) = language(&f.path);
        a.libraries = control
            .ontology
            .libraries()
            .iter()
            .filter(|l| Some(l.ecosystem.as_str()) == ecosystem)
            .filter(|l| l.provides.iter().any(|p| p.starts_with("ML-DSA")))
            .map(|l| l.package.clone())
            .collect();
        if a.libraries.is_empty() {
            a.steps.push(format!(
                "no library for {name} is confirmed: use the protocol-level route"
            ));
        }
        a.do_not_touch = lines(&["the classical signature and its verify path"]);
    } else {
        a.steps = lines(&[
            "A human does this change; an agent should not.",
            "1. Add a version tag that says which kind made each record, key or signature.",
            "2. Read or verify both kinds (dual read, dual verify).",
            "3. Re-wrap or re-sign the old data with the new kind.",
            "4. Rotate the keys.",
            "5. Keep a rollback: the old kind stays readable until the new kind is proven.",
        ]);
        a.blocked_on.extend(hint);
        if asset.counterparty == Counterparty::External {
            a.blocked_on.push(format!(
                "the external counterparties of asset {}: each must accept the new kind first",
                asset.name
            ));
        }
    }
    a
}
