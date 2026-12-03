//! Turning facts into findings.
pub mod cert;
pub mod chooses_in;
pub mod config_packs;
pub mod deps;
pub mod groups;
pub mod screen;
pub mod source;
pub mod stack;

use crate::model::Finding;

/// What was read from one file or tree: the findings that were understood, and one short fixed
/// text for each thing that was not (the certificate reader: "<kind> N: <reason>"; the stack
/// reader: "<path>: <reason>"). Never parser output or file content.
pub struct Outcome {
    pub findings: Vec<Finding>,
    pub unreadable: Vec<String>,
}
