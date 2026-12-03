//! What a witness read on the head. The runners come in a later task.

use crate::config::WitnessKind;
use crate::model::{Dimension, Posture};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub enum WitnessResult {
    Read {
        asset: String,
        kind: WitnessKind,
        readings: BTreeMap<Dimension, Posture>,
        notes: Vec<String>,
    },
    /// Could not start, timed out, completed no handshake, or an untrusted certificate (E4).
    Failed {
        asset: String,
        why: String,
    },
    NotRun {
        asset: String,
        why: String,
    },
}
