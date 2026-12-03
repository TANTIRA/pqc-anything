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
