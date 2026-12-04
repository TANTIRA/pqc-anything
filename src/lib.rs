#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod classify;
pub mod cli;
pub mod config;
pub mod fix;
pub mod gate;
pub mod lang;
pub mod mcp;
pub mod model;
pub mod ontology;
pub mod pcap;
pub mod plan;
pub mod probe;
pub mod record;
pub mod report;
pub mod rules;
pub mod scan;
pub mod setup;
pub mod targets;
pub mod tree;
pub mod witness;
