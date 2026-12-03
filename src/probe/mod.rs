pub mod list;
pub mod offer;
pub mod posture;
pub mod ssh;
pub mod tls;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Tls,
    Ssh,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    /// As written: "host:port" or "[v6]:port".
    pub address: String,
    pub host: String,
    pub port: u16,
    /// Default: `host`.
    pub server_name: String,
    /// PEM; `None` means the bundled web roots.
    pub ca: Option<Vec<u8>>,
    /// The config asset that lists this address.
    pub asset: Option<String>,
    pub min_category: u8,
    pub protocol: Protocol,
}
