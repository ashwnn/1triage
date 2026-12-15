//! Built-in enrichment adapters.
//!
//! Network adapters expose configurable endpoints for tests and deployment.
//! Tests must point them at local mock servers; constructors do not perform any
//! network I/O themselves.

pub mod allowlist;
pub mod custom_http;
pub mod geoip;
pub mod http;
pub mod own_history;
pub mod snapshot;
pub mod vuln;

pub use allowlist::{AllowlistEnricher, AllowlistEntry};
pub use custom_http::{extract_dot_path, CustomHttpConfig, CustomHttpEnricher, CustomHttpMethod};
pub use geoip::GeoIpEnricher;
pub use http::{
    AbuseIpDbEnricher, GreyNoiseEnricher, MispEnricher, PassiveEnricher, PassiveSource,
    VirusTotalEnricher, ABUSEIPDB_DEFAULT_ENDPOINT, GREYNOISE_DEFAULT_ENDPOINT,
};
pub use own_history::{OwnHistoryEnricher, OwnHistoryProvider};
pub use snapshot::{ContextSnapshot, PinnedEnricher};
pub use vuln::{EpssEnricher, KevEnricher};
