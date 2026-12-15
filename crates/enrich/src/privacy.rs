use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use triage_core::{Entity, EntityType};
use url::Url;

/// Reason an indicator is barred from external egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyBlockReason {
    /// RFC1918, loopback, link-local, CGNAT, unique-local, multicast, or otherwise internal IP.
    InternalIp,
    /// A configured or conventional internal domain/hostname.
    InternalDomain,
    /// URL contains credentials, query parameters or a fragment, or is not HTTP(S).
    SensitiveUrl,
    /// The entity type is not approved for external lookups.
    SensitiveEntity,
}

impl PrivacyBlockReason {
    /// Stable machine-readable representation used in facts and outcomes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InternalIp => "internal_ip",
            Self::InternalDomain => "internal_domain",
            Self::SensitiveUrl => "sensitive_url",
            Self::SensitiveEntity => "sensitive_entity",
        }
    }
}

/// Conservative entity egress policy.
///
/// This policy intentionally treats single-label hostnames as internal. Public
/// DNS names virtually always have at least two labels, while `web01`,
/// `localhost`, and similar names commonly refer to internal infrastructure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    /// Additional organization-specific suffixes such as `corp.example.com`.
    #[serde(default)]
    additional_internal_domains: BTreeSet<String>,
    /// Use conventional suffixes: local, lan, internal, corp, intranet, home.arpa.
    #[serde(default = "default_true")]
    use_default_suffixes: bool,
    /// Treat single-label host/domain values as internal.
    #[serde(default = "default_true")]
    single_label_hosts_are_internal: bool,
}

fn default_true() -> bool {
    true
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        Self {
            additional_internal_domains: BTreeSet::new(),
            use_default_suffixes: true,
            single_label_hosts_are_internal: true,
        }
    }
}

impl PrivacyPolicy {
    /// Add an organization-specific internal domain suffix.
    pub fn with_additional_internal_domain(mut self, suffix: impl AsRef<str>) -> Self {
        let normalized = normalize_domain(suffix.as_ref().trim_start_matches('.'));
        if !normalized.is_empty() {
            self.additional_internal_domains.insert(normalized);
        }
        self
    }

    /// Disable conventional internal suffixes (not normally recommended).
    pub fn without_default_internal_suffixes(mut self) -> Self {
        self.use_default_suffixes = false;
        self
    }

    /// Return the reason this entity must not be sent externally, if any.
    pub fn block_reason(&self, entity: &Entity) -> Option<PrivacyBlockReason> {
        if let Some(ip) = entity_ip(entity) {
            if is_internal_ip(&ip) {
                return Some(PrivacyBlockReason::InternalIp);
            }
        }

        if let Some(domain) = entity_domain(entity) {
            let kind = if entity.kind == EntityType::Url {
                EntityType::Domain
            } else {
                entity.kind
            };
            if self.is_internal_domain(&domain, kind) {
                return Some(PrivacyBlockReason::InternalDomain);
            }
        }
        if entity.kind == EntityType::Url
            && !Url::parse(entity.value.trim()).ok().is_some_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.host().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
        {
            return Some(PrivacyBlockReason::SensitiveUrl);
        }
        if !matches!(
            entity.kind,
            EntityType::Ip
                | EntityType::Domain
                | EntityType::Url
                | EntityType::Hash
                | EntityType::Cve
        ) {
            return Some(PrivacyBlockReason::SensitiveEntity);
        }
        None
    }

    /// Whether a domain/hostname is internal under this policy.
    pub fn is_internal_domain(&self, value: &str, kind: EntityType) -> bool {
        let domain = normalize_domain(value);
        if domain.is_empty() {
            return false;
        }
        if domain == "localhost" {
            return true;
        }
        if self.single_label_hosts_are_internal
            && matches!(kind, EntityType::Host | EntityType::Domain)
            && !domain.contains('.')
        {
            return true;
        }

        let defaults: &[&str] = if self.use_default_suffixes {
            &["local", "lan", "internal", "corp", "intranet", "home.arpa"]
        } else {
            &[]
        };
        defaults
            .iter()
            .any(|suffix| domain_matches_suffix(&domain, suffix))
            || self
                .additional_internal_domains
                .iter()
                .any(|suffix| domain_matches_suffix(&domain, suffix))
    }
}

fn normalize_domain(value: &str) -> String {
    let value = value.trim().trim_start_matches('.');
    match url::Host::parse(value) {
        Ok(url::Host::Domain(ascii)) => ascii.trim_matches('.').to_ascii_lowercase(),
        _ => value.trim_end_matches('.').to_ascii_lowercase(),
    }
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let suffix = normalize_domain(suffix.trim_start_matches('.'));
    !suffix.is_empty() && (domain == suffix || domain.ends_with(&format!(".{suffix}")))
}

fn entity_ip(entity: &Entity) -> Option<IpAddr> {
    match entity.kind {
        EntityType::Ip => entity.value.trim().parse().ok(),
        EntityType::Url => url_host(entity.value.trim()).and_then(|host| match host {
            url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
            url::Host::Domain(_) => None,
        }),
        EntityType::Host | EntityType::Domain => entity.value.trim().parse().ok(),
        _ => None,
    }
}

fn entity_domain(entity: &Entity) -> Option<String> {
    match entity.kind {
        EntityType::Domain | EntityType::Host => {
            if entity.value.trim().parse::<IpAddr>().is_ok() {
                None
            } else {
                Some(entity.value.clone())
            }
        }
        EntityType::Url => url_host(entity.value.trim()).and_then(|host| match host {
            url::Host::Domain(domain) => Some(domain.to_string()),
            _ => None,
        }),
        EntityType::Email => entity
            .value
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_string()),
        _ => None,
    }
}

fn url_host(value: &str) -> Option<url::Host<String>> {
    Url::parse(value)
        .ok()
        .and_then(|url| url.host().map(|h| h.to_owned()))
}

/// Whether an IP belongs to a private/internal/non-forwardable local scope.
///
/// Documentation-only ranges such as `192.0.2.0/24` are not classified as
/// internal merely because they are reserved for examples.
pub fn is_internal_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_internal_ipv4(ip),
        IpAddr::V6(ip) => is_internal_ipv6(ip),
    }
}

fn is_internal_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 0
        || octets[0] == 10
        || octets[0] == 127
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 224
}

fn is_internal_ipv6(ip: &Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_internal_ipv4(&v4);
    }
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let first = ip.segments()[0];
    // fc00::/7 unique local, fe80::/10 link local, ff00::/8 multicast.
    (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 || (first & 0xff00) == 0xff00
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_suffixes_block_idna_urls_and_respect_label_boundaries() {
        let policy = PrivacyPolicy::default().with_additional_internal_domain(".BÜCHER.example.");
        for url in [
            "https://app.bücher.example./",
            "https://app.xn--bcher-kva.example/",
            "https://xn--bcher-kva.example/",
        ] {
            assert_eq!(
                policy.block_reason(&Entity::new(EntityType::Url, url)),
                Some(PrivacyBlockReason::InternalDomain)
            );
        }
        assert_eq!(
            policy.block_reason(&Entity::new(
                EntityType::Url,
                "https://notxn--bcher-kva.example/"
            )),
            None
        );
    }

    #[test]
    fn private_ip_classification_covers_ipv4_and_ipv6() {
        for value in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.0.1",
            "100.64.0.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = value.parse().unwrap();
            assert!(is_internal_ip(&ip), "{value}");
        }
        assert!(!is_internal_ip(&"8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn configured_domain_suffix_matches_subdomains_only() {
        let policy = PrivacyPolicy::default().with_additional_internal_domain("corp.example.com");
        assert!(policy.is_internal_domain("db.corp.example.com", EntityType::Domain));
        assert!(policy.is_internal_domain("corp.example.com", EntityType::Domain));
        assert!(!policy.is_internal_domain("notcorp.example.com", EntityType::Domain));
    }
}
