//! API-key generation, hashing, authentication, and scope checks.

use crate::store::Store;
use axum::http::{HeaderMap, StatusCode};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Authenticated principal context.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Tenant id.
    pub tenant_id: String,
    /// API key id.
    pub key_id: String,
    /// Scopes assigned to the key.
    pub scopes: Vec<String>,
    /// Optional operator label.
    pub label: Option<String>,
}

impl AuthContext {
    /// Whether the key has a scope. `admin` implies all scopes.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes
            .iter()
            .any(|item| item == "admin" || item == scope)
    }
}

/// Generate a new plaintext API key. This value is shown once and never stored.
pub fn generate_api_key() -> String {
    let mut bytes = [0_u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("itg_{}", hex::encode(bytes))
}

/// SHA-256 hex hash used at rest for API keys and callback tokens.
pub fn hash_api_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hex::encode(hasher.finalize())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Authenticate a bearer API key and require one scope.
pub fn authenticate(
    store: &Store,
    headers: &HeaderMap,
    scope: &str,
) -> Result<AuthContext, StatusCode> {
    authenticate_any(store, headers, &[scope])
}

/// Authenticate a bearer API key and require any of the listed scopes.
pub fn authenticate_any(
    store: &Store,
    headers: &HeaderMap,
    scopes: &[&str],
) -> Result<AuthContext, StatusCode> {
    let Some(token) = bearer_token(headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let key_hash = hash_api_key(token);
    let key = store
        .find_active_api_key(&key_hash)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let context = AuthContext {
        tenant_id: key.tenant_id,
        key_id: key.id,
        scopes: key.scopes,
        label: key.label,
    };
    if scopes.iter().any(|scope| context.has_scope(scope)) {
        Ok(context)
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}
