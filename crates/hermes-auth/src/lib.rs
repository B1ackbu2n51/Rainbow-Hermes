//! # hermes-auth (WP-0.2: Credential-Pool & Secret-Store)
//!
//! Rust port of the upstream Hermes credential-pool / secret-store semantics
//! (`credential_pool.py` + `credential_persistence.py`).
//!
//! Upstream parity notes:
//! - **Plain JSON store, no encryption at rest** — like upstream, credentials live in a
//!   plain `auth.json` (profile-aware path via `RUSTY_HERMES_PROFILE`, overridable with
//!   `RUSTY_HERMES_HOME`).
//! - **Borrowed rows are sanitized to fingerprints**: before any row touches disk, secret
//!   values of borrowed credentials (env sources, foreign OAuth flows) are replaced by a
//!   SHA-256 fingerprint (`sha256:<16 hex>`); owned credentials (manual entries and the
//!   persistable provider/source pairs) are stored verbatim. See `sanitize`.
//! - MCP-OAuth tokens are kept OUT of the pool in their own directory (`mcp-tokens/`).

pub mod home;
pub mod mcp_tokens;
pub mod model;
pub mod pool;
pub mod sanitize;
pub mod store;

pub use home::{
    active_profile, auth_store_path, global_root_auth_path, sanitize_profile_name, state_root,
};
pub use mcp_tokens::{load_mcp_tokens, mcp_token_dir, remove_mcp_tokens, save_mcp_tokens};
pub use model::PooledCredential;
pub use pool::{
    CredentialPool, get_pool_strategy, is_source_suppressed, load_pool, read_credential_pool,
    set_pool_current, suppress_credential_source, unsuppress_credential_source,
    write_credential_pool,
};
pub use sanitize::{
    PERSISTABLE_PROVIDER_SOURCES, fingerprint_secret_value, is_borrowed_credential_source,
    sanitize_borrowed_credential_payload,
};
pub use store::{AuthStore, AuthStoreError, StoreLock};
