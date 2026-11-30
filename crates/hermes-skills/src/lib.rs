//! Hermes Skills Hub + Curator — pluggable source adapters, local store, curator workflow.
//!
//! This crate provides:
//! - **Source adapters** (`sources`): trait-based pluggable adapters for GitHub/ClawHub/LobeHub/etc.
//! - **Local store** (`store`): disk-backed skill directory with index-cache support.
//! - **Curator** (`curator`): review/archive state machine for skill lifecycle management.

pub mod curator;
pub mod guard;
pub mod sources;
pub mod store;
pub mod types;

pub use curator::Curator;
pub use guard::*;
pub use sources::{
    ClawHubAdapter, GitHubTapAdapter, HttpSourceAdapter, MockSourceAdapter, SkillsShAdapter,
    SourceAdapter, SourceRegistry, UrlSkillAdapter, WellKnownSourceAdapter,
};
pub use store::SkillsStore;
pub use types::*;
