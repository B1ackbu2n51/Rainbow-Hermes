//! hermes-pm — Rust port of the upstream Hermes `pm/` package-manager subsystem
//! (WP-1.5). Provides lockfile/facts state, a resumable hash-verified
//! downloader, the install engine, real Python environments, and the support
//! modules (artifact mirror, build env, pip check, plugin state) that the
//! `hermes pm` CLI drives.
//!
//! Layout mirrors upstream `pm/`:
//! - [`lock`] — lock.json + facts.json (schema 1, byte-stable serialization)
//! - [`store`] — byte store: publish/GC, extraction, target table
//! - [`downloader`] — resumable ranged downloads with sha256 verification
//! - [`artifact_mirror`] — content-addressed mirror fallbacks
//! - [`packages`] — built-in package catalog (metadata only)
//! - [`install`] — the ensure/install engine
//! - [`environments`] — real venv create/doctor/list/remove + adopt
//! - [`defaults`] — default selection and declined-package state
//! - [`pip_check`] — uv pip check incompatibility filtering
//! - [`build_env`] — native build environment helpers
//! - [`plugins_state`] / [`plugin_declarations`] — plugin selection & manifests
//! - [`client`] — high-level facade (prepare/stage/prune)
//! - [`launch`] — running commands under composed environments
//! - [`legacy`] — pre-WP-1.5 `PackageManager` helper, kept for compatibility

pub mod artifact_mirror;
pub mod build_env;
pub mod client;
pub mod defaults;
pub mod downloader;
pub mod environments;
pub mod install;
pub mod launch;
pub mod legacy;
pub mod lock;
pub mod package;
pub mod packages;
pub mod paths;
pub mod pip_check;
pub mod plugin_declarations;
pub mod plugins_state;
pub mod resolver;
pub mod store;
pub mod termux;

#[cfg(test)]
pub mod testmirror;
