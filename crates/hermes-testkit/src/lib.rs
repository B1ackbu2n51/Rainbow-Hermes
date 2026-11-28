//! # hermes-testkit — WP-0.4 Test-Harness
//!
//! Reusable test rigs for the Rust Hermes port. All later work packages
//! (Phases 1–7) build on these three facilities:
//!
//! - [`gateway_rig`] — starts a **real** `GatewayServer` on an ephemeral port with a
//!   fully isolated state root (fresh temp dir per rig), mirroring the construction
//!   in `crates/hermes-cli/src/main.rs`.
//! - [`cli_golden`] — executes the `hermes-cli` binary as a child process and asserts
//!   on stdout / exit code (golden tests).
//! - [`mock_provider`] — an axum-based **OpenAI-compatible** mock server
//!   (`POST /v1/chat/completions`, `GET /v1/models`) with scripted responses,
//!   SSE streaming and error injection.
//!
//! The harness itself is covered by integration tests in `tests/harness.rs`.

pub mod cli_golden;
pub mod gateway_rig;
pub mod mock_provider;

pub use cli_golden::{GoldenOutput, GoldenRun};
pub use gateway_rig::{GatewayHandle, GatewayRig};
pub use mock_provider::{MockHandle, MockProvider};

/// Binds a TCP listener on `127.0.0.1:0` (ephemeral port) and returns the **live**
/// listener together with its actual bound port.
///
/// Both rigs hand this live listener straight to their server (`serve_with_listener` /
/// `axum::serve`) instead of closing it and re-binding — that eliminates the classic
/// close-then-rebind race window entirely (no other process can grab the port in
/// between). The small cost is that the rig must accept a pre-bound listener, which
/// both `GatewayServer` (`serve_with_listener`) and axum already support.
pub(crate) async fn bind_ephemeral_listener() -> anyhow::Result<(tokio::net::TcpListener, u16)> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}
