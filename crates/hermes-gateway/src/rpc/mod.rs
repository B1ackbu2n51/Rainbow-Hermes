//! Stage A: JSON-RPC 2.0 über WebSocket — wire-kompatibel zum Original-`tui_gateway`.
//!
//! Protokoll (wie im Python-Original):
//! - Newline-delimitede JSON-Frames in beide Richtungen (`/api/ws`)
//! - `gateway.ready`-Notification direkt nach Accept
//! - Requests: `{"jsonrpc":"2.0","id":N,"method":"<name>","params":{...}}`
//! - Responses: `{"jsonrpc":"2.0","id":N,"result":{...}}` bzw. `{"error":{"code","message"}}`
//!   (Error-Codes: -32700 Parse, -32601 Unknown Method, -32602 Invalid Params, -32603 Internal)
//! - Events: Notification `{"jsonrpc":"2.0","method":"event","params":{"type","session_id","seq","payload"}}`
//!   — pro Session monoton wachsendes `seq` + Replay-Ring (letzte 200) für `session.events.since`.
//! - Queue-on-Busy: `prompt.submit` auf eine laufende Session wird in ein per-Session-FIFO
//!   eingereiht (`status:"queued"`) und läuft nach Turn-Abschluss weiter.


mod dispatch;
mod hub;
#[cfg(test)]
mod tests;

pub use dispatch::{dispatch_rpc, handle_rpc_ws};
pub(crate) use dispatch::{param_str, rpc_error, rpc_result, session_snapshot};
pub use hub::{RpcHub, SessionGateGuard, TurnGate, TurnJob, finish_turn_and_drain, spawn_event_pump, spawn_turn};
