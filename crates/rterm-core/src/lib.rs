//! Core data model and persistence for the MobaXterm-compatible Rust workspace.
//!
//! There are deliberately **no limits** on sessions, tunnels, macros, or daemon
//! runtimes. Everything is stored in plain, inspectable files under the user's
//! data directory (or next to the executable in portable mode).

pub mod known_hosts;
pub mod moba;
pub mod session;
pub mod ssh_config;
pub mod vault;

pub use session::uuid_short;
pub use session::{
    AuthMethod, MacroCommand, Session, SessionKind, SessionStore, TunnelKind, TunnelRule,
    WorkspaceConfig,
};
