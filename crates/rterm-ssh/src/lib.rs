//! Pure-Rust SSH2 client engine built on `russh`.
//!
//! Covers authentication (password, public key, agent, keyboard-interactive),
//! host-key verification (TOFU via OpenSSH `known_hosts`), interactive PTY
//! shells, command execution, SFTP subsystem, X11 forwarding, and unlimited
//! local/remote/dynamic (SOCKS5) tunnels.

pub mod connection;
pub mod forwarding;
pub mod handler;

pub use connection::{AuthCredentials, ShellOptions, SshConnection, SshTerminal, connect, exec_once};
pub use forwarding::{TunnelHandle, start_local, start_remote, start_socks5};
pub use handler::{HostKeyPolicy, SshHandlerState};
