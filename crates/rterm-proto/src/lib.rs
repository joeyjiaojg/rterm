//! Protocol clients that complement SSH/SFTP: Telnet (RFC 854 IAC negotiation),
//! Serial (via `serial2`), VNC (RFB 3.8 incl. VeNCrypt/TLS and Tight/ZRLE/Hextile),
//! in-process RDP (via IronRDP) and an external FreeRDP/`mstsc` RDP launcher.

pub mod rdp;
pub mod rdp_inproc;
pub mod serial;
pub mod telnet;
pub mod vnc;
