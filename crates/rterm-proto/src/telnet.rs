//! Minimal Telnet client (RFC 854): IAC negotiation for ECHO/SGA/TTYPE/NAWS,
//! subnegotiation handling and 0xFF escaping.

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const SE: u8 = 240;

pub const OPT_BINARY: u8 = 0;
pub const OPT_ECHO: u8 = 1;
pub const OPT_SGA: u8 = 3;
pub const OPT_TTYPE: u8 = 24;
pub const OPT_NAWS: u8 = 31;

pub const TTYPE_IS: u8 = 0;
pub const TTYPE_SEND: u8 = 1;

pub fn encode_command(cmd: u8, opt: u8) -> [u8; 3] {
    [IAC, cmd, opt]
}

pub fn encode_subneg(opt: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    out.push(IAC);
    out.push(SB);
    out.push(opt);
    for &b in data {
        if b == IAC {
            out.push(IAC);
        }
        out.push(b);
    }
    out.push(IAC);
    out.push(SE);
    out
}

/// Escape literal 0xFF bytes in user data.
pub fn escape_data(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 4);
    for &b in data {
        if b == IAC {
            out.push(IAC);
        }
        out.push(b);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    Negotiate(u8),
    Subneg,
    SubnegIac,
    SubnegOpt,
}

/// Streaming Telnet protocol codec. `feed` separates application data from
/// protocol replies so the transport can forward each appropriately.
pub struct TelnetCodec {
    state: State,
    sb_option: Option<u8>,
    sb_buf: Vec<u8>,
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    pub server_echo: bool,
    pub peer_sga: bool,
}

impl TelnetCodec {
    pub fn new(term: impl Into<String>, cols: u16, rows: u16) -> Self {
        Self {
            state: State::Data,
            sb_option: None,
            sb_buf: Vec::new(),
            term: term.into(),
            cols,
            rows,
            server_echo: false,
            peer_sga: false,
        }
    }

    /// Initial client-side negotiation: we will suppress go-ahead and send
    /// terminal type / window size; we ask the server to echo and suppress GA.
    pub fn initial_negotiation(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&encode_command(WILL, OPT_SGA));
        out.extend_from_slice(&encode_command(DO, OPT_ECHO));
        out.extend_from_slice(&encode_command(DO, OPT_SGA));
        out.extend_from_slice(&encode_command(WILL, OPT_TTYPE));
        out.extend_from_slice(&encode_command(WILL, OPT_NAWS));
        out.extend_from_slice(&encode_command(DO, OPT_BINARY));
        out
    }

    pub fn naws_subneg(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(4);
        data.extend_from_slice(&self.cols.to_be_bytes());
        data.extend_from_slice(&self.rows.to_be_bytes());
        encode_subneg(OPT_NAWS, &data)
    }

    pub fn ttype_subneg(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(self.term.len() + 1);
        data.push(TTYPE_IS);
        data.extend_from_slice(self.term.as_bytes());
        encode_subneg(OPT_TTYPE, &data)
    }

    /// Consume bytes received from the server. Application bytes are appended to
    /// `data`; protocol responses that must be sent back are appended to `replies`.
    pub fn feed(&mut self, input: &[u8], data: &mut Vec<u8>, replies: &mut Vec<u8>) {
        for &b in input {
            match self.state {
                State::Data => {
                    if b == IAC {
                        self.state = State::Iac;
                    } else {
                        data.push(b);
                    }
                }
                State::Iac => match b {
                    IAC => {
                        data.push(IAC);
                        self.state = State::Data;
                    }
                    WILL | WONT | DO | DONT => {
                        self.state = State::Negotiate(b);
                    }
                    SB => {
                        self.sb_option = None;
                        self.sb_buf.clear();
                        self.state = State::SubnegOpt;
                    }
                    _ => {
                        // Two-byte command (NOP, GA, etc.) - ignore.
                        self.state = State::Data;
                    }
                },
                State::Negotiate(cmd) => {
                    self.state = State::Data;
                    self.handle_negotiation(cmd, b, replies);
                }
                State::SubnegOpt => {
                    self.sb_option = Some(b);
                    self.sb_buf.clear();
                    self.state = State::Subneg;
                }
                State::Subneg => {
                    if b == IAC {
                        self.state = State::SubnegIac;
                    } else {
                        self.sb_buf.push(b);
                    }
                }
                State::SubnegIac => match b {
                    SE => {
                        self.state = State::Data;
                        self.handle_subneg(replies);
                    }
                    IAC => {
                        self.sb_buf.push(IAC);
                        self.state = State::Subneg;
                    }
                    _ => {
                        // Unterminated subnegotiation; abort it.
                        self.state = State::Data;
                    }
                },
            }
        }
    }

    fn handle_negotiation(&mut self, cmd: u8, opt: u8, replies: &mut Vec<u8>) {
        match cmd {
            WILL => match opt {
                OPT_ECHO => {
                    self.server_echo = true;
                    replies.extend_from_slice(&encode_command(DO, opt));
                }
                OPT_SGA => {
                    self.peer_sga = true;
                    replies.extend_from_slice(&encode_command(DO, opt));
                }
                OPT_BINARY => {
                    replies.extend_from_slice(&encode_command(DO, opt));
                }
                _ => replies.extend_from_slice(&encode_command(DONT, opt)),
            },
            WONT => {
                if opt == OPT_ECHO {
                    self.server_echo = false;
                }
                replies.extend_from_slice(&encode_command(DONT, opt));
            }
            DO => match opt {
                OPT_SGA | OPT_BINARY => replies.extend_from_slice(&encode_command(WILL, opt)),
                OPT_TTYPE => {
                    replies.extend_from_slice(&encode_command(WILL, opt));
                }
                OPT_NAWS => {
                    replies.extend_from_slice(&encode_command(WILL, opt));
                    replies.extend_from_slice(&self.naws_subneg());
                }
                OPT_ECHO => {
                    // We are a terminal, not the remote echo service.
                    replies.extend_from_slice(&encode_command(WONT, opt));
                }
                _ => replies.extend_from_slice(&encode_command(WONT, opt)),
            },
            DONT => {
                replies.extend_from_slice(&encode_command(WONT, opt));
            }
            _ => {}
        }
    }

    fn handle_subneg(&mut self, replies: &mut Vec<u8>) {
        match self.sb_option {
            Some(OPT_TTYPE) => {
                if self.sb_buf.first() == Some(&TTYPE_SEND) {
                    replies.extend_from_slice(&self.ttype_subneg());
                }
            }
            Some(OPT_NAWS) => {
                if self.sb_buf.len() == 4 {
                    let cols = u16::from_be_bytes([self.sb_buf[0], self.sb_buf[1]]);
                    let rows = u16::from_be_bytes([self.sb_buf[2], self.sb_buf[3]]);
                    // Servers may send NAWS to us only if we are a server; ignore.
                    let _ = (cols, rows);
                }
            }
            _ => {}
        }
        self.sb_option = None;
        self.sb_buf.clear();
    }
}

/// A connected Telnet session driven by background threads.
pub struct TelnetSession {
    pub output: mpsc::UnboundedReceiver<Vec<u8>>,
    pub input: mpsc::UnboundedSender<Vec<u8>>,
}

pub fn connect(
    host: &str,
    port: u16,
    term: &str,
    cols: u16,
    rows: u16,
    timeout: Duration,
) -> Result<TelnetSession> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolving {host}:{port}"))?
        .collect();
    let mut last_err = None;
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let stream = stream.ok_or_else(|| {
        anyhow::anyhow!(
            "connecting to {host}:{port}: {}",
            last_err.map(|e| e.to_string()).unwrap_or_else(|| "no address".into())
        )
    })?;
    let _ = stream.set_nodelay(true);

    let read_stream = stream.try_clone().context("cloning telnet socket")?;
    let write_stream = Arc::new(Mutex::new(stream));
    let codec = TelnetCodec::new(term, cols, rows);

    // Send initial negotiation before spawning threads.
    {
        let mut w = write_stream.lock().unwrap();
        w.write_all(&codec.initial_negotiation())
            .context("sending telnet negotiation")?;
        w.flush().ok();
    }

    let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let reader_write_stream = write_stream.clone();
    std::thread::spawn(move || {
        let mut codec = codec;
        let mut reader = read_stream;
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut data = Vec::new();
                    let mut replies = Vec::new();
                    codec.feed(&buf[..n], &mut data, &mut replies);
                    if !replies.is_empty() {
                        let mut w = reader_write_stream.lock().unwrap();
                        if w.write_all(&replies).is_err() || w.flush().is_err() {
                            let _ = out_tx.send(Vec::new());
                            return;
                        }
                    }
                    if !data.is_empty() && out_tx.send(data).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = out_tx.send(Vec::new());
    });

    let write_stream_for_input = write_stream.clone();
    std::thread::spawn(move || {
        while let Some(bytes) = in_rx.blocking_recv() {
            let escaped = escape_data(&bytes);
            let mut w = write_stream_for_input.lock().unwrap();
            if w.write_all(&escaped).is_err() || w.flush().is_err() {
                break;
            }
        }
    });

    Ok(TelnetSession { output: out_rx, input: in_tx })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn negotiation_and_escaping() {
        let mut codec = TelnetCodec::new("xterm-256color", 120, 40);
        let mut data = Vec::new();
        let mut replies = Vec::new();
        let mut input = Vec::new();
        input.extend_from_slice(&encode_command(WILL, OPT_ECHO));
        input.extend_from_slice(&encode_command(WILL, OPT_SGA));
        input.extend_from_slice(&encode_command(DO, OPT_SGA));
        input.extend_from_slice(&encode_command(DO, OPT_TTYPE));
        input.extend_from_slice(&encode_command(WILL, 99));
        input.extend_from_slice(b"hello ");
        input.push(IAC);
        input.push(IAC);
        input.extend_from_slice(b"world");
        codec.feed(&input, &mut data, &mut replies);

        assert_eq!(data, b"hello \xffworld");
        assert!(codec.server_echo);
        assert!(codec.peer_sga);
        assert!(replies.windows(3).any(|w| w == [IAC, DO, OPT_ECHO]));
        assert!(replies.windows(3).any(|w| w == [IAC, DO, OPT_SGA]));
        // DO SGA -> WILL SGA
        assert!(replies.windows(3).any(|w| w == [IAC, WILL, OPT_SGA]));
        // DO TTYPE -> WILL TTYPE
        assert!(replies.windows(3).any(|w| w == [IAC, WILL, OPT_TTYPE]));
        // WILL unknown option -> DONT
        assert!(replies.windows(3).any(|w| w == [IAC, DONT, 99]));

        // Subnegotiation TTYPE SEND -> IS xterm-256color
        let sub = vec![IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE];
        let mut replies2 = Vec::new();
        let mut data2 = Vec::new();
        codec.feed(&sub, &mut data2, &mut replies2);
        let expected = codec.ttype_subneg();
        assert_eq!(replies2, expected);

        assert_eq!(escape_data(&[1, IAC, 2]), vec![1, IAC, IAC, 2]);

        // NAWS subneg encoding uses 2-byte big endian dimensions.
        let naws = codec.naws_subneg();
        assert_eq!(&naws[..5], &[IAC, SB, OPT_NAWS, 0, 120]);
    }

    #[test]
    fn connect_roundtrip_with_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; 1024];
            // Read initial client negotiation.
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            assert_eq!(&buf[..3], &[IAC, WILL, OPT_SGA]);
            let mut greeting = Vec::new();
            greeting.extend_from_slice(&encode_command(WILL, OPT_ECHO));
            greeting.extend_from_slice(b"login: ");
            s.write_all(&greeting).unwrap();
            // Wait for the client's typed input.
            let mut received = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        received.extend_from_slice(&buf[..n]);
                        if received.windows(4).any(|w| w == b"root") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            assert!(received.windows(4).any(|w| w == b"root"));
            s.write_all(b"ok\r\n").unwrap();
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(50));
        });

        let mut session = connect(
            &addr.ip().to_string(),
            addr.port(),
            "xterm",
            80,
            24,
            Duration::from_secs(3),
        )
        .unwrap();
        session.input.send(b"root".to_vec()).unwrap();
        let mut seen = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < deadline && !seen.windows(2).any(|w| w == b"ok") {
            match session.output.try_recv() {
                Ok(chunk) => seen.extend_from_slice(&chunk),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        let text = String::from_utf8_lossy(&seen);
        assert!(text.contains("login: "), "greeting not received: {text:?}");
        assert!(text.contains("ok"), "reply not received: {text:?}");
        drop(session);
        let _ = server.join();
    }
}
