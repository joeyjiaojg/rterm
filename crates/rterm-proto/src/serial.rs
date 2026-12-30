//! Serial port client built on `serial2`: configuration, enumeration and
//! thread-based async I/O channels.

use anyhow::{Context, Result};
use serial2::{CharSize, FlowControl, Parity as SerialParity, SerialPort, Settings, StopBits};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParityKind {
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    None,
    XonXoff,
    RtsCts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialConfig {
    pub port: String,
    pub baud: u32,
    pub data_bits: u8,
    pub parity: ParityKind,
    pub stop_bits: u8,
    pub flow: FlowKind,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            port: String::new(),
            baud: 115200,
            data_bits: 8,
            parity: ParityKind::None,
            stop_bits: 1,
            flow: FlowKind::None,
        }
    }
}

impl SerialConfig {
    /// Parse `8N1`-style shorthand for data bits, parity and stop bits.
    pub fn parse_framing(&mut self, spec: &str) -> Result<()> {
        let s = spec.trim().to_ascii_uppercase();
        let mut chars = s.chars();
        let bits = chars.next().and_then(|c| c.to_digit(10)).context("framing data bits")? as u8;
        let parity = match chars.next().context("framing parity")? {
            'N' => ParityKind::None,
            'O' => ParityKind::Odd,
            'E' => ParityKind::Even,
            other => anyhow::bail!("unsupported parity '{other}' (use N, O or E)"),
        };
        let stop = chars.next().and_then(|c| c.to_digit(10)).context("framing stop bits")? as u8;
        if !(5..=8).contains(&bits) {
            anyhow::bail!("data bits must be 5..=8");
        }
        if stop != 1 && stop != 2 {
            anyhow::bail!("stop bits must be 1 or 2");
        }
        self.data_bits = bits;
        self.parity = parity;
        self.stop_bits = stop;
        Ok(())
    }

    pub fn parse_flow(&mut self, flow: &str) -> Result<()> {
        self.flow = match flow.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => FlowKind::None,
            "xonxoff" | "xon/xoff" | "software" => FlowKind::XonXoff,
            "rtscts" | "rts/cts" | "hardware" => FlowKind::RtsCts,
            other => anyhow::bail!("unknown flow control '{other}'"),
        };
        Ok(())
    }
}

pub fn list_ports() -> Result<Vec<String>> {
    let ports = SerialPort::available_ports().context("enumerating serial ports")?;
    Ok(ports
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

fn apply_settings(cfg: &SerialConfig) -> impl FnOnce(Settings) -> std::io::Result<Settings> + '_ {
    move |mut s: Settings| {
        s.set_raw();
        s.set_baud_rate(cfg.baud)?;
        s.set_char_size(match cfg.data_bits {
            5 => CharSize::Bits5,
            6 => CharSize::Bits6,
            7 => CharSize::Bits7,
            _ => CharSize::Bits8,
        });
        s.set_stop_bits(if cfg.stop_bits == 2 { StopBits::Two } else { StopBits::One });
        s.set_parity(match cfg.parity {
            ParityKind::None => SerialParity::None,
            ParityKind::Odd => SerialParity::Odd,
            ParityKind::Even => SerialParity::Even,
        });
        s.set_flow_control(match cfg.flow {
            FlowKind::None => FlowControl::None,
            FlowKind::XonXoff => FlowControl::XonXoff,
            FlowKind::RtsCts => FlowControl::RtsCts,
        });
        Ok(s)
    }
}

pub struct SerialSession {
    pub output: mpsc::UnboundedReceiver<Vec<u8>>,
    pub input: mpsc::UnboundedSender<Vec<u8>>,
}

/// Open a serial port and return output/input channels driven by background threads.
pub fn open_async(cfg: &SerialConfig) -> Result<SerialSession> {
    if cfg.port.trim().is_empty() {
        anyhow::bail!("serial port name is empty");
    }
    let mut port = SerialPort::open(&cfg.port, apply_settings(cfg))
        .with_context(|| format!("opening serial port {}", cfg.port))?;
    let _ = port.set_read_timeout(Duration::from_millis(200));
    let port = Arc::new(port);

    let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let reader_port = port.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        loop {
            match reader_port.read(&mut buf) {
                Ok(0) => continue,
                Ok(n) => {
                    if out_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {
                    continue;
                }
                Err(_) => break,
            }
        }
        let _ = out_tx.send(Vec::new());
    });

    std::thread::spawn(move || {
        while let Some(bytes) = in_rx.blocking_recv() {
            if port.write_all(&bytes).is_err() || port.flush().is_err() {
                break;
            }
        }
    });

    Ok(SerialSession { output: out_rx, input: in_tx })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_and_flow_parsing() {
        let mut cfg = SerialConfig::default();
        cfg.parse_framing("8N1").unwrap();
        assert_eq!((cfg.data_bits, cfg.parity, cfg.stop_bits), (8, ParityKind::None, 1));
        cfg.parse_framing("7E2").unwrap();
        assert_eq!((cfg.data_bits, cfg.parity, cfg.stop_bits), (7, ParityKind::Even, 2));
        assert!(cfg.parse_framing("9N1").is_err());
        assert!(cfg.parse_framing("8X1").is_err());

        cfg.parse_flow("rts/cts").unwrap();
        assert_eq!(cfg.flow, FlowKind::RtsCts);
        cfg.parse_flow("hardware").unwrap();
        assert_eq!(cfg.flow, FlowKind::RtsCts);
        cfg.parse_flow("xonxoff").unwrap();
        assert_eq!(cfg.flow, FlowKind::XonXoff);
        cfg.parse_flow("none").unwrap();
        assert_eq!(cfg.flow, FlowKind::None);
        assert!(cfg.parse_flow("bogus").is_err());
    }

    #[test]
    fn enumerate_and_missing_port_error() {
        // Enumeration must succeed even if no ports are attached.
        let _ = list_ports().unwrap();
        let cfg = SerialConfig { port: "MXT-NO-SUCH-PORT".into(), ..Default::default() };
        assert!(open_async(&cfg).is_err());
        let empty = SerialConfig::default();
        assert!(open_async(&empty).is_err());
    }
}
