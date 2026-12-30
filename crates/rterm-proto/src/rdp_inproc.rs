//! In-process RDP client built on IronRDP (`ironrdp-client`), rendering the
//! remote desktop into an RGBA framebuffer and accepting pointer/keyboard input.
//! This complements the external `mstsc`/FreeRDP launcher in [`crate::rdp`].

use anyhow::{Context, Result, bail};
use ironrdp_client::config::{ConfigBuilder, Destination};
use ironrdp_client::output_channel::output_channel;
use ironrdp_client::rdp::{RdpClient, RdpInputEvent, RdpInputSender, RdpOutputEvent};
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use smallvec::SmallVec;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct RdpInprocConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: String,
    pub password: String,
    pub width: u16,
    pub height: u16,
    pub timeout: Duration,
}

impl Default for RdpInprocConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 3389,
            username: String::new(),
            domain: String::new(),
            password: String::new(),
            width: 1280,
            height: 800,
            timeout: Duration::from_secs(20),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpEvent {
    Connected { width: u16, height: u16 },
    Resize { width: u16, height: u16 },
    Update { x: u16, y: u16, w: u16, h: u16, rgba: Vec<u8> },
    Closed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpInput {
    /// Pointer position with held buttons: bit 0 left, bit 1 right, bit 2 middle.
    Pointer { x: u16, y: u16, buttons: u8 },
    /// Wheel rotation in RDP units (120 per notch, negative = down).
    Wheel { x: u16, y: u16, delta: i16 },
    /// Keyboard scan code (PC set 1); `extended` marks E0-prefixed keys.
    Key { down: bool, scancode: u8, extended: bool },
    /// Unicode character input (layout independent).
    Unicode { down: bool, ch: u16 },
}

pub struct RdpSession {
    pub events: mpsc::UnboundedReceiver<RdpEvent>,
    pub input: mpsc::UnboundedSender<RdpInput>,
    pub width: u16,
    pub height: u16,
}

fn packed_to_rgba(buffer: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buffer.len() * 4);
    for &px in buffer {
        out.push((px >> 16) as u8);
        out.push((px >> 8) as u8);
        out.push(px as u8);
        out.push(255);
    }
    out
}

fn send_fast_path(sender: &RdpInputSender, event: FastPathInputEvent) {
    let events: SmallVec<[FastPathInputEvent; 2]> = SmallVec::from_elem(event, 1);
    let _ = sender.try_send(RdpInputEvent::FastPath(events));
}

fn pointer_flags(buttons: u8, previous: u8) -> PointerFlags {
    let mut flags = PointerFlags::MOVE;
    if buttons & 1 != 0 {
        flags |= PointerFlags::LEFT_BUTTON;
    }
    if buttons & 2 != 0 {
        flags |= PointerFlags::RIGHT_BUTTON;
    }
    if buttons & 4 != 0 {
        flags |= PointerFlags::MIDDLE_BUTTON_OR_WHEEL;
    }
    // DOWN marks a button press transition; releases omit the cleared bit.
    if buttons & !previous != 0 {
        flags |= PointerFlags::DOWN;
    }
    flags
}

/// Build the IronRDP client configuration for `cfg`.
pub fn build_config(cfg: &RdpInprocConfig) -> Result<ironrdp_client::config::Config> {
    if cfg.host.trim().is_empty() {
        bail!("RDP host must not be empty");
    }
    if cfg.username.is_empty() {
        bail!("RDP username is required for in-process RDP");
    }
    if cfg.width == 0 || cfg.height == 0 {
        bail!("RDP desktop size must be non-zero");
    }
    let mut builder = ConfigBuilder::new()
        .with_destination(Destination::from_parts(cfg.host.clone(), cfg.port))
        .with_username(cfg.username.clone())
        .with_password(cfg.password.clone())
        .with_desktop_width(cfg.width)
        .with_desktop_height(cfg.height)
        .with_tls(true)
        .with_client_build(19041)
        .with_client_dir("C:\\")
        .with_client_name("rterm")
        .with_platform(ironrdp_pdu::rdp::capability_sets::MajorPlatformType::WINDOWS)
        .with_connection_timeout(cfg.timeout);
    if !cfg.domain.is_empty() {
        builder = builder.with_domain(cfg.domain.clone());
    }
    builder.build().context("building IronRDP configuration")
}

/// Start an in-process RDP session on a dedicated background thread with its
/// own Tokio runtime. The returned session immediately exposes event/input
/// channels; connection progress and failures are reported as [`RdpEvent`]s.
pub fn spawn(cfg: RdpInprocConfig) -> Result<RdpSession> {
    let width = cfg.width;
    let height = cfg.height;
    let config = build_config(&cfg)?;
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<RdpEvent>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<RdpInput>();

    std::thread::Builder::new()
        .name("rterm-rdp".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ev_tx.send(RdpEvent::Closed(format!("RDP runtime init failed: {e}")));
                    return;
                }
            };
            rt.block_on(async move {
                let (out_tx, mut out_rx) = output_channel(64);
                let client = RdpClient::new(config, out_tx);
                let input_sender = client.input_sender();
                // `run()` is `!Send` (it holds a `Cell`), so poll it on this
                // thread next to the channel pumps instead of spawning it.
                let run = client.run();
                tokio::pin!(run);
                let mut dims = (width, height);
                let mut last_buttons = 0u8;
                let mut run_done = false;
                loop {
                    tokio::select! {
                        () = &mut run => {
                            run_done = true;
                            let _ = ev_tx.send(RdpEvent::Closed("RDP session ended".into()));
                            break;
                        }
                        event = out_rx.recv() => {
                            let Some(event) = event else {
                                let _ = ev_tx.send(RdpEvent::Closed("RDP session ended".into()));
                                break;
                            };
                            match event {
                                RdpOutputEvent::Connected => {
                                    let _ = ev_tx.send(RdpEvent::Connected { width: dims.0, height: dims.1 });
                                }
                                RdpOutputEvent::DesktopSize(size) => {
                                    if (size.width, size.height) != dims {
                                        dims = (size.width, size.height);
                                        let _ = ev_tx.send(RdpEvent::Resize { width: dims.0, height: dims.1 });
                                    }
                                }
                                RdpOutputEvent::Image { buffer, width, height } => {
                                    let (w, h) = (width.get(), height.get());
                                    if (w, h) != dims {
                                        dims = (w, h);
                                        let _ = ev_tx.send(RdpEvent::Resize { width: w, height: h });
                                    }
                                    let rgba = packed_to_rgba(&buffer);
                                    if ev_tx.send(RdpEvent::Update { x: 0, y: 0, w, h, rgba }).is_err() {
                                        input_sender.request_close();
                                        break;
                                    }
                                }
                                RdpOutputEvent::DesktopUpdate(update) => {
                                    let region = update.region();
                                    let (w, h) = (update.width().get(), update.height().get());
                                    if (w, h) != dims {
                                        dims = (w, h);
                                        let _ = ev_tx.send(RdpEvent::Resize { width: w, height: h });
                                    }
                                    let rw = (region.right - region.left + 1) as u16;
                                    let rh = (region.bottom - region.top + 1) as u16;
                                    let rgba = packed_to_rgba(update.buffer());
                                    if ev_tx
                                        .send(RdpEvent::Update { x: region.left, y: region.top, w: rw, h: rh, rgba })
                                        .is_err()
                                    {
                                        input_sender.request_close();
                                        break;
                                    }
                                }
                                RdpOutputEvent::ConnectionFailure(err) => {
                                    let _ = ev_tx.send(RdpEvent::Closed(format!("RDP connection failed: {err:#}")));
                                    break;
                                }
                                RdpOutputEvent::Terminated(result) => {
                                    let msg = match result {
                                        Ok(reason) => format!("RDP session ended: {reason}"),
                                        Err(err) => format!("RDP session error: {err}"),
                                    };
                                    let _ = ev_tx.send(RdpEvent::Closed(msg));
                                    break;
                                }
                                _ => {}
                            }
                        }
                        input = in_rx.recv() => {
                            let Some(input) = input else {
                                input_sender.request_close();
                                break;
                            };
                            match input {
                                RdpInput::Pointer { x, y, buttons } => {
                                    let flags = pointer_flags(buttons, last_buttons);
                                    last_buttons = buttons;
                                    send_fast_path(&input_sender, FastPathInputEvent::MouseEvent(MousePdu {
                                        flags,
                                        number_of_wheel_rotation_units: 0,
                                        x_position: x,
                                        y_position: y,
                                    }));
                                }
                                RdpInput::Wheel { x, y, delta } => {
                                    send_fast_path(&input_sender, FastPathInputEvent::MouseEvent(MousePdu {
                                        flags: PointerFlags::VERTICAL_WHEEL,
                                        number_of_wheel_rotation_units: delta,
                                        x_position: x,
                                        y_position: y,
                                    }));
                                }
                                RdpInput::Key { down, scancode, extended } => {
                                    let mut flags = KeyboardFlags::empty();
                                    if !down {
                                        flags |= KeyboardFlags::RELEASE;
                                    }
                                    if extended {
                                        flags |= KeyboardFlags::EXTENDED;
                                    }
                                    send_fast_path(&input_sender, FastPathInputEvent::KeyboardEvent(flags, scancode));
                                }
                                RdpInput::Unicode { down, ch } => {
                                    let flags = if down { KeyboardFlags::empty() } else { KeyboardFlags::RELEASE };
                                    send_fast_path(&input_sender, FastPathInputEvent::UnicodeKeyboardEvent(flags, ch));
                                }
                            }
                        }
                    }
                }
                if !run_done {
                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut run).await;
                }
            });
        })
        .context("spawning RDP thread")?;

    Ok(RdpSession { events: ev_rx, input: in_tx, width, height })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn config_validation() {
        let err = build_config(&RdpInprocConfig::default()).unwrap_err();
        assert!(format!("{err:#}").contains("host"), "{err:#}");

        let mut cfg = RdpInprocConfig { host: "127.0.0.1".into(), ..Default::default() };
        let err = build_config(&cfg).unwrap_err();
        assert!(format!("{err:#}").contains("username"), "{err:#}");

        cfg.username = "alice".into();
        cfg.password = "pw".into();
        cfg.width = 1024;
        cfg.height = 768;
        let built = build_config(&cfg).unwrap();
        assert_eq!(built.destination().port(), 3389);
    }

    #[test]
    fn garbage_server_reports_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                use std::io::Write;
                let _ = s.write_all(b"HTTP/1.0 400 Bad Request\r\n\r\n");
                let _ = s.flush();
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let cfg = RdpInprocConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            username: "alice".into(),
            password: "pw".into(),
            width: 640,
            height: 480,
            timeout: Duration::from_secs(3),
            ..Default::default()
        };
        let mut sess = spawn(cfg).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut closed = None;
        while std::time::Instant::now() < deadline && closed.is_none() {
            match sess.events.try_recv() {
                Ok(RdpEvent::Closed(msg)) => closed = Some(msg),
                Ok(_) => {}
                Err(mpsc::error::TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(20)),
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        let msg = closed.expect("expected RDP Closed event");
        assert!(!msg.is_empty());
        let _ = server.join();
    }
}
