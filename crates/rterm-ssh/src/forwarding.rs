//! Unlimited SSH tunnels: local (`-L`), remote (`-R`), dynamic SOCKS5 (`-D`).

use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::connection::SshConnection;
use crate::handler::RemoteRoute;

pub struct TunnelHandle {
    task: Option<JoinHandle<()>>,
    cancel: Option<(Arc<SshConnection>, String, u32)>,
}

impl TunnelHandle {
    pub fn abort(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Some((conn, address, port)) = self.cancel.take() {
            let conn = conn.clone();
            tokio::spawn(async move {
                let _ = conn
                    .handle
                    .cancel_tcpip_forward(address.clone(), port)
                    .await;
                conn.state.remove_route(&address, port);
            });
        }
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

/// `-L [listen_host:]listen_port target_host:target_port`
pub async fn start_local(
    conn: Arc<SshConnection>,
    listen: SocketAddr,
    target_host: String,
    target_port: u16,
) -> Result<TunnelHandle> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding local forward {}", listen))?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, peer)) = listener.accept().await else {
                break;
            };
            let conn = conn.clone();
            let target_host = target_host.clone();
            tokio::spawn(async move {
                let channel = match conn
                    .handle
                    .channel_open_direct_tcpip(
                        target_host.clone(),
                        target_port as u32,
                        peer.ip().to_string(),
                        peer.port() as u32,
                    )
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!("direct-tcpip open to {target_host}:{target_port} failed: {e}");
                        let _ = client.shutdown().await;
                        return;
                    }
                };
                let mut ssh = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut ssh).await;
                let _ = ssh.shutdown().await;
            });
        }
    });
    Ok(TunnelHandle {
        task: Some(task),
        cancel: None,
    })
}

/// `-R [listen_host:]listen_port target_host:target_port`
pub async fn start_remote(
    conn: Arc<SshConnection>,
    listen_host: &str,
    listen_port: u16,
    target_host: &str,
    target_port: u16,
) -> Result<TunnelHandle> {
    let bound_port = conn
        .handle
        .tcpip_forward(listen_host, listen_port as u32)
        .await
        .context("server refused remote port forward")?;
    let actual_port = if listen_port == 0 {
        bound_port
    } else {
        listen_port as u32
    };
    conn.state.add_route(RemoteRoute {
        connected_address: listen_host.to_string(),
        connected_port: actual_port,
        target_host: target_host.to_string(),
        target_port: target_port as u32,
    });
    Ok(TunnelHandle {
        task: None,
        cancel: Some((conn, listen_host.to_string(), actual_port)),
    })
}

/// `-D [listen_host:]listen_port` — SOCKS5 dynamic forwarding over SSH.
pub async fn start_socks5(conn: Arc<SshConnection>, listen: SocketAddr) -> Result<TunnelHandle> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding SOCKS5 forward {}", listen))?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let conn = conn.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_socks5(&conn, &mut client).await {
                    tracing::debug!("SOCKS5 client error: {e:#}");
                }
            });
        }
    });
    Ok(TunnelHandle {
        task: Some(task),
        cancel: None,
    })
}

async fn handle_socks5(conn: &Arc<SshConnection>, client: &mut tokio::net::TcpStream) -> Result<()> {
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 5 {
        bail!("unsupported SOCKS version {}", header[0]);
    }
    let mut methods = vec![0u8; header[1] as usize];
    client.read_exact(&mut methods).await?;
    // No-auth (0x00) or username/password (0x02) accepted; we respond no-auth.
    client.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("only SOCKS5 CONNECT is supported");
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut bytes = vec![0u8; len[0] as usize];
            client.read_exact(&mut bytes).await?;
            String::from_utf8(bytes)?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            let segs: Vec<String> = ip.chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect();
            format!("[{}]", segs.join(":"))
        }
        _ => bail!("invalid SOCKS5 address type {}", req[3]),
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let channel = conn
        .handle
        .channel_open_direct_tcpip(host.clone(), port as u32, "127.0.0.1", 0)
        .await;
    let Ok(channel) = channel else {
        client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("SSH direct-tcpip to {host}:{port} failed");
    };
    client
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await?;
    let mut ssh = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(client, &mut ssh).await;
    let _ = ssh.shutdown().await;
    Ok(())
}

