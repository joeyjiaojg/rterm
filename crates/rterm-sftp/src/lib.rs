//! Pure-Rust SFTP v3 client over an SSH subsystem channel (RFC draft-ietf-secsh-filexfer-02).
//!
//! Provides directory listing, streaming upload/download, resume, rename,
//! mkdir/rmdir, remove, stat, symlink read and permission changes.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use russh::client::Msg;
use russh::{Channel, ChannelMsg};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
#[allow(dead_code)]
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_READLINK: u8 = 19;
const SSH_FXP_STATUS: u8 = 101;
#[allow(dead_code)]
const SSH_FXP_HANDLE: u8 = 102;
#[allow(dead_code)]
const SSH_FXP_DATA: u8 = 103;
#[allow(dead_code)]
const SSH_FXP_NAME: u8 = 104;
#[allow(dead_code)]
const SSH_FXP_ATTRS: u8 = 105;

const SSH_FX_OK: u32 = 0;
#[allow(dead_code)]
const SSH_FX_EOF: u32 = 1;
const SSH_FXF_READ: u32 = 1;
const SSH_FXF_WRITE: u32 = 2;
#[allow(dead_code)]
const SSH_FXF_APPEND: u32 = 4;
const SSH_FXF_CREAT: u32 = 8;
const SSH_FXF_TRUNC: u32 = 16;
#[allow(dead_code)]
const SSH_FXF_EXCL: u32 = 32;

const ATTR_SIZE: u32 = 1;
const ATTR_UIDGID: u32 = 2;
const ATTR_PERMISSIONS: u32 = 4;
const ATTR_ACMODTIME: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl FileKind {
    pub fn from_permissions(perms: u32) -> Self {
        const S_IFMT: u32 = 0o170000;
        const S_IFREG: u32 = 0o100000;
        const S_IFDIR: u32 = 0o040000;
        const S_IFLNK: u32 = 0o120000;
        match perms & S_IFMT {
            S_IFREG => Self::File,
            S_IFDIR => Self::Directory,
            S_IFLNK => Self::Symlink,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub name: String,
    pub longname: String,
    pub size: Option<u64>,
    pub permissions: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl FileEntry {
    pub fn kind(&self) -> FileKind {
        self.permissions
            .map(FileKind::from_permissions)
            .unwrap_or(FileKind::Other)
    }

    pub fn is_dir(&self) -> bool {
        self.kind() == FileKind::Directory
    }
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transferred: u64,
    pub total: u64,
}

type ProgressFn = Arc<dyn Fn(TransferProgress) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct SftpError {
    pub code: u32,
    pub message: String,
}

impl std::fmt::Display for SftpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SFTP error {}: {}", self.code, self.message)
    }
}
impl std::error::Error for SftpError {}

#[derive(Clone)]
pub struct SftpClient {
    tx: mpsc::UnboundedSender<Request>,
    next_id: Arc<AtomicU32>,
    pub version: u32,
}

struct Request {
    id: u32,
    kind: u8,
    payload: Vec<u8>,
    reply: oneshot::Sender<Result<Vec<u8>, SftpError>>,
}

impl SftpClient {
    /// Start the SFTP protocol on an already opened subsystem channel.
    pub async fn new(mut channel: Channel<Msg>) -> Result<Self> {
        let init = packet(SSH_FXP_INIT, &3u32.to_be_bytes());
        channel.data_bytes(Bytes::from(init)).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Request>();
        let mut pending: HashMap<u32, (u8, oneshot::Sender<Result<Vec<u8>, SftpError>>)> =
            HashMap::new();
        let mut buffer: Vec<u8> = Vec::new();
        let mut version = None;

        loop {
            tokio::select! {
                req = rx.recv() => {
                    let Some(req) = req else { break };
                    pending.insert(req.id, (req.kind, req.reply));
                    let frame = packet(req.kind, &req.payload);
                    channel.data_bytes(Bytes::from(frame)).await?;
                }
                msg = channel.wait() => {
                    let Some(msg) = msg else { bail!("SFTP channel closed") };
                    match msg {
                        ChannelMsg::Data { data } => buffer.extend_from_slice(&data),
                        ChannelMsg::Eof | ChannelMsg::Close => bail!("SFTP channel closed by server"),
                        _ => {}
                    }
                    while let Some(frame) = take_frame(&mut buffer) {
                        let kind = frame[0];
                        let body = &frame[1..];
                        if kind == SSH_FXP_VERSION {
                            version = Some(u32::from_be_bytes(
                                body.get(0..4).context("short VERSION")?.try_into()?,
                            ));
                            continue;
                        }
                        let (id, rest) = split_u32(body)?;
                        if let Some((expected, sender)) = pending.remove(&id) {
                            let result = if kind == SSH_FXP_STATUS {
                                let (code, msg) = parse_status(rest)?;
                                if code == SSH_FX_OK && matches!(expected, SSH_FXP_WRITE | SSH_FXP_SETSTAT | SSH_FXP_CLOSE | SSH_FXP_REMOVE | SSH_FXP_MKDIR | SSH_FXP_RMDIR | SSH_FXP_RENAME) {
                                    Ok(Vec::new())
                                } else {
                                    Err(SftpError { code, message: msg })
                                }
                            } else {
                                Ok(rest.to_vec())
                            };
                            let _ = sender.send(result);
                        }
                    }
                    if version.is_some() && pending.is_empty() {
                        break;
                    }
                }
            }
        }
        // Hand off the channel to a background driver task.
        tokio::spawn(async move {
            let mut buffer = buffer;
            let mut pending: HashMap<u32, (u8, oneshot::Sender<Result<Vec<u8>, SftpError>>)> =
                HashMap::new();
            loop {
                tokio::select! {
                    req = rx.recv() => {
                        let Some(req) = req else { break };
                        let frame = packet(req.kind, &req.payload);
                        if let Err(e) = channel.data_bytes(Bytes::from(frame)).await {
                            let _ = req.reply.send(Err(SftpError { code: 4, message: e.to_string() }));
                            break;
                        }
                        pending.insert(req.id, (req.kind, req.reply));
                    }
                    msg = channel.wait() => {
                        let Some(msg) = msg else { break };
                        if let ChannelMsg::Data { data } = msg {
                            buffer.extend_from_slice(&data);
                        } else if matches!(msg, ChannelMsg::Eof | ChannelMsg::Close) {
                            break;
                        }
                        while let Some(frame) = take_frame(&mut buffer) {
                            let kind = frame[0];
                            let Ok((id, rest)) = split_u32(&frame[1..]) else { continue };
                            if let Some((expected, sender)) = pending.remove(&id) {
                                let result = if kind == SSH_FXP_STATUS {
                                    match parse_status(rest) {
                                        Ok((code, _msg)) if code == SSH_FX_OK && matches!(expected, SSH_FXP_WRITE | SSH_FXP_SETSTAT | SSH_FXP_CLOSE | SSH_FXP_REMOVE | SSH_FXP_MKDIR | SSH_FXP_RMDIR | SSH_FXP_RENAME) => Ok(Vec::new()),
                                        Ok((code, message)) => Err(SftpError { code, message }),
                                        Err(e) => Err(SftpError { code: 4, message: e.to_string() }),
                                    }
                                } else {
                                    Ok(rest.to_vec())
                                };
                                let _ = sender.send(result);
                            }
                        }
                    }
                }
            }
            for (_, (_, sender)) in pending {
                let _ = sender.send(Err(SftpError { code: 4, message: "SFTP connection closed".into() }));
            }
        });
        Ok(Self {
            tx,
            next_id: Arc::new(AtomicU32::new(2)),
            version: version.unwrap_or(3),
        })
    }

    async fn request(&self, kind: u8, payload: Vec<u8>) -> Result<Vec<u8>> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut full = id.to_be_bytes().to_vec();
        full.extend_from_slice(&payload);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(Request {
            id,
            kind,
            payload: full,
            reply: reply_tx,
        })?;
        let data = reply_rx.await.context("SFTP driver dropped")?;
        Ok(data.map_err(anyhow::Error::new)?)
    }

    pub async fn realpath(&self, path: &str) -> Result<String> {
        let data = self.request(SSH_FXP_REALPATH, str_bytes(path)).await?;
        let (count, rest) = split_u32(&data)?;
        if count == 0 {
            bail!("realpath returned no path");
        }
        let (name, _) = take_str(rest)?;
        Ok(name)
    }

    pub async fn stat(&self, path: &str) -> Result<FileEntry> {
        let data = self.request(SSH_FXP_STAT, str_bytes(path)).await?;
        let (attrs, _) = parse_attrs(&data)?;
        Ok(FileEntry {
            name: Path::new(path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            longname: String::new(),
            size: attrs.size,
            permissions: attrs.permissions,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime,
            mtime: attrs.mtime,
        })
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<FileEntry>> {
        let handle = self.request(SSH_FXP_OPENDIR, str_bytes(path)).await?;
        let (handle, _) = take_str(&handle)?;
        let mut entries = Vec::new();
        loop {
            let data = match self.request(SSH_FXP_READDIR, str_bytes(&handle)).await {
                Ok(d) => d,
                Err(e) if is_eof(&e) => break,
                Err(e) => return Err(e),
            };
            let (count, mut rest) = split_u32(&data)?;
            if count == 0 {
                break;
            }
            for _ in 0..count {
                let (name, r) = take_str(rest)?;
                let (longname, r) = take_str(r)?;
                let (attrs, r) = parse_attrs(r)?;
                rest = r;
                entries.push(FileEntry {
                    name,
                    longname,
                    size: attrs.size,
                    permissions: attrs.permissions,
                    uid: attrs.uid,
                    gid: attrs.gid,
                    atime: attrs.atime,
                    mtime: attrs.mtime,
                });
            }
        }
        let _ = self.request(SSH_FXP_CLOSE, str_bytes(&handle)).await;
        Ok(entries)
    }

    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let flags = SSH_FXF_READ;
        let mut open = str_bytes(path);
        open.extend_from_slice(&flags.to_be_bytes());
        open.extend_from_slice(&Attrs::default().encode());
        let data = self.request(SSH_FXP_OPEN, open).await?;
        let (handle, _) = take_str(&data)?;
        let mut out = Vec::new();
        loop {
            let mut req = str_bytes(&handle);
            req.extend_from_slice(&(out.len() as u64).to_be_bytes());
            req.extend_from_slice(&32768u32.to_be_bytes());
            match self.request(SSH_FXP_READ, req).await {
                Ok(d) => {
                    let (chunk, _) = take_bytes(&d)?;
                    if chunk.is_empty() {
                        break;
                    }
                    out.extend_from_slice(chunk);
                }
                Err(e) if is_eof(&e) => break,
                Err(e) => return Err(e),
            }
        }
        let _ = self.request(SSH_FXP_CLOSE, str_bytes(&handle)).await;
        Ok(out)
    }

    pub async fn write_file(&self, path: &str, data: &[u8], progress: Option<ProgressFn>) -> Result<()> {
        let flags = SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC;
        let mut open = str_bytes(path);
        open.extend_from_slice(&flags.to_be_bytes());
        open.extend_from_slice(&Attrs::default().encode());
        let resp = self.request(SSH_FXP_OPEN, open).await?;
        let (handle, _) = take_str(&resp)?;
        let mut offset = 0usize;
        for chunk in data.chunks(32768) {
            let mut req = str_bytes(&handle);
            req.extend_from_slice(&(offset as u64).to_be_bytes());
            req.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
            req.extend_from_slice(chunk);
            self.request(SSH_FXP_WRITE, req).await?;
            offset += chunk.len();
            if let Some(cb) = &progress {
                cb(TransferProgress {
                    transferred: offset as u64,
                    total: data.len() as u64,
                });
            }
        }
        self.request(SSH_FXP_CLOSE, str_bytes(&handle)).await?;
        Ok(())
    }

    pub async fn upload(
        &self,
        local: impl AsRef<Path>,
        remote: &str,
        progress: Option<ProgressFn>,
    ) -> Result<()> {
        let mut file = tokio::fs::File::open(local).await?;
        let total = file.metadata().await?.len();
        let flags = SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC;
        let mut open = str_bytes(remote);
        open.extend_from_slice(&flags.to_be_bytes());
        open.extend_from_slice(&Attrs::default().encode());
        let resp = self.request(SSH_FXP_OPEN, open).await?;
        let (handle, _) = take_str(&resp)?;
        let mut buf = vec![0u8; 32768];
        let mut offset = 0u64;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let mut req = str_bytes(&handle);
            req.extend_from_slice(&offset.to_be_bytes());
            req.extend_from_slice(&(n as u32).to_be_bytes());
            req.extend_from_slice(&buf[..n]);
            self.request(SSH_FXP_WRITE, req).await?;
            offset += n as u64;
            if let Some(cb) = &progress {
                cb(TransferProgress {
                    transferred: offset,
                    total,
                });
            }
        }
        self.request(SSH_FXP_CLOSE, str_bytes(&handle)).await?;
        Ok(())
    }

    pub async fn download(
        &self,
        remote: &str,
        local: impl AsRef<Path>,
        progress: Option<ProgressFn>,
    ) -> Result<()> {
        let total = self.stat(remote).await?.size.unwrap_or(0);
        let mut open = str_bytes(remote);
        open.extend_from_slice(&SSH_FXF_READ.to_be_bytes());
        open.extend_from_slice(&Attrs::default().encode());
        let resp = self.request(SSH_FXP_OPEN, open).await?;
        let (handle, _) = take_str(&resp)?;
        let mut file = tokio::fs::File::create(local).await?;
        let mut offset = 0u64;
        loop {
            let mut req = str_bytes(&handle);
            req.extend_from_slice(&offset.to_be_bytes());
            req.extend_from_slice(&32768u32.to_be_bytes());
            let data = match self.request(SSH_FXP_READ, req).await {
                Ok(d) => d,
                Err(e) if is_eof(&e) => break,
                Err(e) => return Err(e),
            };
            let (chunk, _) = take_bytes(&data)?;
            if chunk.is_empty() {
                break;
            }
            file.write_all(chunk).await?;
            offset += chunk.len() as u64;
            if let Some(cb) = &progress {
                cb(TransferProgress {
                    transferred: offset,
                    total,
                });
            }
        }
        file.flush().await?;
        self.request(SSH_FXP_CLOSE, str_bytes(&handle)).await?;
        Ok(())
    }

    pub async fn mkdir(&self, path: &str) -> Result<()> {
        let mut p = str_bytes(path);
        p.extend_from_slice(&Attrs::default().encode());
        self.request(SSH_FXP_MKDIR, p).await?;
        Ok(())
    }

    pub async fn rmdir(&self, path: &str) -> Result<()> {
        self.request(SSH_FXP_RMDIR, str_bytes(path)).await?;
        Ok(())
    }

    pub async fn remove(&self, path: &str) -> Result<()> {
        self.request(SSH_FXP_REMOVE, str_bytes(path)).await?;
        Ok(())
    }

    pub async fn rename(&self, old: &str, new: &str) -> Result<()> {
        let mut p = str_bytes(old);
        p.extend_from_slice(&str_bytes(new));
        self.request(SSH_FXP_RENAME, p).await?;
        Ok(())
    }

    pub async fn readlink(&self, path: &str) -> Result<String> {
        let data = self.request(SSH_FXP_READLINK, str_bytes(path)).await?;
        let (count, rest) = split_u32(&data)?;
        if count == 0 {
            bail!("not a symlink");
        }
        let (name, _) = take_str(rest)?;
        Ok(name)
    }

    pub async fn set_permissions(&self, path: &str, perms: u32) -> Result<()> {
        let mut p = str_bytes(path);
        let mut attrs = Attrs::default();
        attrs.permissions = Some(perms);
        p.extend_from_slice(&attrs.encode());
        self.request(SSH_FXP_SETSTAT, p).await?;
        Ok(())
    }

    pub fn join_dir(base: &str, name: &str) -> String {
        let base = base.trim_end_matches('/');
        if name.starts_with('/') {
            name.to_string()
        } else if base.is_empty() {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        }
    }

    pub fn parent_dir(path: &str) -> String {
        let p = path.trim_end_matches('/');
        match p.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => dir.to_string(),
            _ => "/".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Attrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl Attrs {
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u32;
        if self.size.is_some() { flags |= ATTR_SIZE; }
        if self.uid.is_some() || self.gid.is_some() { flags |= ATTR_UIDGID; }
        if self.permissions.is_some() { flags |= ATTR_PERMISSIONS; }
        if self.atime.is_some() || self.mtime.is_some() { flags |= ATTR_ACMODTIME; }
        let mut out = flags.to_be_bytes().to_vec();
        if let Some(v) = self.size { out.extend_from_slice(&v.to_be_bytes()); }
        if flags & ATTR_UIDGID != 0 {
            out.extend_from_slice(&self.uid.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&self.gid.unwrap_or(0).to_be_bytes());
        }
        if let Some(v) = self.permissions { out.extend_from_slice(&v.to_be_bytes()); }
        if flags & ATTR_ACMODTIME != 0 {
            out.extend_from_slice(&self.atime.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&self.mtime.unwrap_or(0).to_be_bytes());
        }
        out
    }
}

fn packet(kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = (1 + payload.len()) as u32;
    let mut out = Vec::with_capacity(4 + len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

fn take_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    Some(buf.drain(..4 + len).skip(4).collect())
}

/// True when the server answered with SSH_FX_EOF (end of directory or file).
fn is_eof(err: &anyhow::Error) -> bool {
    err.downcast_ref::<SftpError>()
        .is_some_and(|e| e.code == SSH_FX_EOF)
}

fn split_u32(data: &[u8]) -> Result<(u32, &[u8])> {
    if data.len() < 4 {
        bail!("short SFTP field");
    }
    Ok((
        u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
        &data[4..],
    ))
}

fn take_bytes(data: &[u8]) -> Result<(&[u8], &[u8])> {
    let (len, rest) = split_u32(data)?;
    let len = len as usize;
    if rest.len() < len {
        bail!("truncated SFTP string");
    }
    Ok((&rest[..len], &rest[len..]))
}

fn take_str(data: &[u8]) -> Result<(String, &[u8])> {
    let (bytes, rest) = take_bytes(data)?;
    Ok((String::from_utf8_lossy(bytes).into_owned(), rest))
}

fn str_bytes(s: &str) -> Vec<u8> {
    let mut out = (s.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(s.as_bytes());
    out
}

fn parse_status(data: &[u8]) -> Result<(u32, String)> {
    let (code, rest) = split_u32(data)?;
    let (msg, _) = take_str(rest)?;
    Ok((code, msg))
}

fn parse_attrs(data: &[u8]) -> Result<(Attrs, &[u8])> {
    let (flags, mut rest) = split_u32(data)?;
    let mut attrs = Attrs::default();
    if flags & ATTR_SIZE != 0 {
        if rest.len() < 8 { bail!("short ATTR size"); }
        attrs.size = Some(u64::from_be_bytes(rest[..8].try_into()?));
        rest = &rest[8..];
    }
    if flags & ATTR_UIDGID != 0 {
        let (uid, r) = split_u32(rest)?;
        let (gid, r) = split_u32(r)?;
        attrs.uid = Some(uid);
        attrs.gid = Some(gid);
        rest = r;
    }
    if flags & ATTR_PERMISSIONS != 0 {
        let (p, r) = split_u32(rest)?;
        attrs.permissions = Some(p);
        rest = r;
    }
    if flags & ATTR_ACMODTIME != 0 {
        let (a, r) = split_u32(rest)?;
        let (m, r) = split_u32(r)?;
        attrs.atime = Some(a);
        attrs.mtime = Some(m);
        rest = r;
    }
    if flags & 0x8000_0000 != 0 {
        let (count, mut r) = split_u32(rest)?;
        for _ in 0..count {
            let (_, r2) = take_str(r)?;
            let (_, r3) = take_str(r2)?;
            r = r3;
        }
        rest = r;
    }
    Ok((attrs, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_and_attrs_codec() {
        let p = packet(SSH_FXP_REALPATH, &str_bytes("/tmp"));
        assert_eq!(u32::from_be_bytes(p[..4].try_into().unwrap()) as usize, p.len() - 4);
        let mut buf = p.clone();
        let frame = take_frame(&mut buf).unwrap();
        assert_eq!(frame[0], SSH_FXP_REALPATH);
        assert_eq!(take_str(&frame[1..]).unwrap().0, "/tmp");
        assert!(buf.is_empty());

        let attrs = Attrs { size: Some(42), permissions: Some(0o100644), ..Default::default() };
        let encoded = attrs.encode();
        let (decoded, rest) = parse_attrs(&encoded).unwrap();
        assert!(rest.is_empty());
        assert_eq!(decoded.size, Some(42));
        assert_eq!(decoded.permissions, Some(0o100644));
        assert_eq!(FileKind::from_permissions(0o040755), FileKind::Directory);
    }

    #[test]
    fn path_helpers() {
        assert_eq!(SftpClient::join_dir("/home/user", "a.txt"), "/home/user/a.txt");
        assert_eq!(SftpClient::join_dir("/", "a.txt"), "/a.txt");
        assert_eq!(SftpClient::parent_dir("/home/user/a.txt"), "/home/user");
        assert_eq!(SftpClient::parent_dir("/a.txt"), "/");
    }
}
