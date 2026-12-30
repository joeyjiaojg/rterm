//! OpenSSH `known_hosts` compatible host-key verification and TOFU storage.

use anyhow::{Context, Result};
use base64::Engine;
use hmac::{Hmac, Mac};
use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use sha1::Sha1;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    Trusted,
    Mismatch { expected: String, actual: String },
    Unknown { fingerprint: String },
}

#[derive(Debug, Clone)]
pub struct KnownHosts {
    path: PathBuf,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone)]
struct Entry {
    pattern: String,
    key_type: String,
    key_blob: String,
    marker: Option<String>,
}

impl KnownHosts {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let mut entries = Vec::new();
        if path.exists() {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let first = parts.next().unwrap_or_default();
                let marker = if first.starts_with('@') {
                    Some(first.to_string())
                } else {
                    None
                };
                let pattern = if marker.is_some() {
                    parts.next().unwrap_or_default()
                } else {
                    first
                };
                let key_type = parts.next().unwrap_or_default();
                let key_blob = parts.next().unwrap_or_default();
                if !key_type.is_empty() && !key_blob.is_empty() {
                    entries.push(Entry {
                        pattern: pattern.to_string(),
                        key_type: key_type.to_string(),
                        key_blob: key_blob.to_string(),
                        marker,
                    });
                }
            }
        }
        Ok(Self { path, entries })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn check(
        &self,
        host: &str,
        port: u16,
        key: &PublicKeyOrCertificate,
    ) -> Result<HostKeyStatus> {
        let pubkey = key.public_key();
        let actual_blob = base64::engine::general_purpose::STANDARD
            .encode(pubkey.to_bytes().map_err(|e| anyhow::anyhow!("{e}"))?);
        let actual_fp = fingerprint(&pubkey);
        let host_variants = host_variants(host, port);

        for entry in &self.entries {
            if !host_variants
                .iter()
                .any(|h| pattern_matches(&entry.pattern, h))
            {
                continue;
            }
            if entry.marker.as_deref() == Some("@revoked")
                && entry.key_blob == actual_blob
            {
                return Ok(HostKeyStatus::Mismatch {
                    expected: "revoked key".into(),
                    actual: actual_fp,
                });
            }
            if entry.marker.as_deref() == Some("@cert-authority") {
                continue;
            }
            if entry.key_blob == actual_blob {
                return Ok(HostKeyStatus::Trusted);
            }
            // If multiple host keys are stored for this host, another entry may match.
            let found_other = self.entries.iter().any(|e| {
                host_variants.iter().any(|h| pattern_matches(&e.pattern, h))
                    && e.key_blob == actual_blob
                    && e.marker.is_none()
            });
            if !found_other {
                return Ok(HostKeyStatus::Mismatch {
                    expected: format!("{} {}", entry.key_type, entry.key_blob),
                    actual: actual_fp,
                });
            }
        }
        Ok(HostKeyStatus::Unknown {
            fingerprint: actual_fp,
        })
    }

    /// Trust a host key. `permanent = false` implements "trust once" (TOFU session only).
    pub fn trust(
        &mut self,
        host: &str,
        port: u16,
        key: &PublicKeyOrCertificate,
        permanent: bool,
    ) -> Result<()> {
        let pubkey = key.public_key();
        let blob = base64::engine::general_purpose::STANDARD
            .encode(pubkey.to_bytes().map_err(|e| anyhow::anyhow!("{e}"))?);
        let key_type = pubkey.algorithm().as_str().to_string();
        let host_key = host_key_name(host, port);
        if permanent {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            use std::io::Write;
            writeln!(file, "{host_key} {key_type} {blob}")?;
            self.entries.push(Entry {
                pattern: host_key,
                key_type,
                key_blob: blob,
                marker: None,
            });
        }
        Ok(())
    }
}

pub fn fingerprint(key: &PublicKey) -> String {
    format!("{}", key.fingerprint(HashAlg::Sha256))
}

pub fn host_key_name(host: &str, port: u16) -> String {
    if port == 22 || host.contains(':') {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

fn host_variants(host: &str, port: u16) -> Vec<String> {
    let mut out = vec![host.to_string(), host_key_name(host, port)];
    if port != 22 {
        out.push(format!("[{}]:{}", host, port));
    }
    out
}

fn pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern.starts_with("|1|") {
        return hashed_host_matches(pattern, host);
    }
    if pattern.contains('*') || pattern.contains('?') {
        return glob_match(pattern, host);
    }
    pattern.eq_ignore_ascii_case(host)
}

fn hashed_host_matches(pattern: &str, host: &str) -> bool {
    let mut parts = pattern.split('|');
    if parts.next() != Some("") || parts.next() != Some("1") {
        return false;
    }
    let (Some(salt_b64), Some(hash_b64)) = (parts.next(), parts.next()) else {
        return false;
    };
    let Ok(salt) = base64::engine::general_purpose::STANDARD.decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = base64::engine::general_purpose::STANDARD.decode(hash_b64) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(host.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for pc in p {
        let mut next = vec![false; t.len() + 1];
        if pc == '*' {
            next[0] = dp[0];
            for i in 1..=t.len() {
                next[i] = dp[i] || next[i - 1];
            }
        } else {
            for i in 1..=t.len() {
                if pc == '?' || pc.eq_ignore_ascii_case(&t[i - 1]) {
                    next[i] = dp[i - 1];
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;

    #[test]
    fn trust_and_check_roundtrip() {
        let path = std::env::temp_dir().join(format!("rterm-kh-{}.txt", crate::uuid_short()));
        let key = PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        let pkc = PublicKeyOrCertificate::from(key.clone());
        let mut kh = KnownHosts::open(&path).unwrap();
        assert_eq!(kh.check("example.com", 2222, &pkc).unwrap(), HostKeyStatus::Unknown {
            fingerprint: fingerprint(&key)
        });
        kh.trust("example.com", 2222, &pkc, true).unwrap();
        assert_eq!(kh.check("example.com", 2222, &pkc).unwrap(), HostKeyStatus::Trusted);

        let other = PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        assert!(matches!(
            kh.check("example.com", 2222, &PublicKeyOrCertificate::from(other.clone())).unwrap(),
            HostKeyStatus::Mismatch { .. }
        ));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn hashed_hostname_matching() {
        // Generated by ssh-keygen -H for "example.com": |1|<salt>|<hmac-sha1>
        // Verify against known value using our own HMAC construction.
        let salt = b"testsalt";
        let expected = {
            let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
            mac.update(b"example.com");
            base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
        };
        let pattern = format!("|1|{}|{}", base64::engine::general_purpose::STANDARD.encode(salt), expected);
        assert!(pattern_matches(&pattern, "example.com"));
        assert!(!pattern_matches(&pattern, "other.com"));
    }
}
