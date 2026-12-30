//! Encrypted credential vault (Argon2id + AES-256-GCM), replacing MobaXterm's
//! master-password protected credential store without any entry-count limits.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use argon2::Argon2;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"RTERMVLT";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default)]
    pub passwords: BTreeMap<String, String>,
    #[serde(default)]
    pub passphrases: BTreeMap<String, String>,
    #[serde(default)]
    pub notes: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct Vault {
    path: PathBuf,
    master_password: String,
    data: VaultData,
}

impl Vault {
    pub fn open(path: impl Into<PathBuf>, master_password: &str) -> Result<Self> {
        let path = path.into();
        let data = if path.exists() {
            let bytes = std::fs::read(&path)?;
            Self::decrypt(&bytes, master_password)?
        } else {
            VaultData::default()
        };
        Ok(Self {
            path,
            master_password: master_password.to_string(),
            data,
        })
    }

    pub fn create(path: impl Into<PathBuf>, master_password: &str) -> Result<Self> {
        let v = Self::open(path, master_password)?;
        v.save()?;
        Ok(v)
    }

    pub fn data(&self) -> &VaultData {
        &self.data
    }

    pub fn set_password(&mut self, session_id: &str, password: impl Into<String>) -> Result<()> {
        self.data.passwords.insert(session_id.to_string(), password.into());
        self.save()
    }

    pub fn password(&self, session_id: &str) -> Option<&str> {
        self.data.passwords.get(session_id).map(String::as_str)
    }

    pub fn set_passphrase(&mut self, key_path: &str, passphrase: impl Into<String>) -> Result<()> {
        self.data.passphrases.insert(key_path.to_string(), passphrase.into());
        self.save()
    }

    pub fn passphrase(&self, key_path: &str) -> Option<&str> {
        self.data.passphrases.get(key_path).map(String::as_str)
    }

    pub fn remove(&mut self, session_id: &str) -> Result<()> {
        self.data.passwords.remove(session_id);
        self.save()
    }

    pub fn save(&self) -> Result<()> {
        let bytes = self.encrypt()?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, bytes)?;
        Ok(())
    }

    fn encrypt(&self) -> Result<Vec<u8>> {
        let salt = random_salt();
        let key = derive_key(&self.master_password, &salt);
        let plaintext = serde_json::to_vec(&self.data)?;
        let nonce = random_nonce();
        let cipher = Aes256Gcm::new_from_slice(&key)?;
        let ciphertext = cipher
            .encrypt(&Nonce::try_from(nonce.as_slice()).map_err(|_| anyhow::anyhow!("invalid nonce"))?, plaintext.as_slice())
            .map_err(|_| anyhow::anyhow!("vault encryption failed"))?;
        let mut out = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt(bytes: &[u8], master_password: &str) -> Result<VaultData> {
        let minimum = MAGIC.len() + SALT_LEN + NONCE_LEN;
        if bytes.len() < minimum || &bytes[..MAGIC.len()] != MAGIC {
            bail!("not a valid rterm vault file");
        }
        let salt = &bytes[MAGIC.len()..MAGIC.len() + SALT_LEN];
        let nonce = &bytes[MAGIC.len() + SALT_LEN..minimum];
        let ciphertext = &bytes[minimum..];
        let key = derive_key(master_password, salt);
        let cipher = Aes256Gcm::new_from_slice(&key)?;
        let plaintext = cipher
            .decrypt(&Nonce::try_from(nonce).map_err(|_| anyhow::anyhow!("invalid nonce"))?, ciphertext)
            .map_err(|_| anyhow::anyhow!("wrong master password or corrupted vault"))?;
        let data: VaultData = serde_json::from_slice(&plaintext)
            .context("decoding vault contents")?;
        Ok(data)
    }
}

fn random_salt() -> [u8; SALT_LEN] {
    let mut s = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut s);
    s
}

fn random_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut n);
    n
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .expect("Argon2id parameters are valid");
    key
}

/// Export/import selected credentials for migration (base64 JSON, encrypted with
/// the same vault format).
pub fn export_vault(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_and_wrong_password() {
        let path = std::env::temp_dir().join(format!("rterm-vault-{}.enc", crate::uuid_short()));
        let mut vault = Vault::create(&path, "correct horse battery staple").unwrap();
        vault.set_password("s1", "s3cr3t").unwrap();
        vault.set_passphrase("id_ed25519", "phrase").unwrap();
        drop(vault);

        let opened = Vault::open(&path, "correct horse battery staple").unwrap();
        assert_eq!(opened.password("s1"), Some("s3cr3t"));
        assert_eq!(opened.passphrase("id_ed25519"), Some("phrase"));
        assert!(Vault::open(&path, "wrong password").is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
