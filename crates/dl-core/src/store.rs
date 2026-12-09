use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::model::{AppState, AuditKind};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Integrity verification failed")]
    IntegrityFailed,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignedEnvelope {
    payload_json: String,
    hmac_hex: String,
}

pub struct StateStore {
    dir: PathBuf,
    key: [u8; 32],
}

impl StateStore {
    pub fn new(dir: impl AsRef<Path>, machine_salt: &str) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        reject_if_symlink(&dir)?;
        fs::create_dir_all(&dir)?;
        reject_if_symlink(&dir)?;

        let secret_path = dir.join(".dl_secret");
        reject_if_symlink(&secret_path)?;
        let secret_bytes = if secret_path.exists() {
            fs::read(&secret_path)?
        } else {
            let generated = format!(
                "{}:{}:{}",
                uuid::Uuid::new_v4(),
                uuid::Uuid::new_v4(),
                machine_salt
            );
            fs::write(&secret_path, generated.as_bytes())?;
            generated.into_bytes()
        };

        let mut hasher = Sha256::new();
        hasher.update(b"DopamineLevel::StateHMAC::v1::");
        hasher.update(&secret_bytes);
        hasher.update(machine_salt.as_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);

        Ok(Self { dir, key })
    }

    pub fn primary_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn shadow_path(&self) -> PathBuf {
        self.dir.join("state.shadow.json")
    }

    fn compute_hmac(&self, payload: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key size");
        mac.update(payload.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn verify_and_decode(&self, raw: &str) -> Result<AppState, StoreError> {
        let env: SignedEnvelope = serde_json::from_str(raw)?;
        let expected = self.compute_hmac(&env.payload_json);
        if !constant_time_eq(expected.as_bytes(), env.hmac_hex.as_bytes()) {
            return Err(StoreError::IntegrityFailed);
        }
        let state: AppState = serde_json::from_str(&env.payload_json)?;
        Ok(state)
    }

    /// Load state with tamper detection and automatic shadow recovery.
    /// Returns `(AppState, tampered_primary: bool)`.
    pub fn load(&self, now_utc: i64) -> Result<(AppState, bool), StoreError> {
        let primary = self.primary_path();
        let shadow = self.shadow_path();
        reject_if_symlink(&primary)?;
        reject_if_symlink(&shadow)?;

        if primary.exists() {
            match fs::read_to_string(&primary).and_then(|s| {
                self.verify_and_decode(&s)
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "tampered"))
            }) {
                Ok(state) => return Ok((state, false)),
                Err(_) => {
                    // Primary tampered or corrupted — attempt shadow recovery
                    if shadow.exists() {
                        if let Ok(raw_shadow) = fs::read_to_string(&shadow) {
                            if let Ok(mut recovered) = self.verify_and_decode(&raw_shadow) {
                                recovered.push_audit(
                                    now_utc,
                                    AuditKind::StoreTamper,
                                    "Primary state file tampered/corrupted; recovered from shadow backup",
                                );
                                let _ = self.save(&recovered);
                                return Ok((recovered, true));
                            }
                        }
                    }
                    return Err(StoreError::IntegrityFailed);
                }
            }
        }

        // Primary deleted — check if shadow exists (deletion tamper!)
        if shadow.exists() {
            let raw_shadow = fs::read_to_string(&shadow)?;
            let mut recovered = self.verify_and_decode(&raw_shadow)?;
            recovered.push_audit(
                now_utc,
                AuditKind::StoreTamper,
                "Primary state file was deleted; recovered from shadow backup",
            );
            let _ = self.save(&recovered);
            return Ok((recovered, true));
        }

        // Brand new install
        Ok((AppState::default(), false))
    }

    /// Atomically persist state + HMAC envelope to both primary and shadow files.
    pub fn save(&self, state: &AppState) -> Result<(), StoreError> {
        let payload_json = serde_json::to_string(state)?;
        let hmac_hex = self.compute_hmac(&payload_json);
        let env = SignedEnvelope {
            payload_json,
            hmac_hex,
        };
        let encoded = serde_json::to_string_pretty(&env)?;

        atomic_write(&self.primary_path(), &encoded)?;
        atomic_write(&self.shadow_path(), &encoded)?;
        Ok(())
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), std::io::Error> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Refusing to follow symlink at {}", path.display()),
            ));
        }
    }
    Ok(())
}

fn atomic_write(path: &Path, content: &str) -> Result<(), std::io::Error> {
    reject_if_symlink(path)?;
    let tmp = path.with_extension("json.tmp");
    reject_if_symlink(&tmp)?;
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
