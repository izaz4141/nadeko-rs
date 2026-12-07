use std::fmt;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use jsonwebtoken::{Header, TokenData, Validation};
use zeroize::Zeroizing;

use crate::device_tagging::{dii_bytes, oc_bytes};

/// Length of a master key in bytes.
pub const MASTER_KEY_LEN: usize = 32;

/// Errors returned when a master key cannot be created or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MasterKeyError {
    InvalidHex,
    InvalidLength,
    NotSet,
    AlreadySet,
    MissingDeviceId,
    KeyFileUnreadable { path: PathBuf, reason: String },
    KeyFileInvalid { path: PathBuf, reason: String },
    KeyFileWrite { path: PathBuf, reason: String },
    KeyFileMismatch { path: PathBuf },
}

impl fmt::Display for MasterKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex => f.write_str("master key is not valid hex"),
            Self::InvalidLength => f.write_str("master key must be 64 hex characters"),
            Self::NotSet => f.write_str("master key is not set"),
            Self::AlreadySet => f.write_str("master key is already set"),
            Self::MissingDeviceId => f.write_str("device id is required to protect the master key"),
            Self::KeyFileUnreadable { path, reason } => {
                write!(
                    f,
                    "cannot read master key file {}: {reason}",
                    path.display()
                )
            }
            Self::KeyFileInvalid { path, reason } => {
                write!(f, "master key file {} is invalid: {reason}", path.display())
            }
            Self::KeyFileWrite { path, reason } => {
                write!(
                    f,
                    "cannot write master key file {}: {reason}",
                    path.display()
                )
            }
            Self::KeyFileMismatch { path } => {
                write!(
                    f,
                    "master key file {} does not match the installed master key",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for MasterKeyError {}

/// Environment variable read by the default config.
pub const DEFAULT_ENV_VAR: &str = "NADEKO_SERVER_MASTER_KEY";

/// On-disk prefix written by the default config.
pub const DEFAULT_KEY_FILE_PREFIX: &str = "nadeko-mk1:";

/// Tweak prefix used by the default device-tagging transform.
pub const DEFAULT_TAG_PREFIX: &str = "nadeko";

/// Names and prefixes that differ per app but must stay stable once data exists.
///
/// The app should pass its historical values so previously written keys keep
/// decrypting; `Default` is only for new deployments.
#[derive(Debug, Clone, Copy)]
pub struct MasterKeyConfig {
    pub env_var: &'static str,
    pub key_file_prefix: &'static str,
    pub tag_prefix: &'static str,
}

impl Default for MasterKeyConfig {
    fn default() -> Self {
        Self {
            env_var: DEFAULT_ENV_VAR,
            key_file_prefix: DEFAULT_KEY_FILE_PREFIX,
            tag_prefix: DEFAULT_TAG_PREFIX,
        }
    }
}

/// Where the current master key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Environment,
    File,
    Created,
}

/// Resolves and reads master keys for one app's home directory.
#[derive(Debug, Clone)]
pub struct MasterKeyStore {
    config: MasterKeyConfig,
    key_path: PathBuf,
}

impl MasterKeyStore {
    /// Uses the standard `<home>/config/master.key` layout.
    pub fn at_home(home: impl AsRef<Path>, config: MasterKeyConfig) -> Self {
        Self {
            config,
            key_path: key_path(home.as_ref()),
        }
    }

    /// Uses an explicit key path, for tests or non-standard layouts.
    pub fn with_key_path(path: impl Into<PathBuf>, config: MasterKeyConfig) -> Self {
        Self {
            config,
            key_path: path.into(),
        }
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Loads the configured master key or creates and persists a new one.
    ///
    /// An existing file is never overwritten. Any read, decode or validation
    /// failure is returned as an error so the caller cannot silently replace a
    /// key that may still decrypt stored data.
    pub fn resolve(&self, device_id: &str) -> Result<(MasterKey, KeySource), MasterKeyError> {
        let env_key = std::env::var(self.config.env_var).ok();
        self.resolve_with(device_id, env_key.as_deref())
    }

    fn resolve_with(
        &self,
        device_id: &str,
        env_key: Option<&str>,
    ) -> Result<(MasterKey, KeySource), MasterKeyError> {
        if let Some(value) = env_key.map(str::trim).filter(|value| !value.is_empty()) {
            return Ok((MasterKey::from_hex(value)?, KeySource::Environment));
        }

        if device_id.trim().is_empty() {
            return Err(MasterKeyError::MissingDeviceId);
        }

        let path = &self.key_path;
        if path.exists() {
            return Ok((read_key(path, device_id, self.config)?, KeySource::File));
        }

        let key = MasterKey::generate();
        let protected = key
            .protect(device_id, self.config.tag_prefix)
            .map_err(|reason| MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason,
            })?;
        let mut hex_bytes = Zeroizing::new([0u8; MASTER_KEY_LEN * 2]);
        hex::encode_to_slice(&protected[..], &mut hex_bytes[..]).map_err(|e| {
            MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason: e.to_string(),
            }
        })?;
        let mut payload = Zeroizing::new(Vec::with_capacity(
            self.config.key_file_prefix.len() + hex_bytes.len(),
        ));
        payload.extend_from_slice(self.config.key_file_prefix.as_bytes());
        payload.extend_from_slice(&hex_bytes[..]);

        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent {
            fs::create_dir_all(parent).map_err(|e| MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason: e.to_string(),
            })?;
        }

        let dir = parent.unwrap_or_else(|| Path::new("."));
        let mut builder = tempfile::Builder::new();
        builder.prefix(".master-key-");
        #[cfg(unix)]
        builder.permissions(fs::Permissions::from_mode(0o600));

        let mut temp = builder
            .tempfile_in(dir)
            .map_err(|e| MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason: e.to_string(),
            })?;

        temp.write_all(&payload)
            .map_err(|e| MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason: e.to_string(),
            })?;
        temp.as_file()
            .sync_all()
            .map_err(|e| MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason: e.to_string(),
            })?;

        match temp.persist_noclobber(path) {
            Ok(_) => Ok((key, KeySource::Created)),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                Ok((read_key(path, device_id, self.config)?, KeySource::File))
            }
            Err(e) => Err(MasterKeyError::KeyFileWrite {
                path: path.clone(),
                reason: e.error.to_string(),
            }),
        }
    }

    /// Reads the master key for `home` without creating or replacing it.
    ///
    /// Unlike [`resolve`], a missing file is an error so callers can verify
    /// that the requested file already holds the installed key.
    pub fn read_existing(&self, device_id: &str) -> Result<(MasterKey, KeySource), MasterKeyError> {
        let env_key = std::env::var(self.config.env_var).ok();
        self.read_existing_with(device_id, env_key.as_deref())
    }

    fn read_existing_with(
        &self,
        device_id: &str,
        env_key: Option<&str>,
    ) -> Result<(MasterKey, KeySource), MasterKeyError> {
        if let Some(value) = env_key.map(str::trim).filter(|value| !value.is_empty()) {
            return Ok((MasterKey::from_hex(value)?, KeySource::Environment));
        }

        if device_id.trim().is_empty() {
            return Err(MasterKeyError::MissingDeviceId);
        }

        let path = &self.key_path;
        if !path.exists() {
            return Err(MasterKeyError::KeyFileUnreadable {
                path: path.clone(),
                reason: "file does not exist".to_string(),
            });
        }

        Ok((read_key(path, device_id, self.config)?, KeySource::File))
    }
}

fn key_path(home: &Path) -> PathBuf {
    home.join("config").join("master.key")
}

fn read_key(
    path: &Path,
    device_id: &str,
    config: MasterKeyConfig,
) -> Result<MasterKey, MasterKeyError> {
    let raw = Zeroizing::new(
        fs::read(path).map_err(|e| MasterKeyError::KeyFileUnreadable {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?,
    );
    let protected = decode_stored_key(&raw, config.key_file_prefix).map_err(|reason| {
        MasterKeyError::KeyFileInvalid {
            path: path.to_path_buf(),
            reason,
        }
    })?;

    MasterKey::unprotect(&protected, device_id, config.tag_prefix).map_err(|reason| {
        MasterKeyError::KeyFileInvalid {
            path: path.to_path_buf(),
            reason,
        }
    })
}

/// Decodes the strict `<prefix><64 hex>` format. A bare hex body is invalid:
/// there is no legacy compatibility path.
fn decode_stored_key(
    raw: &[u8],
    key_file_prefix: &str,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "file is not valid UTF-8".to_string())?;
    let encoded = text
        .trim()
        .strip_prefix(key_file_prefix)
        .ok_or_else(|| format!("file does not start with `{key_file_prefix}`"))?;
    if encoded.is_empty() {
        return Err("file is not valid hex".to_string());
    }

    let mut protected = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hex::decode_to_slice(encoded, &mut protected[..])
        .map_err(|_| "file is not valid hex".to_string())?;
    Ok(protected)
}

/// A master key held in protected memory.
///
/// The absence of `Clone`, `Copy`, `Display`, `Serialize` and `Deserialize` is
/// deliberate: keys enter through [`MasterKey::from_hex`] or the persisted-key
/// loader, and the only way to use one is through [`MasterKeySlot`] and
/// [`KeyBytes`].
pub struct MasterKey {
    inner: secrets::SecretBox<[u8; MASTER_KEY_LEN]>,
}

impl MasterKey {
    /// Creates a key inside protected memory.
    pub fn generate() -> Self {
        Self {
            inner: secrets::SecretBox::random(),
        }
    }

    /// Decodes 64 hex characters into protected memory.
    pub fn from_hex(value: &str) -> Result<Self, MasterKeyError> {
        let value = value.trim();
        if value.len() != MASTER_KEY_LEN * 2 {
            return Err(MasterKeyError::InvalidLength);
        }
        let inner = secrets::SecretBox::try_new(|buf: &mut [u8; MASTER_KEY_LEN]| {
            hex::decode_to_slice(value, buf).map_err(|_| MasterKeyError::InvalidHex)
        })?;
        Ok(Self { inner })
    }

    fn matches(&self, other: &MasterKey) -> bool {
        self.inner == other.inner
    }

    /// Encodes the key for the on-disk format without exposing a printable form.
    fn protect(
        &self,
        device_id: &str,
        tag_prefix: &str,
    ) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, String> {
        let borrowed = self.inner.borrow();
        oc_bytes(&borrowed, device_id, tag_prefix)
    }

    fn unprotect(
        encoded: &[u8; MASTER_KEY_LEN],
        device_id: &str,
        tag_prefix: &str,
    ) -> Result<Self, String> {
        Ok(Self::from_protected(dii_bytes(
            encoded, device_id, tag_prefix,
        )?))
    }

    fn from_protected(mut bytes: Zeroizing<[u8; MASTER_KEY_LEN]>) -> Self {
        Self {
            inner: secrets::SecretBox::from(&mut *bytes),
        }
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// An owned copy of a master key that is zeroized on drop.
///
/// Async code cannot hold a [`MasterKey`] borrow across an `await`, so this is
/// the narrow exception that lets a handler use the key for the duration of a
/// request. It exposes only the cryptographic operations built on the key.
pub struct KeyBytes {
    bytes: zeroize::Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl KeyBytes {
    fn new(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self {
            bytes: zeroize::Zeroizing::new(bytes),
        }
    }

    /// Encrypts a secret with the master key.
    pub fn encrypt(&self, plaintext: &str) -> anyhow::Result<String> {
        crate::encryption::encrypt(plaintext, &self.bytes)
    }

    /// Decrypts a secret with the master key.
    pub fn decrypt(&self, ciphertext: &str) -> anyhow::Result<String> {
        crate::encryption::decrypt(ciphertext, &self.bytes)
    }

    /// Signs JWT claims with the master key.
    pub fn jwt_encode<C: serde::Serialize>(
        &self,
        header: &Header,
        claims: &C,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        jsonwebtoken::encode(
            header,
            claims,
            &jsonwebtoken::EncodingKey::from_secret(self.bytes.as_slice()),
        )
    }

    /// Verifies and decodes a JWT with the master key.
    pub fn jwt_decode<C: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        validation: &Validation,
    ) -> Result<TokenData<C>, jsonwebtoken::errors::Error> {
        jsonwebtoken::decode(
            token,
            &jsonwebtoken::DecodingKey::from_secret(self.bytes.as_slice()),
            validation,
        )
    }
}

impl fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyBytes(<redacted>)")
    }
}

/// The single owner of a [`MasterKey`] inside the process.
///
/// Uses a `std::sync::Mutex` because [`secrets::SecretBox`] is `!Sync` and a
/// synchronous lock keeps the guard out of async code. Never hold the guard
/// across an `await`; use [`MasterKeySlot::bytes`] to get an owned copy instead.
pub struct MasterKeySlot {
    inner: Mutex<Option<MasterKey>>,
}

impl Default for MasterKeySlot {
    fn default() -> Self {
        Self::new()
    }
}

impl MasterKeySlot {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<MasterKey>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Stores the first key seen and rejects every later one.
    pub fn set(&self, key: MasterKey) -> Result<(), MasterKeyError> {
        let mut slot = self.lock();
        if slot.is_some() {
            return Err(MasterKeyError::AlreadySet);
        }
        *slot = Some(key);
        Ok(())
    }

    /// Stores the first key seen; later calls succeed only for an identical key.
    pub fn install(&self, key: MasterKey) -> Result<(), MasterKeyError> {
        let mut slot = self.lock();
        match slot.as_ref() {
            None => {
                *slot = Some(key);
                Ok(())
            }
            Some(existing) if existing.matches(&key) => Ok(()),
            Some(_) => Err(MasterKeyError::AlreadySet),
        }
    }

    /// Returns a zeroized-on-drop copy for use across an `await`.
    pub fn bytes(&self) -> Result<KeyBytes, MasterKeyError> {
        let slot = self.lock();
        let key = slot.as_ref().ok_or(MasterKeyError::NotSet)?;
        let borrowed = key.inner.borrow();
        Ok(KeyBytes::new(*borrowed))
    }

    pub fn is_set(&self) -> bool {
        self.lock().is_some()
    }

    /// Reports whether the stored key equals `key`.
    pub fn matches(&self, key: &MasterKey) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|existing| existing.matches(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_tagging::{dii, oc};

    fn store(home: &Path) -> MasterKeyStore {
        MasterKeyStore::at_home(home, MasterKeyConfig::default())
    }

    const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn from_hex_accepts_64_characters() {
        let key = MasterKey::from_hex(HEX).expect("valid key");
        let bytes = MasterKeySlot::new();
        bytes.set(key).expect("slot is empty");
        assert_eq!(bytes.bytes().expect("key is set").bytes[0], 0x00);
    }

    #[test]
    fn from_hex_trims_whitespace() {
        assert!(MasterKey::from_hex(&format!(" {HEX}\n")).is_ok());
    }

    #[test]
    fn from_hex_rejects_wrong_length() {
        assert_eq!(
            MasterKey::from_hex(&HEX[..62]).expect_err("63 chars"),
            MasterKeyError::InvalidLength
        );
        assert_eq!(
            MasterKey::from_hex(&format!("{HEX}00")).expect_err("65 chars"),
            MasterKeyError::InvalidLength
        );
    }

    #[test]
    fn from_hex_rejects_non_hex() {
        let value = "z".repeat(MASTER_KEY_LEN * 2);
        assert_eq!(
            MasterKey::from_hex(&value).expect_err("not hex"),
            MasterKeyError::InvalidHex
        );
    }

    #[test]
    fn debug_is_redacted() {
        let key = MasterKey::from_hex(HEX).expect("valid key");
        let debug = format!("{key:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains(HEX));
    }

    #[test]
    fn key_bytes_debug_is_redacted() {
        let slot = MasterKeySlot::new();
        slot.set(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("slot is empty");
        let debug = format!("{:?}", slot.bytes().expect("key is set"));
        assert!(debug.contains("redacted"));
        assert!(!debug.contains(HEX));
    }

    #[test]
    fn slot_is_first_wins() {
        let slot = MasterKeySlot::new();
        assert_eq!(slot.bytes().expect_err("empty"), MasterKeyError::NotSet);
        assert!(!slot.is_set());

        slot.set(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("slot is empty");
        assert!(slot.is_set());
        assert_eq!(
            slot.set(MasterKey::from_hex(HEX).expect("valid key"))
                .expect_err("occupied"),
            MasterKeyError::AlreadySet
        );
    }

    #[test]
    fn slot_install_accepts_first_and_identical_keys() {
        let slot = MasterKeySlot::new();
        slot.install(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("slot is empty");
        slot.install(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("identical key");
    }

    #[test]
    fn slot_install_rejects_a_different_key() {
        let slot = MasterKeySlot::new();
        slot.install(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("slot is empty");

        let other = "ff".repeat(MASTER_KEY_LEN);
        assert_eq!(
            slot.install(MasterKey::from_hex(&other).expect("valid key"))
                .expect_err("different key"),
            MasterKeyError::AlreadySet
        );
    }

    #[test]
    fn key_bytes_encrypt_decrypt_roundtrip() {
        let slot = MasterKeySlot::new();
        slot.set(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("slot is empty");

        let key = slot.bytes().expect("key is set");
        let ciphertext = key.encrypt("secret").expect("encrypt");
        assert!(!ciphertext.contains("secret"));
        assert_eq!(key.decrypt(&ciphertext).expect("decrypt"), "secret");
    }

    #[test]
    fn resolve_creates_and_reloads_key_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config/master.key");

        let (key, source) = store(dir.path())
            .resolve_with("test-device", None)
            .expect("create key");
        assert_eq!(source, KeySource::Created);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let entries: Vec<_> = fs::read_dir(path.parent().expect("parent"))
            .expect("read config dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(entries, [std::ffi::OsString::from("master.key")]);

        let stored: [u8; MASTER_KEY_LEN] = *key.inner.borrow();
        let stored_hex = hex::encode(stored);
        let encoded = fs::read_to_string(&path).expect("read key file");
        assert_eq!(encoded.lines().count(), 1);
        assert!(encoded.starts_with(DEFAULT_KEY_FILE_PREFIX));
        assert!(!encoded.contains(&stored_hex));
        assert_eq!(
            dii(
                encoded.trim_start_matches(DEFAULT_KEY_FILE_PREFIX),
                "test-device",
                "nadeko"
            )
            .expect("decode key file"),
            stored_hex
        );

        let expected = {
            let hex_key = Zeroizing::new(stored_hex);
            format!(
                "{DEFAULT_KEY_FILE_PREFIX}{}",
                oc(hex_key.as_str(), "test-device", "nadeko").expect("encode key")
            )
        };
        assert_eq!(encoded, expected);

        let (reloaded, source) = store(dir.path())
            .resolve_with("test-device", None)
            .expect("reload key");
        assert_eq!(source, KeySource::File);
        assert_eq!(*reloaded.inner.borrow(), stored);
        assert_eq!(fs::read_to_string(&path).expect("read key file"), encoded);
    }

    #[test]
    fn custom_config_prefixes_roundtrip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = MasterKeyConfig {
            env_var: "MYAPP_SERVER_MASTER_KEY",
            key_file_prefix: "myapp-mk1:",
            tag_prefix: "myapp",
        };
        let store = MasterKeyStore::at_home(dir.path(), config);

        let (key, source) = store.resolve_with("test-device", None).expect("create key");
        assert_eq!(source, KeySource::Created);

        let encoded = fs::read_to_string(store.key_path()).expect("read key file");
        assert!(encoded.starts_with("myapp-mk1:"));

        let (reloaded, source) = store.resolve_with("test-device", None).expect("reload key");
        assert_eq!(source, KeySource::File);
        assert_eq!(*reloaded.inner.borrow(), *key.inner.borrow());
    }

    #[test]
    fn environment_key_wins_over_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        store(dir.path())
            .resolve_with("test-device", None)
            .expect("create key file");

        let env = "aa".repeat(MASTER_KEY_LEN);
        let (key, source) = store(dir.path())
            .resolve_with("test-device", Some(&env))
            .expect("environment key");
        assert_eq!(source, KeySource::Environment);
        assert_eq!(hex::encode(*key.inner.borrow()), env);
    }

    #[test]
    fn invalid_environment_key_does_not_fall_through() {
        let dir = tempfile::tempdir().expect("temp dir");
        let err = store(dir.path())
            .resolve_with("test-device", Some("not-hex"))
            .expect_err("invalid environment key");
        assert!(matches!(
            err,
            MasterKeyError::InvalidLength | MasterKeyError::InvalidHex
        ));
        assert!(!dir.path().join("config/master.key").exists());
    }

    #[test]
    fn resolve_rejects_a_prefix_less_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config/master.key");
        fs::create_dir_all(path.parent().expect("parent")).expect("config dir");
        let original = "aa".repeat(MASTER_KEY_LEN);
        fs::write(&path, &original).expect("seed bare hex file");

        assert!(matches!(
            store(dir.path()).resolve_with("test-device", None),
            Err(MasterKeyError::KeyFileInvalid { .. })
        ));
        assert_eq!(fs::read_to_string(&path).expect("read key file"), original);
    }

    #[test]
    fn read_existing_loads_the_key_without_creating_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        store(dir.path())
            .resolve_with("test-device", None)
            .expect("create key");

        let (key, source) = store(dir.path())
            .read_existing_with("test-device", None)
            .expect("read key");
        assert_eq!(source, KeySource::File);

        let slot = MasterKeySlot::new();
        slot.install(key).expect("install read key");
        let (resolved, _) = store(dir.path())
            .resolve_with("test-device", None)
            .expect("resolve key");
        assert!(slot.matches(&resolved));
    }

    #[test]
    fn read_existing_rejects_a_missing_file_without_creating_it() {
        let dir = tempfile::tempdir().expect("temp dir");

        assert!(matches!(
            store(dir.path()).read_existing_with("test-device", None),
            Err(MasterKeyError::KeyFileUnreadable { .. })
        ));
        assert!(!dir.path().join("config").exists());
    }

    #[test]
    fn read_existing_requires_device_id() {
        let dir = tempfile::tempdir().expect("temp dir");

        assert_eq!(
            store(dir.path())
                .read_existing_with("  ", None)
                .expect_err("empty device id"),
            MasterKeyError::MissingDeviceId
        );
        assert!(!dir.path().join("config").exists());
    }

    #[test]
    fn slot_matches_reports_equality() {
        let slot = MasterKeySlot::new();
        let key = MasterKey::from_hex(HEX).expect("valid key");
        assert!(!slot.matches(&key));

        slot.install(MasterKey::from_hex(HEX).expect("valid key"))
            .expect("slot is empty");
        assert!(slot.matches(&key));

        let other = MasterKey::from_hex(&"ff".repeat(MASTER_KEY_LEN)).expect("valid key");
        assert!(!slot.matches(&other));
    }

    #[test]
    fn byte_tagging_matches_legacy_string_tagging() {
        let key = MasterKey::from_hex(HEX).expect("valid key");
        let stored: [u8; MASTER_KEY_LEN] = *key.inner.borrow();
        let legacy = {
            let hex_key = Zeroizing::new(hex::encode(stored));
            oc(hex_key.as_str(), "test-device", "nadeko").expect("encode legacy key")
        };
        let protected = oc_bytes(&stored, "test-device", "nadeko").expect("encode protected bytes");
        assert_eq!(hex::encode(*protected), legacy);

        let decoded =
            dii_bytes(&protected, "test-device", "nadeko").expect("decode protected bytes");
        assert_eq!(*decoded, stored);
    }

    #[test]
    fn resolve_reuses_concurrently_created_key() {
        let dir = tempfile::tempdir().expect("temp dir");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let home = dir.path().to_path_buf();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let (key, _) = store(&home)
                        .resolve_with("test-device", None)
                        .expect("resolve");
                    *key.inner.borrow()
                })
            })
            .collect();

        let keys: Vec<[u8; MASTER_KEY_LEN]> = handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .collect();

        assert_eq!(keys[0], keys[1]);

        let config_dir = dir.path().join("config");
        let entries: Vec<_> = fs::read_dir(&config_dir)
            .expect("read config dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(entries, [std::ffi::OsString::from("master.key")]);
    }

    #[test]
    fn resolve_leaves_an_invalid_file_untouched() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config/master.key");
        fs::create_dir_all(path.parent().expect("parent")).expect("config dir");
        fs::write(&path, "not-hex").expect("seed key file");

        assert!(matches!(
            store(dir.path()).resolve_with("test-device", None),
            Err(MasterKeyError::KeyFileInvalid { .. })
        ));
        assert_eq!(fs::read_to_string(&path).expect("read key file"), "not-hex");
    }

    #[test]
    fn resolve_requires_device_id() {
        let dir = tempfile::tempdir().expect("temp dir");

        assert_eq!(
            store(dir.path())
                .resolve_with("  ", None)
                .expect_err("empty device id"),
            MasterKeyError::MissingDeviceId
        );
        assert!(!dir.path().join("config").exists());
    }
}
