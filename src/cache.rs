use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::prelude::*;
use hmac::Hmac;
use log::{error, info};
use pbkdf2::pbkdf2;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tinyfiledialogs::password_box;
use tokio::fs;
use tokio::io::{self, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cache_dir;
use crate::config::get_cache_duration_minutes;
use crate::keyring;

const SALT_LEN: usize = 16;
const AES_KEY_LEN: usize = 32; // Fixed for AES-256
const AES_GCM_NONCE_LEN: usize = 12; // Fixed for AES GCM
const PBKDF2_ITERATIONS: u32 = 100_000;
/// Cache file mode (issue #1): owner read/write only.
const CACHE_FILE_MODE: u32 = 0o600;
#[cfg(test)]
const TEST_WRAPPING_PASSWORD: &str = "test wrapping password";

#[derive(Serialize, Deserialize)]
struct PinInfo {
    expire_at: u64,
    encrypted_pin: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct EncryptedPin {
    pin: Vec<u8>,
    salt: [u8; SALT_LEN],
    nonce: [u8; AES_GCM_NONCE_LEN],
}

fn ask_password(title: &str, key_info: &str) -> Option<String> {
    #[cfg(not(test))]
    {
        let description = format!("Please enter password for {key_info}:");
        password_box(title, &description)
    }

    #[cfg(test)]
    {
        // Reference but never invoke the production prompt in test builds.
        let _ = (title, key_info, password_box);
        Some(TEST_WRAPPING_PASSWORD.to_string())
    }
}

#[cfg(not(test))]
fn get_diversifier() -> std::result::Result<Vec<u8>, String> {
    keyring::get_or_create_diversifier()
}

#[cfg(test)]
fn get_diversifier() -> std::result::Result<Vec<u8>, String> {
    // Reference but never invoke the production keyring path in test builds.
    let _ = keyring::get_or_create_diversifier;
    Ok(vec![0x5A; keyring::DIVERSIFIER_LEN])
}

pub async fn is_pin_cached(key_info: &str) -> bool {
    let key_cache_file = cache_file_path(key_info);
    match fs::try_exists(key_cache_file.as_path()).await {
        Ok(exists) => {
            if exists {
                info!(r#"Cache file for key "{key_info}" exists"#);
            } else {
                info!(r#"Cache file for key "{key_info}" does not exist"#);
            }
            exists
        }
        Err(e) => {
            info!(r#"Failed to check if cache file for key "{key_info}" exists: {e}"#);
            // Don't care if it exists or not. If there is an error, then I assume file is not there
            false
        }
    }
}

pub async fn cache_pin(key_info: &str, pin: &str) -> Result<()> {
    let key_cache_file = cache_file_path(key_info);

    // Fail-closed rule (issue #1): no un-diversified fallback. Without the
    // per-login-session keyring secret we cannot produce a diversified KDF input.
    let diversifier = match get_diversifier() {
        Ok(secret) => secret,
        Err(e) => {
            error!("Cannot cache passphrase for key \"{key_info}\": {e}");
            return Err(io::Error::new(io::ErrorKind::Other, e));
        }
    };

    if let Some(password) = ask_password("Protect passphrase for cache", key_info) {
        info!(r#"Caching passphrase for key "{key_info}"."#);
        return match encrypt_pin(&password, pin, &diversifier) {
            Ok(enc_data) => {
                save_encrypted_pin(&enc_data, key_cache_file.as_path()).await?;
                info!(r#"Added passphrase for key "{key_info}" to cache."#);
                Ok(())
            }
            Err(e) => Err(e),
        };
    } else {
        return Err(io::Error::new(io::ErrorKind::Other, "canceled"));
    }
}

async fn save_encrypted_pin(data: &EncryptedPin, path: &Path) -> Result<()> {
    // Issue #1 (MSS step 5 / extensions 5.a, 5.b): before any write,
    // ensure the cache directory exists with mode 0700 and correct a
    // pre-existing directory whose mode differs from that.
    cache_dir::ensure_cache_dir(path.parent().unwrap_or_else(|| Path::new(".")))?;

    // Write through a fresh temp file created exclusively, explicitly set
    // it to mode 0600 because creation modes are filtered by the umask, and
    // move it into place atomically. This never reuses an old inode, so a
    // pre-existing broad-mode entry (5.b) is replaced by a new file that can
    // only be accessed by the owner.
    let tmp_path = temp_write_path(path);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(CACHE_FILE_MODE)
        .open(&tmp_path)?;
    file.set_permissions(std::fs::Permissions::from_mode(CACHE_FILE_MODE))?;
    let mut file = fs::File::from_std(file);

    let bin_data = postcard::to_allocvec(data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to serialize data: {e}"),
        )
    })?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let expire_at = now + Duration::from_secs(60u64 * (get_cache_duration_minutes() as u64));
    let pin_info = PinInfo {
        expire_at: expire_at.as_secs(),
        encrypted_pin: bin_data,
    };

    let bin_pin_info = postcard::to_allocvec(&pin_info).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to serialize passphrase info: {e}"),
        )
    })?;
    let b64_pin_info = BASE64_STANDARD.encode(&bin_pin_info);

    file.write_all(b64_pin_info.as_bytes()).await?;
    file.flush().await?;
    drop(file);

    match fs::rename(&tmp_path, path).await {
        Ok(()) => Ok(()),
        Err(e) => {
            // Never leave a stale temp entry behind.
            let _ = fs::remove_file(&tmp_path).await;
            Err(e)
        }
    }
}

/// Unique-enough sibling name for the atomic-rewrite temp file.
fn temp_write_path(path: &Path) -> PathBuf {
    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cache-entry");
    path.with_file_name(format!(
        "{file_name}.tmp.{:016x}",
        u64::from_le_bytes(suffix)
    ))
}

/// Review R1.F5: reap orphaned `*.tmp.*` siblings left behind when a process
/// is killed between temp-file creation and rename. Only files older than
/// [STALE_TEMP_AGE] are removed, so temp files of a concurrently running
/// writer (created within the age window) are never touched. Errors are
/// logged and do not abort startup.
pub fn reap_stale_temp_files(cache_dir: &Path) {
    let entries = match std::fs::read_dir(cache_dir) {
        Ok(entries) => entries,
        Err(e) => {
            // Cache directory may not exist yet — nothing to reap.
            log::debug!("Stale-temp reap: cannot read {:?}: {e}", cache_dir);
            return;
        }
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if !name.contains(".tmp.") {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) => {
                log::warn!("Stale-temp reap: cannot stat {:?}: {e}", path.display());
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        let age = match meta.modified() {
            Ok(m) => now.duration_since(m).unwrap_or_default(),
            Err(_) => continue,
        };
        if age >= STALE_TEMP_AGE {
            match std::fs::remove_file(&path) {
                Ok(()) => log::info!("Removed stale temp file {:?}", path),
                Err(e) => log::warn!("Stale-temp reap: cannot remove {:?}: {e}", path),
            }
        }
    }
}

/// A temp sibling younger than this is presumed to belong to a live writer
/// and is never reaped (R1.F5 race-safety).
const STALE_TEMP_AGE: Duration = Duration::from_secs(300);

pub async fn read_cached_pin(key_info: &str) -> io::Result<String> {
    info!(r#"Reading passphrase for key "{key_info}" from cache."#);
    let key_cache_file = cache_file_path(key_info);
    match do_read_cached_pin(key_info, key_cache_file.as_path()).await {
        Ok(pin) => Ok(pin),
        Err(e) => {
            // Failed for some reason. Let's try and delete the file. We'll ignore errors silently.
            info!(r#"Failed to decrypt cached passphrase file for key "{key_info}": {e}"#);
            info!("Deleting cache file");
            if let Err(e_del) = fs::remove_file(&key_cache_file).await {
                error!("Failed to delete unusable cache file: {e_del}");
            }
            Err(e)
        }
    }
}

async fn do_read_cached_pin(key_info: &str, key_cache_file: &Path) -> io::Result<String> {
    let pin_info = load_encrypted_pin(key_cache_file).await.map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to read cached passphrase file: {e}"),
        )
    })?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    if pin_info.expire_at >= now {
        // Fail-closed rule (issue #1): decrypting requires the per-login-session
        // keyring secret. On failure the caller deletes the stale file and
        // reports a cache miss — story extensions 3.a/4.a.
        let diversifier = match get_diversifier() {
            Ok(secret) => secret,
            Err(e) => {
                info!("Keyring unavailable while reading cached passphrase for key \"{key_info}\": {e}");
                return Err(io::Error::new(io::ErrorKind::Other, e));
            }
        };

        if let Some(password) = ask_password("Decrypt cached passphrase", key_info) {
            let encrypted_pin = postcard::from_bytes::<EncryptedPin>(
                pin_info.encrypted_pin.as_slice(),
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to deserialize passphrase cache file: {e}"),
                )
            })?;

            let pin = decrypt_pin(&password, &encrypted_pin, &diversifier).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to decrypt cached passphrase file: {e}"),
                )
            })?;

            info!(r#"Passphrase for key "{key_info}" was successfully read from cache."#);
            return Ok(pin.trim().to_string());
        } else {
            info!(r#"Cancelled. Will not use cached passphrase for key "{key_info}"."#);
            return Err(io::Error::new(io::ErrorKind::Other, "Operation cancelled"));
        }
    } else {
        info!(r#"Cached passphrase for key "{key_info}" expired."#);
    }

    Err(io::Error::new(
        io::ErrorKind::Other,
        "cached passphrase invalid or expired",
    ))
}

async fn load_encrypted_pin(path: &Path) -> Result<PinInfo> {
    let mut file = fs::File::open(path).await?;

    let mut buf = Vec::new();

    file.read_to_end(&mut buf).await?;

    let b64_str = String::from_utf8(buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to read passphrase cache file: {e}"),
        )
    })?;

    let bin_data = BASE64_STANDARD.decode(&b64_str).map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to decode passphrase cache file: {e}"),
        )
    })?;

    postcard::from_bytes::<PinInfo>(&bin_data).map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to deserialize passphrase cache file: {e}"),
        )
    })
}

fn encrypt_pin(password: &str, pin: &str, diversifier: &[u8]) -> Result<EncryptedPin> {
    // Random salt
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);

    // Random nonce
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    // Derive key — KDF salt is the stored per-entry salt concatenated with
    // the per-login-session keyring secret (issue #1, write path step 4).
    let kdf_salt = build_kdf_salt(&salt, diversifier);
    let mut derived_key = [0u8; AES_KEY_LEN];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        &kdf_salt,
        PBKDF2_ITERATIONS,
        &mut derived_key,
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to derive key to secure pin: {e}"),
        )
    })?;

    // Encrypt it
    let key = Key::<Aes256Gcm>::from_slice(&derived_key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .encrypt(nonce, pin.as_bytes())
        .map(|ciphertext| EncryptedPin {
            pin: ciphertext,
            salt,
            nonce: nonce_bytes,
        })
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to encrypt pin: {e}")))
}

fn decrypt_pin(password: &str, encrypted_pin: &EncryptedPin, diversifier: &[u8]) -> Result<String> {
    // Derive key with the same construction as the write path:
    // stored salt || keyring secret (issue #1, read path step 4).
    let kdf_salt = build_kdf_salt(&encrypted_pin.salt, diversifier);
    let mut derived_key = [0u8; AES_KEY_LEN];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        &kdf_salt,
        PBKDF2_ITERATIONS,
        &mut derived_key,
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to derive key to secure pin: {e}"),
        )
    })?;

    // Encrypt pin
    let key = Key::<Aes256Gcm>::from_slice(&derived_key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&encrypted_pin.nonce);
    cipher
        .decrypt(nonce, encrypted_pin.pin.as_ref())
        .map(|plaintext| String::from_utf8(plaintext).unwrap_or_default())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to decrypt pin: {e}")))
}

/// KDF salt = stored per-entry salt || per-login-session keyring secret.
fn build_kdf_salt(salt: &[u8], diversifier: &[u8]) -> Vec<u8> {
    let mut kdf_salt = Vec::with_capacity(salt.len() + diversifier.len());
    kdf_salt.extend_from_slice(salt);
    kdf_salt.extend_from_slice(diversifier);
    kdf_salt
}

/// Version prefix stamped onto every cache-entry file name written by this
/// version (review R2.F1). It keeps live entries shape-distinct from
/// legacy-named files produced by the old percent-encoding-only scheme, so
/// the startup sweep (legacy.rs) can never confuse the two by name alone.
/// Bump it if the file-name encoding scheme changes again.
const FILE_NAME_VERSION: &str = "v1-";

/// Resolve a versioned cache path without creating directories. The write path
/// creates and tightens the parent before saving.
fn cache_file_path(file_name: &str) -> PathBuf {
    let real_file_name = utf8_percent_encode(file_name, NON_ALPHANUMERIC).to_string();
    cache_dir::get_cache_file(format!("{FILE_NAME_VERSION}{real_file_name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WRAPPING_PASSWORD: &str = "correct horse battery staple";
    const PIN: &str = "123456";

    // claim: issue1-SC-1 — the keyring secret is a required KDF input.
    // Roundtrip: encrypt then decrypt with the same diversifier succeeds.
    #[test]
    fn kdf_diversified_roundtrip_with_same_secret() {
        let diversifier = vec![0xA5u8; 32];
        let encrypted =
            encrypt_pin(WRAPPING_PASSWORD, PIN, &diversifier).expect("encrypt must succeed");
        let decrypted = decrypt_pin(WRAPPING_PASSWORD, &encrypted, &diversifier)
            .expect("decrypt with same secret must succeed");
        assert_eq!(decrypted, PIN);
    }

    // claim: issue1-EXT-3a — after a login-session change the diversifier is
    // gone or different, decryption fails and the caller deletes the stale file.
    // Cross-secret failure: a different diversifier must NOT decrypt, even with
    // the right wrapping password.
    #[test]
    fn kdf_cross_secret_failure() {
        let secret_a = vec![0x11u8; 32];
        let secret_b = vec![0x22u8; 32];
        let encrypted =
            encrypt_pin(WRAPPING_PASSWORD, PIN, &secret_a).expect("encrypt must succeed");
        let result = decrypt_pin(WRAPPING_PASSWORD, &encrypted, &secret_b);
        assert!(
            result.is_err(),
            "decrypt with a foreign secret must fail (cross-secret rejection)"
        );
    }

    // Wrong wrapping password still fails even when the secret matches —
    // guards against regressions where encryption accidentally ignores inputs.
    #[test]
    fn kdf_wrong_password_fails() {
        let diversifier = vec![0x7Eu8; 32];
        let encrypted =
            encrypt_pin(WRAPPING_PASSWORD, PIN, &diversifier).expect("encrypt must succeed");
        let result = decrypt_pin("wrong-password", &encrypted, &diversifier);
        assert!(result.is_err(), "wrong wrapping password must not decrypt");
    }

    // Salt construction check: stored salt || keyring secret, in that order.
    #[test]
    fn kdf_salt_is_entry_salt_concat_keyring_secret() {
        let salt = [0u8; SALT_LEN];
        let diversifier = vec![0xABu8; DIVERSIFIER_LEN_FOR_TEST];
        let kdf_salt = build_kdf_salt(&salt, &diversifier);
        assert_eq!(kdf_salt.len(), SALT_LEN + DIVERSIFIER_LEN_FOR_TEST);
        assert_eq!(&kdf_salt[..SALT_LEN], &salt[..]);
        assert_eq!(&kdf_salt[SALT_LEN..], &diversifier[..]);
    }

    const DIVERSIFIER_LEN_FOR_TEST: usize = crate::keyring::DIVERSIFIER_LEN;

    // ---- issue #1 unit-005: cache permissions ----

    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::Mutex;

    // save_encrypted_pin reads the process-global config singleton, which
    // needs a parseable config file. Serialize tests that touch env vars and
    // point XDG at a throwaway tree with a minimal valid config.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        dir: PathBuf,
        saved: Option<(String, Option<std::ffi::OsString>)>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    fn setup_isolated_env() -> EnvGuard {
        // Hold the env lock for the whole test: config Lazy init reads
        // XDG vars, and env mutation is process-global.
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "pinentry-cache-perms-env-{}",
            rand::thread_rng().next_u64()
        ));
        let cache = dir.join("cache");
        let config = dir.join("config");
        std::fs::create_dir_all(&cache).expect("mkdir cache");
        std::fs::create_dir_all(&config).expect("mkdir config");
        std::fs::create_dir_all(config.join("pinentry-cache")).expect("mkdir config prefix");
        std::fs::write(
            config.join("pinentry-cache/config.toml"),
            "pinentry_program = \"/bin/true\"\n",
        )
        .expect("write config");

        let saved = std::env::var("XDG_CACHE_HOME").ok().map(|v| {
            (
                "XDG_CACHE_HOME".to_string(),
                Some(std::ffi::OsString::from(v)),
            )
        });
        std::env::set_var("XDG_CACHE_HOME", &cache);
        std::env::set_var("XDG_CONFIG_HOME", &config);
        EnvGuard {
            dir,
            saved,
            _lock: guard,
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.saved {
                Some((k, v)) => std::env::set_var(k, v.as_ref().unwrap()),
                None => std::env::remove_var("XDG_CACHE_HOME"),
            }
            std::env::remove_var("XDG_CONFIG_HOME");
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct UmaskGuard(libc::mode_t);

    impl UmaskGuard {
        fn new(mask: libc::mode_t) -> Self {
            Self(unsafe { libc::umask(mask) })
        }
    }

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pinentry-cache-perms-test-{}",
            rand::thread_rng().next_u64()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn current_mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    }

    async fn sample_encrypted_pin() -> EncryptedPin {
        encrypt_pin(WRAPPING_PASSWORD, PIN, &[0x5Au8; 32]).expect("encrypt")
    }

    // claim: issue9-GUAR/GUAR/cache_pin_read_cached_pin_postcard_roundtrip
    // claim text: a PIN written through the public cache path remains decodable and readable through the public read path after the postcard serialization change.
    // scenario: Scenario: Public cache round trip uses postcard
    //   Given an isolated cache with the test keyring diversifier available
    //   When the public cache_pin function writes a PIN
    //   And the cache file and encrypted payload are decoded as postcard
    //   And the public read_cached_pin function reads the entry
    //   Then the read returns the original PIN
    #[tokio::test]
    async fn cache_pin_read_cached_pin_postcard_roundtrip() {
        let _env = setup_isolated_env();
        let key_info = "postcard-roundtrip";
        cache_pin(key_info, PIN)
            .await
            .expect("cache write must succeed");

        let path = cache_file_path(key_info);
        let encoded = fs::read_to_string(&path).await.expect("read cache file");
        let pin_info_bytes = BASE64_STANDARD.decode(encoded).expect("decode base64");
        let pin_info: PinInfo =
            postcard::from_bytes(&pin_info_bytes).expect("decode postcard pin info");
        let _encrypted: EncryptedPin = postcard::from_bytes(&pin_info.encrypted_pin)
            .expect("decode postcard encrypted payload");

        let decoded = read_cached_pin(key_info).await.expect("read cached PIN");
        assert_eq!(decoded, PIN);
    }

    // claim: issue1-SC-2-EXT-2a/E2a/expired_cache_entry_is_deleted_and_reports_cache_miss
    // claim text: an expired cache entry is deleted and reported as a cache miss, preserving existing behavior after the postcard serialization change.
    // scenario: Scenario: Expired cache entry is deleted
    //   Given a cache entry written through the public cache path
    //   And the entry expiration timestamp is in the past
    //   When the public read_cached_pin function reads the entry
    //   Then the read reports a cache miss
    //   And the cache file is deleted
    #[tokio::test]
    async fn expired_cache_entry_is_deleted_and_reports_cache_miss() {
        let _env = setup_isolated_env();
        let key_info = "expired-entry";
        cache_pin(key_info, PIN)
            .await
            .expect("cache write must succeed");

        let path = cache_file_path(key_info);
        let encoded = fs::read_to_string(&path).await.expect("read cache file");
        let pin_info_bytes = BASE64_STANDARD.decode(encoded).expect("decode base64");
        let mut pin_info: PinInfo =
            postcard::from_bytes(&pin_info_bytes).expect("decode postcard pin info");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs();
        pin_info.expire_at = now - 1;
        let pin_info_bytes = postcard::to_allocvec(&pin_info).expect("encode postcard pin info");
        let encoded = BASE64_STANDARD.encode(pin_info_bytes);
        fs::write(&path, encoded)
            .await
            .expect("seed expired cache entry");

        let result = read_cached_pin(key_info).await;
        assert!(result.is_err(), "expired entry must report a cache miss");
        assert!(!path.exists(), "expired cache file must be deleted");
    }

    // claim: R4.F4/perms_lookup_only_does_not_create_broad_cache_dir
    // claim text: lookup-only cache access does not create a broad cache directory.
    // scenario: Scenario: Lookup-only access under a permissive umask
    //   Given the XDG cache home has no pinentry-cache directory
    //   And the process umask is 022
    //   When a cache lookup is performed
    //   Then no cache directory or entry is created
    //   Or any created directory has mode 0700
    #[tokio::test]
    async fn perms_lookup_only_does_not_create_broad_cache_dir() {
        let _env = setup_isolated_env();
        let _umask = UmaskGuard::new(0o022);

        assert!(!is_pin_cached("some-key").await);
        let path = cache_file_path("some-key");
        let cache_dir = path.parent().expect("cache file parent");
        assert!(
            !cache_dir.exists() || current_mode(cache_dir) == 0o700,
            "lookup must leave no directory or an owner-only 0700 directory"
        );
        assert!(!path.exists(), "lookup must not create a cache entry");
    }

    // claim: issue1-EXT-5a — a pre-existing cache directory broader than
    // 0700 is tightened to 0700 before the write.
    // scenario: Scenario: Existing broad cache directory is tightened before write
    //   Given the cache directory has mode 0755
    //   When a cache entry is saved
    //   Then the cache directory has mode 0700
    //   And the cache file has mode 0600
    #[tokio::test]
    async fn perms_existing_broad_dir_is_tightened_to_0700() {
        let _env = setup_isolated_env();
        let dir = temp_dir();
        let cache_dir = dir.join("pinentry-cache");
        fs::create_dir_all(&cache_dir)
            .await
            .expect("create broad dir");
        fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755))
            .await
            .expect("chmod 755");

        let entry = cache_dir.join("some-key");
        save_encrypted_pin(&sample_encrypted_pin().await, &entry)
            .await
            .expect("save must succeed");

        assert_eq!(
            current_mode(&cache_dir),
            0o700,
            "broad cache dir must be tightened to 0700"
        );
        assert_eq!(current_mode(&entry), 0o600, "cache file must be 0600");
        let _ = fs::remove_dir_all(&dir).await;
    }

    // claim: issue1-SC-1 (write MSS step 5) — a newly created cache
    // directory gets mode 0700 and the file itself mode 0600.
    // scenario: Scenario: First cache write creates private directories and file
    //   Given the XDG cache home has no pinentry-cache directory
    //   And the process umask is 022
    //   When a cache entry is saved
    //   Then the cache directory has mode 0700
    //   And the cache file has mode 0600
    #[tokio::test]
    async fn perms_new_dir_and_file_get_private_modes() {
        let _env = setup_isolated_env();
        let _umask = UmaskGuard::new(0o022);
        let entry = cache_file_path("some-key");
        let cache_dir = entry.parent().expect("cache file parent");
        assert!(
            !cache_dir.exists(),
            "cache dir must not exist before the first write"
        );

        save_encrypted_pin(&sample_encrypted_pin().await, &entry)
            .await
            .expect("save must succeed");

        assert_eq!(current_mode(cache_dir), 0o700, "new cache dir must be 0700");
        assert_eq!(current_mode(&entry), 0o600, "new cache file must be 0600");
    }

    // claim: issue1-SC-1/5/perms_public_cache_write_under_owner_bit_restrictive_umask
    // claim text: a public cache write succeeds with the XDG cache parent present or absent under owner-bit-restrictive umasks, leaves every newly created directory exactly 0700 and the fresh file exactly 0600 with readable, decodable content, and preserves pre-existing ancestor modes (issue #1 MSS step 5; reviews R6.F1 and R7.F1).
    // scenario: Scenario: Public cache write under owner-bit-restrictive umasks
    //   Given a readable config fixture and no pinentry-cache directory
    //   And the XDG cache parent is present or absent, tested separately
    //   And the nearest pre-existing ancestor has mode 0755
    //   And the process umask is 0100, 0200, or 0400, tested separately
    //   When the public cache_pin write path is invoked with only the keyring and password prompt stubbed
    //   Then the write succeeds
    //   And every newly created directory has mode exactly 0700
    //   And the pre-existing ancestor mode is unchanged
    //   And the fresh cache file mode is exactly 0600
    //   And the cache content is readable and decrypts to the original PIN
    #[tokio::test]
    async fn perms_public_cache_write_under_owner_bit_restrictive_umask() {
        for mask in [0o100, 0o200, 0o400] {
            for parent_present in [true, false] {
                let _env = setup_isolated_env();
                let _umask = UmaskGuard::new(mask);
                let key_info = format!("public-write-{mask:o}-{parent_present}");
                let entry = cache_file_path(&key_info);
                let cache_dir = entry.parent().expect("cache file parent");
                let cache_home = cache_dir.parent().expect("XDG cache home");
                let existing_ancestor = if parent_present {
                    cache_home
                } else {
                    cache_home.parent().expect("pre-existing test directory")
                };
                std::fs::set_permissions(existing_ancestor, std::fs::Permissions::from_mode(0o755))
                    .expect("set pre-existing ancestor mode");

                if !parent_present {
                    fs::remove_dir(cache_home)
                        .await
                        .expect("remove XDG cache home");
                }
                assert_eq!(
                    cache_home.exists(),
                    parent_present,
                    "XDG cache parent presence before umask {mask:o} write"
                );
                assert!(
                    !cache_dir.exists(),
                    "cache dir must be absent before umask {mask:o} write"
                );

                cache_pin(&key_info, PIN).await.unwrap_or_else(|e| {
                    panic!(
                        "public cache write failed under umask {mask:o} with parent_present={parent_present}: {e}"
                    )
                });

                if !parent_present {
                    assert_eq!(
                        current_mode(cache_home),
                        0o700,
                        "new XDG cache home mode under umask {mask:o}"
                    );
                }
                assert_eq!(
                    current_mode(existing_ancestor),
                    0o755,
                    "pre-existing ancestor mode under umask {mask:o} with parent_present={parent_present}"
                );
                assert_eq!(
                    current_mode(cache_dir),
                    0o700,
                    "cache dir mode under umask {mask:o}"
                );
                assert_eq!(
                    current_mode(&entry),
                    0o600,
                    "cache file mode under umask {mask:o}"
                );

                let encoded = fs::read_to_string(&entry)
                    .await
                    .expect("cache entry must be readable");
                let pin_info_bytes = BASE64_STANDARD
                    .decode(encoded)
                    .expect("cache entry must be base64");
                let pin_info: PinInfo =
                    postcard::from_bytes(&pin_info_bytes).expect("decode pin info");
                let encrypted: EncryptedPin =
                    postcard::from_bytes(&pin_info.encrypted_pin).expect("decode encrypted pin");
                let diversifier = get_diversifier().expect("test diversifier");
                let decrypted = decrypt_pin(TEST_WRAPPING_PASSWORD, &encrypted, &diversifier)
                    .expect("cache entry must decrypt");
                assert_eq!(decrypted, PIN, "decoded PIN under umask {mask:o}");
            }
        }
    }

    // claim: issue1-EXT-5b/E5b/perms_broad_file_recreated_with_0600_on_fresh_inode
    // claim text: atomic cache replacement preserves existing behavior: an existing broad-mode cache file is recreated with mode 0600 instead of reusing its inode, and successful rewrites leave no temporary files.
    // scenario: Scenario: Broad cache file is atomically recreated
    //   Given an existing cache entry has group/other permissions and a known inode
    //   When a cache entry is saved
    //   Then the entry is recreated with mode 0600
    //   And the entry has a fresh inode
    //   And the old content is gone
    #[tokio::test]
    async fn perms_broad_file_recreated_with_0600_on_fresh_inode() {
        let _env = setup_isolated_env();
        let dir = temp_dir();
        let cache_dir = dir.join("pinentry-cache");
        fs::create_dir_all(&cache_dir).await.expect("create dir");
        fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700))
            .await
            .expect("chmod dir");

        let entry = cache_dir.join("some-key");
        fs::write(&entry, b"stale-broad-content")
            .await
            .expect("write stale file");
        fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o666))
            .await
            .expect("chmod broad file");
        let old_inode = inode_of(&entry);

        save_encrypted_pin(&sample_encrypted_pin().await, &entry)
            .await
            .expect("rewrite must succeed");

        assert_eq!(current_mode(&entry), 0o600, "rewritten file must be 0600");
        assert_ne!(
            inode_of(&entry),
            old_inode,
            "rewrite must use a fresh inode"
        );
        let content = fs::read_to_string(&entry).await.expect("read back");
        assert!(
            !content.contains("stale-broad-content"),
            "old content must be gone"
        );
        let _ = fs::remove_dir_all(&dir).await;
    }

    // claim: issue1-EXT-5b/E5b/perms_no_temp_files_left_behind
    // claim text: atomic cache replacement preserves existing behavior: an existing broad-mode cache file is recreated with mode 0600 instead of reusing its inode, and successful rewrites leave no temporary files.
    // scenario: Scenario: Successful atomic rewrites leave no temporary files
    //   Given a cache entry is saved repeatedly through temporary sibling files
    //   When the saves complete
    //   Then only the cache entry remains
    //   And no temporary sibling files remain
    #[tokio::test]
    async fn perms_no_temp_files_left_behind() {
        let _env = setup_isolated_env();
        let dir = temp_dir();
        let cache_dir = dir.join("pinentry-cache");
        let entry = cache_dir.join("some-key");

        for _i in 0..3 {
            save_encrypted_pin(&sample_encrypted_pin().await, &entry)
                .await
                .expect("save must succeed");
        }

        let mut siblings: Vec<_> = {
            let mut rd = fs::read_dir(&cache_dir).await.expect("read_dir");
            let mut v = Vec::new();
            while let Some(e) = rd.next_entry().await.expect("entry") {
                v.push(e.file_name());
            }
            v
        };
        siblings.sort();
        assert_eq!(siblings.len(), 1, "only the cache entry may remain");
        assert_eq!(siblings[0], std::ffi::OsString::from("some-key"));
        let _ = fs::remove_dir_all(&dir).await;
    }

    // claim: issue1-EXT-R1F5 — orphaned *.tmp.* files from a killed writer
    // are reaped at startup; fresh temp files of a live writer survive.
    #[tokio::test]
    async fn stale_temp_files_are_reaped_at_startup() {
        let _env = setup_isolated_env();
        let dir = temp_dir();
        let cache_dir = dir.join("pinentry-cache");
        fs::create_dir_all(&cache_dir)
            .await
            .expect("create cache dir");

        // Old orphan: simulates a temp file left by a killed process.
        let old_tmp = cache_dir.join("some-key.tmp.0000000000000001");
        fs::write(&old_tmp, b"orphaned")
            .await
            .expect("seed old tmp");
        // Backdate it well past STALE_TEMP_AGE.
        backdate_mtime(
            &old_tmp,
            std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
        );

        // Fresh orphan: within the age window — must NOT be reaped.
        let fresh_tmp = cache_dir.join("some-key.tmp.0000000000000002");
        fs::write(&fresh_tmp, b"live-writer-temp")
            .await
            .expect("seed fresh tmp");

        // A live cache entry (no .tmp. shape) — must never be reaped even
        // though it is old; guards against over-broad sweeping.
        let live_entry = cache_dir.join("v1-ssh%3Akey%40example");
        fs::write(&live_entry, b"current-entry")
            .await
            .expect("seed entry");
        backdate_mtime(
            &live_entry,
            std::time::SystemTime::now() - std::time::Duration::from_secs(7200),
        );

        reap_stale_temp_files(&cache_dir);

        assert!(!old_tmp.exists(), "stale temp file must be reaped");
        assert!(
            fresh_tmp.exists(),
            "fresh temp file of a live writer must survive"
        );
        assert!(live_entry.exists(), "live cache entry must never be reaped");
        let _ = fs::remove_dir_all(&dir).await;
    }

    /// Set an existing file's mtime (backdating seeds for the reap test).
    #[cfg(target_os = "linux")]
    fn backdate_mtime(path: &std::path::Path, when: std::time::SystemTime) {
        use std::ffi::CString;
        let secs = when
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after epoch")
            .as_secs() as libc::time_t;
        let times = [libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        }; 2];
        let c_path =
            CString::new(path.as_os_str().to_string_lossy().as_bytes()).expect("path without NUL");
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed for {:?}", path);
    }

    #[cfg(not(target_os = "linux"))]
    fn backdate_mtime(_path: &std::path::Path, _when: std::time::SystemTime) {
        unreachable!("mtime backdating only implemented on linux");
    }

    #[cfg(target_os = "linux")]
    fn inode_of(path: &Path) -> u64 {
        std::fs::metadata(path).expect("metadata").ino()
    }
}
