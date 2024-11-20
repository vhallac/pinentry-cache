use aes_gcm::{Aes256Gcm, Key, Nonce, KeyInit};
use aes_gcm::aead::Aead;
use base64::prelude::*;
use bincode;
use hmac::Hmac;
use log::{error, info};
use std::env;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use pbkdf2::pbkdf2;
use rand::RngCore;
use sha2::Sha256;
use serde::{Serialize, Deserialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::path::{Path, PathBuf};
use tinyfiledialogs::password_box;
use tokio::io::{self, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::fs;

use crate::config::get_cache_duration_minutes;

const SALT_LEN: usize = 16;
const AES_KEY_LEN: usize = 32; // Fixed for AES-256
const AES_GCM_NONCE_LEN: usize = 12; // Fixed for AES GCM
const PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Serialize,Deserialize)]
struct PinInfo {
    expire_at: u64,
    encrypted_pin: Vec<u8>
}

#[derive(Serialize,Deserialize)]
struct EncryptedPin {
    pin: Vec<u8>,
    salt: [u8; SALT_LEN],
    nonce: [u8; AES_GCM_NONCE_LEN]
}

fn ask_password(title: &str, key_info: &str) -> Option<String> {
    let description = format!("Please enter password for {key_info}:");

    password_box(title, &description)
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
    maybe_create_cache_dir().await?;
    let key_cache_file = cache_file_path(key_info);

    if let Some(password) = ask_password("Protect passphrase for cache", key_info) {
        info!(r#"Caching passphrase for key "{key_info}"."#);
        return match encrypt_pin(&password, pin) {
            Ok(enc_data) => {
                save_encrypted_pin(&enc_data, key_cache_file.as_path()).await?;
                info!(r#"Added passphrase for key "{key_info}" to cache."#);
                Ok(())
            },
            Err(e) => Err(e)
        }
    } else {
        return Err(io::Error::new(io::ErrorKind::Other, "canceled"));
    }
}

async fn maybe_create_cache_dir() -> Result<()> {
    let path = cache_root();
    if let Err(err) = fs::metadata(&path).await {
        if err.kind() == io::ErrorKind::NotFound {
            fs::create_dir_all(&path).await?;
        } else {
            return Err(err);
        }
    }
    Ok(())
}

async fn save_encrypted_pin(data: &EncryptedPin, path: &Path) -> Result<()> {
    let mut file = fs::File::create(path).await?;
    let bin_data = bincode::serialize(&data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Failed to serialize data: {e}")))?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let expire_at = now + Duration::from_secs(60u64*(get_cache_duration_minutes() as u64));
    let pin_info = PinInfo {
        expire_at: expire_at.as_secs(),
        encrypted_pin: bin_data
    };

    let bin_pin_info = bincode::serialize(&pin_info)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Failed to serialize passphrase info: {e}")))?;
    let b64_pin_info = BASE64_STANDARD.encode(&bin_pin_info);


    file.write_all(b64_pin_info.as_bytes()).await?;
    Ok(())
}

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
    let pin_info = load_encrypted_pin(key_cache_file).await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to read cached passphrase file: {e}")))?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    if pin_info.expire_at >= now {
        if let Some(password) = ask_password("Decrypt cached passphrase", key_info) {

            let encrypted_pin = bincode::deserialize(pin_info.encrypted_pin.as_slice())
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to deserialize passphrase cache file: {e}")))?;

            let pin = decrypt_pin(&password, &encrypted_pin)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to decrypt cached passphrase file: {e}")))?;

            info!(r#"Passphrase for key "{key_info}" was successfully read from cache."#);
            return Ok(pin.trim().to_string());
        } else {
            info!(r#"Cancelled. Will not use cached passphrase for key "{key_info}"."#);
            return Err(io::Error::new(io::ErrorKind::Other, "Operation cancelled"));
        }
    } else {
        info!(r#"Cached passphrase for key "{key_info}" expired."#);
    }

    Err(io::Error::new(io::ErrorKind::Other, "cached passphrase invalid or expired"))
}

async fn load_encrypted_pin(path: &Path) -> Result<PinInfo> {
    let mut file = fs::File::open(path).await?;

    let mut buf = Vec::new();

    file.read_to_end(&mut buf).await?;

    let b64_str = String::from_utf8(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to read passphrase cache file: {e}")))?;

    let bin_data = BASE64_STANDARD.decode(&b64_str)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to decode passphrase cache file: {e}")))?;

    bincode::deserialize(&bin_data)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to deserialize passphrase cache file: {e}")))
}

fn encrypt_pin(password: &str, pin: &str) -> Result<EncryptedPin> {
    // Random salt
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);

    // Random nonce
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    // Derive key
    let mut derived_key = [0u8; AES_KEY_LEN];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        &salt,
        PBKDF2_ITERATIONS,
        &mut derived_key,
    ).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to derive key to secure pin: {e}")))?;

    // Encrypt it
    let key = Key::<Aes256Gcm>::from_slice(&derived_key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher.encrypt(nonce, pin.as_bytes())
        .map(|ciphertext| EncryptedPin {
            pin: ciphertext,
            salt,
            nonce: nonce_bytes
        })
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to encrypt pin: {e}")))
}

fn decrypt_pin<'a>(password: &'a str, encrypted_pin: &'a EncryptedPin) -> Result<String> {
    // Derive key
    let mut derived_key = [0u8; AES_KEY_LEN];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        &encrypted_pin.salt,
        PBKDF2_ITERATIONS,
        &mut derived_key,
    ).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to derive key to secure pin: {e}")))?;

    // Encrypt pin
    let key = Key::<Aes256Gcm>::from_slice(&derived_key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&encrypted_pin.nonce);
    cipher.decrypt(nonce, encrypted_pin.pin.as_ref())
        .map(|plaintext| String::from_utf8(plaintext).unwrap_or_default())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to decrypt pin: {e}")))
}

fn cache_file_path(file_name: &str) -> PathBuf {
    let mut rv = cache_root();
    rv.push(utf8_percent_encode(file_name, NON_ALPHANUMERIC).to_string());
    rv
}

fn cache_root() -> PathBuf {
    let mut config_dir = match env::var_os("XDG_CACHE_HOME") {
        Some(cfg) => PathBuf::from(&cfg),
        None => {
            let home = env::var("HOME").expect("Cannot determine home directory");
            Path::new(&home).join(".config")
        }
    };
    config_dir.push("pinentry-cache");
    config_dir
}
