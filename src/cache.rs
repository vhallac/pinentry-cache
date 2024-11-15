use json::*;
use std::env;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::path::{Path, PathBuf};
use tokio::io::{self, Result};
use tokio::fs;

pub async fn is_pin_cached(key_info: &str) -> bool {
    let key_cache_file = cache_file_path(key_info);
    if let Ok(exists) = fs::try_exists(key_cache_file.as_path()).await {
        exists
    } else {
        // Don't care if it exists or not. If there is an error, then I assume file is not there
        false
    }
}

pub async fn cache_pin(key_info: &str, pin: &str) -> Result<()> {
    let key_cache_file = cache_file_path(key_info);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let expire_at = now + Duration::from_secs(60*60);
    let data = object!{
        expire_at: expire_at.as_secs(),
        pin: pin
    };
    fs::write(key_cache_file.as_path(), data.dump().as_bytes()).await
}

pub async fn read_cached_pin(key_info: &str) -> io::Result<String> {
    let key_cache_file = cache_file_path(key_info);
    let pin_data_json = fs::read_to_string(key_cache_file.as_path()).await?;
    let pin_data = json::parse(&pin_data_json)
        .map_err(|e| {io::Error::new(io::ErrorKind::InvalidData, format!("Failed to parse cached data: {e}"))})?;
    if let Some(expiry_timestamp) = pin_data["expire_at"].as_u64() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        if expiry_timestamp >= now {
            if let Some(pin) = pin_data["pin"].as_str() {
                return Ok(pin.trim().to_string());
            }
        }
    }
    // Failed for some reason. Let's try and delete the file. We'll ignore errors silently.
    if let Err(e) = fs::remove_file(key_cache_file.as_path()).await {
        eprintln!("Failed to delete unusable cache file: {e}");
    }
    Err(io::Error::new(io::ErrorKind::Other, "cached pin invalid or expired"))
}

pub fn cache_file_path(file_name: &str) -> PathBuf {
    let mut rv = cache_root();
    rv.push(file_name);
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
