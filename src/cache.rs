use std::env;
use std::path::{Path, PathBuf};
use tokio::io::Result;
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
    fs::write(key_cache_file.as_path(), pin.as_bytes()).await
}

pub async fn read_cached_pin(key_info: &str) -> Result<String> {
    let key_cache_file = cache_file_path(key_info);
    let pin = fs::read_to_string(key_cache_file.as_path()).await?;
    Ok(pin.trim().to_string())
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
