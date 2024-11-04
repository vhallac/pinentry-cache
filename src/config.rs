use std::fs;
use std::path::{Path, PathBuf};
use std::env;
use once_cell::sync::Lazy;
use serde::Deserialize;

#[derive(Deserialize)]
struct Config {
    pinentry_program: String
}

static CONFIG: Lazy<Config> = Lazy::new(|| {
    read_config()
});

pub fn get_pinentry_program() -> &'static String {
    &CONFIG.pinentry_program
}

fn read_config() -> Config {
    let config_file = config_file();
    if let Some(cfg) = config_file.to_str() {
        println!("cfg: {}", cfg);
    }
    let config_str = fs::read_to_string(&config_file)
        .expect("Failed to read configuration file");
    toml::from_str(&config_str)
        .expect("Failed to parse configuration file")
}

fn config_file() -> PathBuf {
    let mut config_file = config_root();
    config_file.push(Path::new("pinentry-cache/config.toml"));
    config_file
}

fn config_root() -> PathBuf {
    let config_file = match env::var_os("XDG_CONFIG_HOME") {
        Some(cfg) => PathBuf::from(cfg),
        None => {
            let home = env::var("HOME").expect("Cannot determine home directory");
            Path::new(&home).join(".config")
        }
    };
    config_file
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_config_decodes_file() {
        assert_eq!(get_pinentry_program(), "/usr/bin/pinentry-gtk");
    }
}
