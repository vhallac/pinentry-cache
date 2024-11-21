// pinentry-cache: cache passphrases entered using the assuan protocol
// Copyright (C) 2024 Ahmet Vedat Hallac

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::fs;
use std::path::PathBuf;
use once_cell::sync::Lazy;
use serde::Deserialize;

#[derive(Deserialize)]
struct Config {
    pinentry_program: String,
    cache_duration_minutes: Option<usize>,
    log_file: Option<String>,
    log_level: Option<String>,
}

static CONFIG: Lazy<Config> = Lazy::new(|| {
    read_config()
});

pub fn get_pinentry_program() -> &'static str {
    &CONFIG.pinentry_program
}

pub fn get_cache_duration_minutes() -> usize {
    CONFIG.cache_duration_minutes.unwrap_or(60)
}

pub fn get_log_file() -> &'static Option<String> {
    &CONFIG.log_file
}

pub fn get_log_level() -> String {
    match CONFIG.log_level.clone() {
        Some(level) => level,
        _ => "error".to_string()
    }
}

fn read_config() -> Config {
    let config_file = config_file();
    let config_str = fs::read_to_string(&config_file)
        .expect("Failed to read configuration file");
    toml::from_str(&config_str)
        .expect("Failed to parse configuration file")
}

fn config_file() -> PathBuf {
    // TODO: Use find_config_files() to get ready for layered config
    let config_file = xdg::BaseDirectories::with_prefix("pinentry-cache")
        .map(|c| c.find_config_file("config.toml"))
        .expect("Failed to find configuration file");

    config_file.unwrap().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_config_decodes_file() {
        assert_eq!(get_pinentry_program(), "/usr/bin/pinentry-gtk");
    }
}
