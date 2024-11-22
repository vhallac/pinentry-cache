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


use config::{Config,File};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
struct Settings {
    pinentry_program: String,
    cache_duration_minutes: Option<usize>,
    log_file: Option<String>,
    log_level: Option<String>,
}

static CONFIG: Lazy<Settings> = Lazy::new(|| {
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

fn read_config() -> Settings {
    let mut cb = Config::builder();
    for file in config_files() {
        if let Some(cfg_file) = file.as_path().to_str() {
            eprintln!("Adding config file: {cfg_file}");
            cb = cb.add_source(File::with_name(&cfg_file).required(false));
        }
    }
    let cfg = cb.build()
        .expect("Failed to read configuration");

    cfg.try_deserialize()
        .expect("Failed to read configuration")
}

fn config_files() -> impl Iterator<Item = PathBuf> {
    xdg::BaseDirectories::with_prefix("pinentry-cache")
        .map(|bd| bd.find_config_files("config.toml"))
        .expect("Failed to find any config files")
}
