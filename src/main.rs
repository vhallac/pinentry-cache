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

mod config;
mod cache;
mod keyring;
mod legacy;
mod pipe;
mod proxy;

use chrono::Local;
use fern::Dispatch;
use log::LevelFilter;
use std::path::PathBuf;

use crate::config::{get_log_file, get_log_level};


#[tokio::main]
async fn main() -> Result<(), String> {
    if let Err(e) = setup_logger() {
        eprintln!("Failed to configure logger: {e}");
        return Err(format!("Failed to configure logger: {e}"));
    }
    // Issue #1 (legacy cleanup): old releases left cache entries — possibly
    // plaintext pins — in cache locations the current layout no longer uses.
    // Remove the legacy-named files there before any cache operation runs.
    crate::legacy::remove_legacy_cache_files();
    // Review R1.F5: a process killed between temp-file creation and rename
    // leaves an orphan *.tmp.* sibling in the cache directory. Reap stale
    // ones at startup; fresh temp files of a live writer are kept.
    let cache_dir = xdg::BaseDirectories::with_prefix("pinentry-cache")
        .expect("Failed to resolve cache directory")
        .get_cache_file("");
    crate::cache::reap_stale_temp_files(&cache_dir);
    crate::proxy::run().await
}

fn setup_logger() -> Result<(), fern::InitError> {
    let log_level = match get_log_level().to_lowercase().as_str() {
        "off" => LevelFilter::Off,
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "info" => LevelFilter::Info,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => LevelFilter::Error
    };

    // Create the logger and configure it
    let dispatch = Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "{}[{}][{}] {}",
                Local::now().format("[%Y-%m-%d %H:%M:%S]"),
                record.level(),
                record.target(),
                message
            ))
        });
    match get_log_file() {
        Some(file) => dispatch.chain(fern::log_file(maybe_expand_home(&file))?),
        None => dispatch.chain(std::io::stderr())
    }
        .level(log_level)
        .apply()?;

    Ok(())
}

fn maybe_expand_home(path: &str) -> PathBuf {
    if path.starts_with("~") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(path.strip_prefix("~/").unwrap_or(""));
        }
    }
    PathBuf::from(path)
}
