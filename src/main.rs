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
    // Issue #1 (legacy cleanup): historical versions left cache entries —
    // possibly plaintext pins — in old XDG locations. Remove them before any
    // cache operation runs.
    crate::legacy::remove_legacy_cache_files();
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
