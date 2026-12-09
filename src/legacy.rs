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

use log::{info, warn};
use std::path::PathBuf;

/// Legacy directory name used by historical versions of the cache root.
const LEGACY_DIR_NAME: &str = "pinentry-cache";

/// Resolve one XDG base directory from its environment variable, falling back
/// to `$HOME/<default>` when unset — the same resolution rule as the `xdg`
/// crate, which must hold before any cache operation runs.
fn xdg_base(var: &str, default: &str) -> Option<PathBuf> {
    let base = match std::env::var_os(var) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => {
            let home = std::env::var_os("HOME")?;
            PathBuf::from(home).join(default)
        }
    };
    Some(base.join(LEGACY_DIR_NAME))
}

/// Enumerate every legacy location that could hold historical cache entries:
/// `${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-cache` and
/// `${XDG_CONFIG_HOME:-$HOME/.config}/pinentry-cache`. The config location
/// doubles as the current config directory, so it is cleaned as **files
/// only** — never removed as a directory.
pub fn legacy_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = xdg_base("XDG_CACHE_HOME", ".cache") {
        dirs.push(dir);
    }
    if let Some(dir) = xdg_base("XDG_CONFIG_HOME", ".config") {
        dirs.push(dir);
    }
    dirs
}

/// Startup cleanup (issue #1, "Legacy cleanup"): remove every regular file
/// found in the legacy cache locations. The layout was flat — no recursion
/// into subdirectories. Each removal is logged. Missing directories are
/// skipped silently; per-file failures are logged and do not abort startup.
/// Returns the number of files removed.
pub fn remove_legacy_cache_files() -> usize {
    let mut removed = 0usize;
    for dir in legacy_dirs() {
        // Not created yet → nothing legacy can live there.
        if !dir.exists() {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                warn!("Legacy cache cleanup: cannot read {:?}: {e}", dir);
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // Flat layout: only regular files are legacy cache entries.
            // Directories, sockets and other special files are left alone.
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) => {
                    warn!("Legacy cache cleanup: cannot stat {:?}: {e}", path.display());
                    continue;
                }
            };
            if !meta.is_file() {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    info!("Removed legacy cache file {:?}", path);
                    removed += 1;
                }
                Err(e) => warn!(
                    "Legacy cache cleanup: cannot remove {:?}: {e}",
                    path
                ),
            }
        }
    }
    if removed > 0 {
        info!(
            "Legacy cache cleanup complete: {removed} historical cache file(s) removed"
        );
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // claim: issue1-GUAR — legacy cache locations are emptied on first start.
    // Seeded files in BOTH legacy locations are removed and logged while the
    // config directory itself survives (it is also the current config dir).
    #[test]
    fn legacy_cleanup_removes_files_and_keeps_config_dir() {
        // Serialize env mutation: process-global XDG vars. Same hazard class
        // as cache.rs tests (no config Lazy involved here, but two tests
        // mutating env concurrently would race regardless).
        static LOCK: Mutex<()> = Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let root = std::env::temp_dir().join(format!(
            "pinentry-cache-legacy-test-{}",
            std::process::id()
        ));
        let cache_home = root.join("cache");
        let config_home = root.join("config");
        let cache_legacy = cache_home.join(LEGACY_DIR_NAME);
        let config_legacy = config_home.join(LEGACY_DIR_NAME);
        std::fs::create_dir_all(&cache_legacy).expect("seed cache legacy dir");
        std::fs::create_dir_all(&config_legacy).expect("seed config legacy dir");

        // Seed: percent-encoded cache filenames (possibly plaintext pins),
        // plus a subdirectory that the flat-layout cleanup must NOT recurse into.
        let seeded_files = [
            cache_legacy.join("some%2Fkey"),
            cache_legacy.join("%2Fanother-key"),
            config_legacy.join("stale-entry"),
        ];
        for f in &seeded_files {
            std::fs::write(f, b"plaintext-pin-or-ciphertext").expect("seed file");
        }
        let subdir = cache_legacy.join("subdir");
        std::fs::create_dir(&subdir).expect("seed subdir");
        let subdir_file = subdir.join("nested");
        std::fs::write(&subdir_file, b"should survive").expect("seed nested file");

        // Point XDG at the throwaway tree.
        let saved_cache = std::env::var_os("XDG_CACHE_HOME");
        let saved_config = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CACHE_HOME", &cache_home);
        std::env::set_var("XDG_CONFIG_HOME", &config_home);

        let removed = remove_legacy_cache_files();

        // Restore env before asserting panics skip teardown.
        match saved_cache {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
        match saved_config {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }

        assert_eq!(removed, 3, "all three legacy files must be removed");
        for f in &seeded_files {
            assert!(!f.exists(), "legacy file {:?} must be gone", f);
        }
        // Config directory preserved (extension GUAR / issue text: files
        // only, never the directory itself).
        assert!(
            config_legacy.is_dir(),
            "config directory {:?} must survive",
            config_legacy
        );
        // Flat layout: subdirectory contents untouched.
        assert!(subdir_file.exists(), "subdirectory must not be recursed into");

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn legacy_cleanup_skips_missing_dirs() {
        static LOCK: Mutex<()> = Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let missing = std::env::temp_dir().join("pinentry-cache-legacy-absent-test");
        let _ = std::fs::remove_dir_all(&missing);
        let saved_cache = std::env::var_os("XDG_CACHE_HOME");
        let saved_config = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CACHE_HOME", missing.join("cache"));
        std::env::set_var("XDG_CONFIG_HOME", missing.join("config"));

        let removed = remove_legacy_cache_files();

        match saved_cache {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
        match saved_config {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }

        assert_eq!(removed, 0, "absent legacy dirs must be a silent no-op");
    }
}