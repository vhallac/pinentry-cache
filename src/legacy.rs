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
use std::path::{Path, PathBuf};

/// Legacy directory name used by historical versions of the cache root.
const LEGACY_DIR_NAME: &str = "pinentry-cache";

/// The live configuration file name, exactly as `config.rs::config_files()`
/// resolves it via the xdg crate. Never removed by the legacy sweep (F1):
/// `$XDG_CONFIG_HOME/pinentry-cache` doubles as the config directory.
const LIVE_CONFIG_FILE: &str = "config.toml";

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

/// Enumerate every *historical* location that could hold pre-xdg cache
/// entries (issue #1, "Legacy cleanup"):
///
/// - `$XDG_CACHE_HOME/pinentry-cache`, **only** when `XDG_CACHE_HOME` is
///   explicitly set: versions up to `ec47e4e` honored that variable, while
///   the current (xdg-based) layout ignores it there — so anything found
///   under an explicit `XDG_CACHE_HOME` is genuinely legacy.
/// - `$HOME/.config/pinentry-cache`: the pre-xdg fallback root
///   (`${XDG_CACHE_HOME:-$HOME/.config}`). When `XDG_CONFIG_HOME` points at
///   `$HOME/.config` this location doubles as the live config directory, so
///   the sweep removes cache-shaped files only and never the live
///   `config.toml` (F1).
///
/// The current cache location (`$HOME/.cache/pinentry-cache` when
/// `XDG_CACHE_HOME` is unset — what the xdg crate produces) is deliberately
/// NOT swept: it holds live entries of the running version (F2). No release
/// ever wrote there; issue #1's description of it as a legacy location is
/// inaccurate.
pub fn legacy_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if std::env::var_os("XDG_CACHE_HOME").is_some_and(|v| !v.is_empty()) {
        // Explicit XDG_CACHE_HOME: the old app honored it, the current one
        // does not → whatever sits here is historical content.
        if let Some(dir) = xdg_base("XDG_CACHE_HOME", ".cache") {
            dirs.push(dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        // Pre-xdg fallback root: $HOME/.config/pinentry-cache (the old app's
        // default when XDG_CACHE_HOME is unset). Files-only sweep; never
        // remove the directory itself. This location doubles as the live
        // config directory when XDG_CONFIG_HOME points at $HOME/.config, so
        // the shape match below is what keeps live data safe.
        dirs.push(Path::new(&home).join(".config").join(LEGACY_DIR_NAME));
    }
    dirs
}

/// True when [name] looks like a percent-encoded cache entry produced by the
/// legacy naming scheme (`utf8_percent_encode(keyinfo, NON_ALPHANUMERIC)`,
/// introduced in 2ee057a): at least one `%` followed by two hex digits.
///
/// This shape match excludes the live `config.toml` (no `%`), directories,
/// and unrelated files. Trade-off (see .todo/findings.md): cache entries
/// from the plain-name era (4f44561..2ee057a^) are indistinguishable from
/// user files by shape and are deliberately left behind — the blocking risk
/// of deleting live data outweighs sweeping a handful of ancient files.
fn is_legacy_cache_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Startup cleanup (issue #1, "Legacy cleanup"): remove historical cache
/// files from the legacy locations enumerated by [legacy_dirs]. Only regular
/// files whose names match the legacy percent-encoded cache-entry shape are
/// removed; the live `config.toml`, subdirectories, and everything outside
/// the enumerated locations are untouched. Each removal is logged. Missing
/// directories are skipped silently; per-file failures are logged and do not
/// abort startup. Returns the number of files removed.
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
                    warn!(
                        "Legacy cache cleanup: cannot stat {:?}: {e}",
                        path.display()
                    );
                    continue;
                }
            };
            if !meta.is_file() {
                continue;
            }
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => continue,
            };
            // Never touch the live configuration file (F1), and only remove
            // legacy-shaped cache entries (F2 safety).
            if name == LIVE_CONFIG_FILE || !is_legacy_cache_name(name) {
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

    // Serialize env mutation: process-global XDG vars (same hazard class as
    // cache.rs tests).
    static LOCK: Mutex<()> = Mutex::new(());

    /// Run [f] with XDG_CACHE_HOME / XDG_CONFIG_HOME / HOME pointed at
    /// throwaway values; restores the previous environment afterwards (even
    /// when [f] panics).
    fn with_sandbox_env<F: FnOnce()>(f: F) {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved_cache = std::env::var_os("XDG_CACHE_HOME");
        let saved_config = std::env::var_os("XDG_CONFIG_HOME");
        let saved_home = std::env::var_os("HOME");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        match saved_cache {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
        match saved_config {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        match saved_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
    }

    fn sandbox_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "pinentry-cache-legacy-test-{tag}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("seed sandbox");
        root
    }

    // claim: issue1-GUAR — legacy cache locations are emptied on first start.
    // Historical files are removed from BOTH legacy shapes: an explicit
    // $XDG_CACHE_HOME override (old-app location) and the pre-xdg fallback
    // $HOME/.config/pinentry-cache. Percent-encoded names only.
    #[test]
    fn legacy_cleanup_removes_historical_files() {
        let root = sandbox_root("removes");
        let cache_home = root.join("cache");
        let config_home = root.join("config");
        let home = root.join("home");
        std::fs::create_dir_all(cache_home.join(LEGACY_DIR_NAME)).expect("seed cache legacy dir");
        std::fs::create_dir_all(home.join(".config").join(LEGACY_DIR_NAME))
            .expect("seed config legacy dir");

        // Seed: percent-encoded cache filenames (possibly plaintext pins),
        // plus a subdirectory that the flat-layout cleanup must NOT recurse into.
        let seeded = [
            cache_home.join(LEGACY_DIR_NAME).join("some%2Fkey"),
            cache_home.join(LEGACY_DIR_NAME).join("%2Fanother-key"),
            home.join(".config").join(LEGACY_DIR_NAME).join("stale%2Fentry"),
        ];
        for f in &seeded {
            std::fs::write(f, b"plaintext-pin-or-ciphertext").expect("seed file");
        }
        let subdir = cache_home.join(LEGACY_DIR_NAME).join("subdir");
        std::fs::create_dir(&subdir).expect("seed subdir");
        let subdir_file = subdir.join("nested");
        std::fs::write(&subdir_file, b"should survive").expect("seed nested file");

        with_sandbox_env(|| {
            std::env::set_var("XDG_CACHE_HOME", &cache_home);
            std::env::set_var("XDG_CONFIG_HOME", &config_home);
            std::env::set_var("HOME", &home);

            let removed = remove_legacy_cache_files();

            assert_eq!(removed, 3, "all three legacy files must be removed");
            for f in &seeded {
                assert!(!f.exists(), "legacy file {:?} must be gone", f);
            }
            // Flat layout: subdirectory contents untouched.
            assert!(subdir_file.exists(), "subdirectory must not be recursed into");
        });

        std::fs::remove_dir_all(&root).ok();
    }

    // Regression guard for R1.F1/F2: the sweep must never destroy live data.
    // Scenario mirrors a real desktop layout with XDG_CACHE_HOME unset:
    //   - live config: $HOME/.config/pinentry-cache/config.toml (also the
    //     pre-xdg cache fallback dir — same directory)
    //   - current cache entries: $HOME/.cache/pinentry-cache (xdg layout)
    //   - historical leftovers: percent-encoded files in the fallback dir
    // The config and current entries must survive; only the shaped legacy
    // files are removed.
    #[test]
    fn legacy_cleanup_never_touches_live_config_or_current_cache() {
        let root = sandbox_root("live-safe");
        let home = root.join("home");
        let config_prefix = home.join(".config").join(LEGACY_DIR_NAME);
        let current_cache = home.join(".cache").join(LEGACY_DIR_NAME);
        std::fs::create_dir_all(&config_prefix).expect("seed config prefix dir");
        std::fs::create_dir_all(&current_cache).expect("seed current cache");

        // Live config inside the fallback dir — must survive (F1).
        let live_config = config_prefix.join(LIVE_CONFIG_FILE);
        std::fs::write(&live_config, b"pinentry_program = \"/usr/bin/pinentry\"\n")
            .expect("seed config");
        // Current-layout cache entry — must survive (F2).
        let current_entry = current_cache.join("ssh%3Akey@example");
        std::fs::write(&current_entry, b"current-layout-entry").expect("seed entry");

        // Historical leftovers in the fallback dir — must go.
        let legacy_entry = config_prefix.join("legacy%2Fentry");
        std::fs::write(&legacy_entry, b"plaintext-pin").expect("seed legacy");

        with_sandbox_env(|| {
            std::env::remove_var("XDG_CACHE_HOME");
            std::env::set_var("HOME", &home);

            let removed = remove_legacy_cache_files();

            assert_eq!(removed, 1, "only the shaped legacy file may be removed");
            assert!(live_config.exists(), "live config.toml must survive (F1)");
            assert!(
                current_entry.exists(),
                "current-layout cache entry must survive (F2)"
            );
            assert!(!legacy_entry.exists(), "historical file must be removed");
        });

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn legacy_cleanup_skips_missing_dirs() {
        let root = sandbox_root("absent");
        let missing = root.join("absent-tree");

        with_sandbox_env(|| {
            std::env::set_var("XDG_CACHE_HOME", missing.join("cache"));
            std::env::set_var("XDG_CONFIG_HOME", missing.join("config"));
            std::env::set_var("HOME", &missing.join("home"));

            let removed = remove_legacy_cache_files();

            assert_eq!(removed, 0, "absent legacy dirs must be a silent no-op");
        });

        std::fs::remove_dir_all(&root).ok();
    }
}