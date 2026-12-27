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

/// Name of the cache root directory, as old versions resolved it (the old
/// fallback root was `${XDG_CACHE_HOME:-$HOME/.config}/pinentry-cache`).
/// The directory itself is not legacy and is never removed; only the
/// legacy-named *files* inside it are.
const CACHE_DIR_NAME: &str = "pinentry-cache";

/// The live configuration file name, exactly as `config.rs::config_files()`
/// resolves it via the xdg crate. Never removed by the sweep:
/// `$XDG_CONFIG_HOME/pinentry-cache` doubles as the config directory.
const LIVE_CONFIG_FILE: &str = "config.toml";

/// Enumerate the historical config and XDG cache directories that can hold
/// legacy-named cache files (issue #1, "Legacy cleanup").
///
/// The historical fallback root is `$HOME/.config/pinentry-cache`. The XDG
/// cache home is `$HOME/.cache/pinentry-cache` by default, or
/// `$XDG_CACHE_HOME/pinentry-cache` when explicitly set. Directories
/// themselves are never removed; only regular files accepted by the
/// unversioned legacy matcher are removed. Versioned `v1-` entries and the
/// live `config.toml` survive.
pub fn cache_file_locations() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(Path::new(&home).join(".config").join(CACHE_DIR_NAME));
    }
    dirs.push(crate::cache_dir::get_cache_home());
    dirs
}

/// True when [name] is exactly in the legacy cache-entry naming scheme AND
/// contains at least one valid percent escape: `utf8_percent_encode(keyinfo,
/// NON_ALPHANUMERIC)` (introduced in 2ee057a), i.e. non-alphanumeric
/// characters encoded as `%hh` (uppercase hex digits) and the rest as plain
/// ASCII letters/digits. Whole-name match — not a substring scan — so names
/// that merely contain a stray `%hh` sequence are not matched.
///
/// The ≥1-escape requirement protects pure-alphanumerics: every alphanumeric
/// string trivially satisfies the encoding alphabet, so without an escape a
/// user file like `gpg` or `backup1` living in `$HOME/.config/pinentry-cache`
/// would be swept (review R3.F1). Real legacy entries always encode at least
/// one non-alphanumeric character of their keyinfo, so requiring one escape
/// keeps them removable while making alnum-only names unmatchable.
///
/// Live entries of the current version carry the `v1-` version prefix
/// (`cache.rs::cache_file_path`), so they can never be confused with this
/// pattern. Trade-off: cache entries from the plain-name era
/// (4f44561..2ee057a^) are indistinguishable from user files by shape and
/// are deliberately left behind — the risk of deleting user files outweighs
/// sweeping a handful of ancient files.
fn is_legacy_cache_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut saw_escape = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return false;
                }
                if !bytes[i + 1].is_ascii_hexdigit() || !bytes[i + 2].is_ascii_hexdigit() {
                    return false;
                }
                saw_escape = true;
                i += 3;
            }
            c if c.is_ascii_alphanumeric() => i += 1,
            // Any other byte would have been percent-encoded by the legacy
            // scheme, so it cannot occur in a legacy-named cache entry.
            _ => return false,
        }
    }
    saw_escape
}

/// Startup cleanup (issue #1, "Legacy cleanup"): remove legacy-named cache
/// files from the cache locations enumerated by [cache_file_locations]. Only
/// regular files whose names match the legacy naming scheme are removed; the
/// live `config.toml`, subdirectories, and everything outside the enumerated
/// locations are untouched. Each removal is logged. Missing directories are
/// skipped silently; per-file failures are logged and do not abort startup.
/// Returns the number of files removed.
pub fn remove_legacy_cache_files() -> usize {
    let mut removed = 0usize;
    for dir in cache_file_locations() {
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
            // Never touch the live configuration file, and only remove
            // names in the exact legacy cache-entry scheme.
            if name == LIVE_CONFIG_FILE || !is_legacy_cache_name(name) {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    info!("Removed legacy cache file {:?}", path);
                    removed += 1;
                }
                Err(e) => warn!("Legacy cache cleanup: cannot remove {:?}: {e}", path),
            }
        }
    }
    if removed > 0 {
        info!("Legacy cache cleanup complete: {removed} legacy cache file(s) removed");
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

    // claim: issue1-GUAR — legacy-named cache files are removed on first
    // start from historical config and XDG cache locations. Exactly the
    // unversioned legacy-named files are removed; directories, config.toml,
    // and v1- entries survive.
    #[test]
    fn legacy_cleanup_removes_legacy_files() {
        let root = sandbox_root("removes");
        let config_home = root.join("config");
        let home = root.join("home");
        let fallback_dir = home.join(".config").join(CACHE_DIR_NAME);
        std::fs::create_dir_all(&fallback_dir).expect("seed fallback dir");

        // Seed: percent-encoded cache filenames (possibly plaintext pins),
        // plus a subdirectory that the flat-layout cleanup must NOT recurse into.
        let seeded = [
            fallback_dir.join("some%2Fkey"),
            fallback_dir.join("%2Fanother%2Dkey"),
            fallback_dir.join("stale%2Fentry"),
        ];
        for f in &seeded {
            std::fs::write(f, b"plaintext-pin-or-ciphertext").expect("seed file");
        }
        let subdir = fallback_dir.join("subdir");
        std::fs::create_dir(&subdir).expect("seed subdir");
        let subdir_file = subdir.join("nested");
        std::fs::write(&subdir_file, b"should survive").expect("seed nested file");

        with_sandbox_env(|| {
            std::env::set_var("XDG_CONFIG_HOME", &config_home);
            std::env::set_var("XDG_CACHE_HOME", root.join("missing-xdg-cache"));
            std::env::set_var("HOME", &home);

            let removed = remove_legacy_cache_files();

            assert_eq!(removed, 3, "all three legacy files must be removed");
            for f in &seeded {
                assert!(!f.exists(), "legacy file {:?} must be gone", f);
            }
            // The directory itself is not legacy and must survive.
            assert!(
                fallback_dir.exists(),
                "the cache directory itself must be kept"
            );
            // Flat layout: subdirectory contents untouched.
            assert!(
                subdir_file.exists(),
                "subdirectory must not be recursed into"
            );
        });

        std::fs::remove_dir_all(&root).ok();
    }

    // Regression guard for R1.F1/F2 and R4.F2: the sweep must remove only
    // old unversioned entries without destroying live data or user files.
    // Scenario mirrors a real desktop layout with XDG_CACHE_HOME unset:
    //   - live config: $HOME/.config/pinentry-cache/config.toml (same dir as
    //     the pre-xdg cache fallback)
    //   - current-layout cache entries: $HOME/.cache/pinentry-cache with the
    //     v1- version prefix (versioned names are shape-distinct from legacy)
    //   - legacy leftovers in both the fallback and default XDG cache dirs
    //   - an unrelated user file whose name merely contains a %hh sequence
    // Only the legacy-named files may be removed.
    // claim: R4.F2/issue1-GUAR/legacy_cleanup_never_touches_live_config_current_cache_or_user_files
    // claim text: cleanup removes old unversioned entries from the historical
    //   config and default XDG cache directories while preserving live config,
    //   every v1- entry, and unrelated user files.
    // scenario: Scenario: Legacy cleanup preserves live and unrelated files
    //   Given old entries in the fallback and default XDG cache directories
    //   And live config, v1- entries, and an unrelated user file
    //   When startup cleanup runs
    //   Then only the old unversioned entries are removed
    #[test]
    fn legacy_cleanup_never_touches_live_config_current_cache_or_user_files() {
        let root = sandbox_root("live-safe");
        let home = root.join("home");
        let config_prefix = home.join(".config").join(CACHE_DIR_NAME);
        let current_cache = home.join(".cache").join(CACHE_DIR_NAME);
        std::fs::create_dir_all(&config_prefix).expect("seed config prefix dir");
        std::fs::create_dir_all(&current_cache).expect("seed current cache");

        // Live config inside the fallback dir — must survive.
        let live_config = config_prefix.join(LIVE_CONFIG_FILE);
        std::fs::write(&live_config, b"pinentry_program = \"/usr/bin/pinentry\"\n")
            .expect("seed config");
        // Current-layout cache entry (versioned name) — must survive.
        let current_entry = current_cache.join("v1-ssh%3Akey%40example");
        std::fs::write(&current_entry, b"current-layout-entry").expect("seed entry");
        // An old unversioned entry in the default XDG cache dir — must go.
        let default_xdg_legacy = current_cache.join("default%2Flegacy");
        std::fs::write(&default_xdg_legacy, b"plaintext-pin").expect("seed default XDG legacy");
        // A versioned entry sitting in the fallback dir — must also survive:
        // only un-versioned legacy names are removed.
        let versioned_in_fallback = config_prefix.join("v1-ssh%3Akey%40example");
        std::fs::write(&versioned_in_fallback, b"versioned").expect("seed versioned");

        // Legacy leftovers in the fallback dir — must go.
        let legacy_entry = config_prefix.join("legacy%2Fentry");
        std::fs::write(&legacy_entry, b"plaintext-pin").expect("seed legacy");

        // Unrelated user file with a stray %hh sequence in its name — must
        // survive: the legacy match is whole-name, not a substring scan.
        let user_file = config_prefix.join("notes backup 50% off");
        std::fs::write(&user_file, b"my notes").expect("seed user file");

        with_sandbox_env(|| {
            std::env::remove_var("XDG_CACHE_HOME");
            std::env::set_var("HOME", &home);

            let removed = remove_legacy_cache_files();

            assert_eq!(removed, 2, "both legacy-named files must be removed");
            assert!(live_config.exists(), "live config.toml must survive");
            assert!(
                current_entry.exists(),
                "current-layout (v1-) cache entry must survive"
            );
            assert!(
                versioned_in_fallback.exists(),
                "versioned entry in the fallback dir must survive"
            );
            assert!(user_file.exists(), "unrelated user file must survive");
            assert!(
                !legacy_entry.exists(),
                "fallback legacy file must be removed"
            );
            assert!(
                !default_xdg_legacy.exists(),
                "default XDG legacy file must be removed"
            );
        });

        std::fs::remove_dir_all(&root).ok();
    }

    // Regression guard for R4.F2: an explicit XDG cache home is swept, but
    // only unversioned legacy names are removed. Versioned entries and
    // config.toml survive.
    // claim: R4.F2/issue1-GUAR/legacy_cleanup_removes_old_xdg_cache_home_entries
    // claim text: cleanup removes old unversioned entries from an explicit XDG
    //   cache home while preserving every v1- entry and config.toml.
    // scenario: Scenario: Explicit XDG legacy cleanup preserves live entries
    //   Given an old entry, a v1- entry, and config.toml in an explicit XDG
    //   cache home
    //   When startup cleanup runs
    //   Then only the old unversioned entry is removed
    #[test]
    fn legacy_cleanup_removes_old_xdg_cache_home_entries() {
        let root = sandbox_root("xdg-cache-home");
        let cache_home = root.join("cache");
        let config_home = root.join("config");
        let home = root.join("home");
        let xdg_cache_dir = cache_home.join(CACHE_DIR_NAME);
        std::fs::create_dir_all(&xdg_cache_dir).expect("seed xdg cache dir");
        std::fs::create_dir_all(home.join(".config")).expect("seed home");

        let versioned_entry = xdg_cache_dir.join("v1-ssh%3Akey%40example");
        let old_shape_entry = xdg_cache_dir.join("ssh%3Akey%40example");
        let live_config = xdg_cache_dir.join(LIVE_CONFIG_FILE);
        for f in [&versioned_entry, &old_shape_entry, &live_config] {
            std::fs::write(f, b"live-or-legacy-content").expect("seed entry");
        }

        with_sandbox_env(|| {
            std::env::set_var("XDG_CACHE_HOME", &cache_home);
            std::env::set_var("XDG_CONFIG_HOME", &config_home);
            std::env::set_var("HOME", &home);

            let removed = remove_legacy_cache_files();

            assert_eq!(removed, 1, "only the old unversioned entry must be removed");
            assert!(versioned_entry.exists(), "versioned entry must survive");
            assert!(!old_shape_entry.exists(), "old-shape entry must be removed");
            assert!(live_config.exists(), "config.toml must survive");
        });

        std::fs::remove_dir_all(&root).ok();
    }

    // Whole-name legacy pattern: only exact legacy-scheme names with at least
    // one %hh escape match; names that merely contain a stray %hh sequence,
    // or that are purely alphanumeric, do not.
    #[test]
    fn legacy_name_match_is_exact_not_substring() {
        // Exact legacy-scheme names (percent-encoded + alphanumerics).
        assert!(is_legacy_cache_name("ssh%3Akey%40example"));
        assert!(is_legacy_cache_name("%2Fanother%2Dkey"));
        assert!(is_legacy_cache_name("a%20b"));
        // Not the legacy scheme.
        assert!(!is_legacy_cache_name(""), "empty name");
        assert!(!is_legacy_cache_name("config.toml"), "plain name");
        assert!(
            !is_legacy_cache_name("v1-ssh%3Akey%40example"),
            "versioned name"
        );
        assert!(
            !is_legacy_cache_name("notes backup 50% off"),
            "stray sequence"
        );
        assert!(
            !is_legacy_cache_name("50% off"),
            "stray sequence with space"
        );
        assert!(!is_legacy_cache_name("truncated%2"), "short escape");
        assert!(!is_legacy_cache_name("bad%2Gescape"), "non-hex escape");
        assert!(
            !is_legacy_cache_name("under_score%2Fkey"),
            "underscore is encoded in the legacy scheme"
        );
        // Pure-alphanumeric names are valid per the encoding alphabet but
        // carry no escape → must never match (R3.F1: user files such as
        // 'gpg' or 'backup1' could otherwise be swept from the config dir).
        assert!(!is_legacy_cache_name("gpg"), "pure-alnum name");
        assert!(
            !is_legacy_cache_name("backup1"),
            "pure-alnum name with digit"
        );
        assert!(!is_legacy_cache_name("2024"), "pure-digit name");
        assert!(!is_legacy_cache_name("README"), "pure-alnum uppercase name");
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

            assert_eq!(removed, 0, "absent cache dirs must be a silent no-op");
        });

        std::fs::remove_dir_all(&root).ok();
    }
}
