use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const CACHE_DIR_MODE: u32 = 0o700;

/// Return the application cache directory without creating it.
pub fn get_cache_home() -> PathBuf {
    xdg::BaseDirectories::with_prefix("pinentry-cache")
        .expect("Failed to resolve cache directory")
        .get_cache_home()
}

/// Return a cache file path without creating any directories.
pub fn get_cache_file<P: AsRef<Path>>(path: P) -> PathBuf {
    xdg::BaseDirectories::with_prefix("pinentry-cache")
        .expect("Failed to resolve cache directory")
        .get_cache_file(path)
}

/// Create [dir] recursively with owner-only permissions and correct an
/// existing directory's mode before a cache write or keyring diversifier creation.
pub fn ensure_cache_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(CACHE_DIR_MODE);
    builder.create(dir)?;

    let metadata = fs::metadata(dir)?;
    let mode = metadata.permissions().mode() & 0o7777;
    if mode != CACHE_DIR_MODE {
        log::info!("Setting cache directory {:?} mode from {mode:o} to {CACHE_DIR_MODE:o}", dir);
        let mut permissions = metadata.permissions();
        permissions.set_mode(CACHE_DIR_MODE);
        fs::set_permissions(dir, permissions)?;
    }
    Ok(())
}
