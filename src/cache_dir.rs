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

/// Create [dir] and any missing ancestors with owner-only permissions.
/// Each new ancestor is made traversable before its child is created;
/// pre-existing ancestors are left unchanged except for [dir] itself.
pub fn ensure_cache_dir(dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::metadata(ancestor) {
            Ok(metadata) => {
                if !metadata.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("Cache path {ancestor:?} is not a directory"),
                    ));
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(ancestor);
            }
            Err(error) => return Err(error),
        }
    }

    let mut builder = fs::DirBuilder::new();
    builder.recursive(false).mode(CACHE_DIR_MODE);
    for path in missing.into_iter().rev() {
        match builder.create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // A competing creator may have won the race for a path that
                // was initially missing; verify it before descending.
            }
            Err(error) => return Err(error),
        }

        let metadata = fs::metadata(path)?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("Cache path {path:?} is not a directory"),
            ));
        }
        let mut permissions = metadata.permissions();
        permissions.set_mode(CACHE_DIR_MODE);
        fs::set_permissions(path, permissions)?;
    }

    let metadata = fs::metadata(dir)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("Cache path {dir:?} is not a directory"),
        ));
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode != CACHE_DIR_MODE {
        log::info!(
            "Setting cache directory {:?} mode from {mode:o} to {CACHE_DIR_MODE:o}",
            dir
        );
        let mut permissions = metadata.permissions();
        permissions.set_mode(CACHE_DIR_MODE);
        fs::set_permissions(dir, permissions)?;
    }
    Ok(())
}
