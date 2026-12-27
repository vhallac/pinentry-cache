// Keyring diversifier: the KDF secret that binds a cached pin to this login
// session.
//
// Fail-closed rule (issue #1): there is NO un-diversified fallback. If the
// kernel keyring is unavailable or the secret cannot be created/read, every
// caller gets an Err and caching fails with a logged error.

use crate::cache_dir;
use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};
use rand::RngCore;
use std::{fs::File, io, os::fd::AsRawFd, path::Path};

pub const DIVERSIFIER_DESCRIPTION: &str = "pinentry-cache:diversifier";
pub const DIVERSIFIER_LEN: usize = 32;

struct CacheDirLock(File);

impl CacheDirLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        let file = File::open(dir)
            .map_err(|e| format!("Failed to open cache directory lock {:?}: {e}", dir))?;
        // SAFETY: `file` owns a live descriptor for the duration of this call.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if result != 0 {
            return Err(format!(
                "Failed to lock cache directory {:?}: {}",
                dir,
                io::Error::last_os_error()
            ));
        }
        Ok(Self(file))
    }
}

impl Drop for CacheDirLock {
    fn drop(&mut self) {
        // Closing the descriptor also releases the lock if explicit unlock fails.
        // SAFETY: `self.0` owns a live descriptor for the duration of this call.
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Per-login-session secret used as extra KDF input. Created once per login
/// in the user-session keyring (@u) and reused for the lifetime of the
/// session; destroyed when the last session of the user ends (logout) or on
/// reboot. A cache-directory flock serializes lookup, creation, and canonical
/// read-back across cooperating processes. Never written to disk. Returns Err
/// when @u or the key itself is unavailable — callers MUST fail closed, never
/// fall back.
pub fn get_or_create_diversifier() -> Result<Vec<u8>, String> {
    let cache_home = cache_dir::get_cache_home();
    cache_dir::ensure_cache_dir(&cache_home).map_err(|e| {
        format!(
            "Failed to prepare cache directory {:?} for keyring lock: {e}",
            cache_home
        )
    })?;

    get_or_create_diversifier_locked(
        || CacheDirLock::acquire(&cache_home),
        user_keyring,
        read_existing_key,
        add_key,
        read_existing_key,
    )
}

fn get_or_create_diversifier_locked<R, F, L, A, D, K>(
    lock: K,
    open_ring: F,
    lookup: L,
    add: A,
    read: D,
) -> Result<Vec<u8>, String>
where
    K: FnOnce() -> Result<CacheDirLock, String>,
    F: Fn() -> Result<R, KeyError>,
    L: Fn(&R) -> Result<Vec<u8>, KeyError>,
    A: Fn(&R, &[u8]) -> Result<(), KeyError>,
    D: Fn(&R) -> Result<Vec<u8>, KeyError>,
{
    let _lock = lock()?;
    get_or_create_diversifier_with(open_ring, lookup, add, read)
}

/// Core logic, parameterized by four injection seams so the fail-closed
/// boundary is genuinely falsifiable (review R1.F3 / issue1-EXT-2a):
///
/// - [open_ring] produces the user-session keyring (production: [user_keyring]).
/// - [lookup] reads an existing diversifier from it (production:
///   [read_existing_key]).
/// - [add] stores a newly generated diversifier (production: [add_key]).
/// - [read] reads the diversifier back after addition (production:
///   [read_existing_key]).
///
/// Tests inject failing accessors and assert `Err`; production always passes
/// the real implementations.
fn get_or_create_diversifier_with<R, F, L, A, D>(
    open_ring: F,
    lookup: L,
    add: A,
    read: D,
) -> Result<Vec<u8>, String>
where
    F: Fn() -> Result<R, KeyError>,
    L: Fn(&R) -> Result<Vec<u8>, KeyError>,
    A: Fn(&R, &[u8]) -> Result<(), KeyError>,
    D: Fn(&R) -> Result<Vec<u8>, KeyError>,
{
    let ring = match open_ring() {
        Ok(ring) => ring,
        // Keyring entirely unavailable → fail closed (extension 2.a).
        Err(e) => {
            return Err(format!("User-session keyring (@u) is unavailable: {e}"));
        }
    };

    match lookup(&ring) {
        Ok(secret) => {
            validate_diversifier(&secret)?;
            return Ok(secret);
        }
        Err(KeyError::KeyDoesNotExist) => {} // create below
        Err(e) => {
            // Lookup failed for a reason other than "not found" → fail
            // closed (extension 3.a), never fall back to an undiversified
            // or bogus secret.
            return Err(format!(
                "Failed to look up keyring diversifier in user keyring: {e}"
            ));
        }
    }

    let mut secret = vec![0u8; DIVERSIFIER_LEN];
    rand::thread_rng().fill_bytes(&mut secret);
    validate_diversifier(&secret)?;

    add(&ring, &secret).map_err(|e| {
        format!("Failed to create keyring diversifier \"{DIVERSIFIER_DESCRIPTION}\": {e}")
    })?;

    let stored = read(&ring).map_err(|e| {
        format!("Failed to read back keyring diversifier \"{DIVERSIFIER_DESCRIPTION}\": {e}")
    })?;
    validate_diversifier(&stored)?;
    Ok(stored)
}

fn validate_diversifier(secret: &[u8]) -> Result<(), String> {
    if secret.len() != DIVERSIFIER_LEN {
        return Err(format!(
            "Keyring diversifier must be exactly {DIVERSIFIER_LEN} bytes, got {}",
            secret.len()
        ));
    }
    Ok(())
}

fn user_keyring() -> Result<KeyRing, KeyError> {
    // Use the user keyring (@u, _uid.<n>) instead of the user-session
    // keyring. Keys added to @u are linked into the uid keyring, so every
    // process of the same uid (e.g. the user's shell) possesses them and can
    // read them; with UserSession the key stayed confined to the daemon's
    // own session keyring and was owner-view-only from outside.
    KeyRing::from_special_id(KeyRingIdentifier::User, true)
}

fn read_existing_key(ring: &KeyRing) -> Result<Vec<u8>, KeyError> {
    let key = ring.search(DIVERSIFIER_DESCRIPTION)?;
    key.read_to_vec()
}

fn add_key(ring: &KeyRing, secret: &[u8]) -> Result<(), KeyError> {
    ring.add_key(DIVERSIFIER_DESCRIPTION, secret).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        fs,
        io::ErrorKind,
        path::PathBuf,
        process::{Command, Stdio},
        rc::Rc,
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    #[derive(Default)]
    struct FakeStore {
        stored: Option<Vec<u8>>,
        add_calls: usize,
    }

    type SharedFakeStore = Rc<RefCell<FakeStore>>;

    fn fake_open(store: &SharedFakeStore) -> Result<SharedFakeStore, KeyError> {
        Ok(Rc::clone(store))
    }

    fn fake_lookup(store: &SharedFakeStore) -> Result<Vec<u8>, KeyError> {
        store
            .borrow()
            .stored
            .clone()
            .ok_or(KeyError::KeyDoesNotExist)
    }

    fn fake_add(store: &SharedFakeStore, secret: &[u8]) -> Result<(), KeyError> {
        let mut store = store.borrow_mut();
        store.add_calls += 1;
        store.stored = Some(secret.to_vec());
        Ok(())
    }

    fn fake_read(store: &SharedFakeStore) -> Result<Vec<u8>, KeyError> {
        fake_lookup(store)
    }

    fn get_with_fake(store: &SharedFakeStore) -> Result<Vec<u8>, String> {
        get_or_create_diversifier_with(|| fake_open(store), fake_lookup, fake_add, fake_read)
    }

    // claim: issue1-SC-1/3/keyring_diversifier_roundtrip_stable
    // claim text: repeated get-or-create calls reuse the exact stored
    //   32-byte diversifier.
    // scenario: Scenario: Created diversifier is reused
    //   Given a fake store with no diversifier
    //   When the diversifier is requested twice
    //   Then both calls return the same exact 32-byte stored payload
    //   And the store receives one add
    #[test]
    fn keyring_diversifier_roundtrip_stable() {
        let store = SharedFakeStore::default();
        let first = get_with_fake(&store).expect("first creation must succeed");
        let second = get_with_fake(&store).expect("second call must reuse the secret");

        assert_eq!(first, second);
        assert_eq!(first.len(), DIVERSIFIER_LEN);
        assert_eq!(store.borrow().add_calls, 1);
        assert_eq!(store.borrow().stored.as_deref(), Some(first.as_slice()));
    }

    // claim: issue1-EXT-2a/E2a/keyring_diversifier_fails_closed_when_keyring_unavailable
    // claim text: an unavailable user-session keyring returns Err without fallback.
    // scenario: Scenario: Unavailable keyring fails closed
    //   Given the user-session keyring cannot be opened
    //   When the diversifier is requested
    //   Then the request returns Err
    #[test]
    fn keyring_diversifier_fails_closed_when_keyring_unavailable() {
        let result = get_or_create_diversifier_with(
            || Err::<SharedFakeStore, _>(KeyError::PermissionDenied),
            fake_lookup,
            fake_add,
            fake_read,
        );
        let error = result.expect_err("unavailable keyring must fail closed");
        assert!(error.contains("unavailable"), "unexpected error: {error}");
    }

    // claim: issue1-SC-1/3/keyring_diversifier_lookup_returns_exact_secret
    // claim text: a valid stored keyring diversifier is returned unchanged as exactly 32 bytes.
    // scenario: Scenario: Valid stored diversifier is returned unchanged
    //   Given the user-session keyring is accessible
    //   When lookup returns a 32-byte diversifier
    //   Then the exact stored diversifier is returned
    #[test]
    fn keyring_diversifier_lookup_returns_exact_secret() {
        let stored = vec![0x42u8; DIVERSIFIER_LEN];
        let store = SharedFakeStore::default();
        store.borrow_mut().stored = Some(stored.clone());

        let result = get_with_fake(&store).expect("stored diversifier must be returned");
        assert_eq!(result, stored);
        assert_eq!(store.borrow().add_calls, 0);
    }

    // claim: issue1-EXT-3a/E3a/keyring_diversifier_rejects_invalid_lookup_lengths
    // claim text: a keyring read that returns a payload other than exactly 32 bytes fails closed.
    // scenario: Scenario: Invalid stored diversifier length fails closed
    //   Given the user-session keyring is accessible
    //   When lookup returns a 31-byte or 33-byte diversifier
    //   Then the diversifier lookup returns Err
    #[test]
    fn keyring_diversifier_rejects_invalid_lookup_lengths() {
        for len in [DIVERSIFIER_LEN - 1, DIVERSIFIER_LEN + 1] {
            let store = SharedFakeStore::default();
            store.borrow_mut().stored = Some(vec![0u8; len]);

            let result = get_with_fake(&store);
            let error = result.expect_err("invalid stored length must fail closed");
            assert!(
                error.contains("exactly 32 bytes"),
                "unexpected error for {len}-byte payload: {error}"
            );
        }
    }

    // claim: issue1-EXT-3a/E3a/keyring_diversifier_fails_closed_when_lookup_fails
    // claim text: a lookup failure other than not found returns Err without fallback.
    // scenario: Scenario: Lookup failure fails closed
    //   Given the user-session keyring is accessible
    //   When lookup fails for a reason other than not found
    //   Then the request returns Err
    #[test]
    fn keyring_diversifier_fails_closed_when_lookup_fails() {
        let store = SharedFakeStore::default();
        let result = get_or_create_diversifier_with(
            || fake_open(&store),
            |_| Err(KeyError::AccessDenied),
            fake_add,
            fake_read,
        );
        let error = result.expect_err("lookup failure must fail closed");
        assert!(
            error.contains("Failed to look up"),
            "unexpected error: {error}"
        );
    }

    // claim: issue1-EXT-2a/E2a/keyring_diversifier_fails_closed_when_add_fails
    // claim text: a failed diversifier add returns Err without fallback.
    // scenario: Scenario: Add failure fails closed
    //   Given the diversifier is absent
    //   When adding the generated diversifier fails
    //   Then the request returns Err
    #[test]
    fn keyring_diversifier_fails_closed_when_add_fails() {
        let store = SharedFakeStore::default();
        let result = get_or_create_diversifier_with(
            || fake_open(&store),
            fake_lookup,
            |_, _| Err(KeyError::QuotaExceeded),
            fake_read,
        );
        let error = result.expect_err("add failure must fail closed");
        assert!(
            error.contains("Failed to create"),
            "unexpected error: {error}"
        );
    }

    // claim: issue1-EXT-3a/E3a/keyring_diversifier_fails_closed_when_readback_fails
    // claim text: a diversifier read-back failure returns Err without fallback.
    // scenario: Scenario: Readback failure fails closed
    //   Given the diversifier was added successfully
    //   When reading it back fails
    //   Then the request returns Err
    #[test]
    fn keyring_diversifier_fails_closed_when_readback_fails() {
        let store = SharedFakeStore::default();
        let result = get_or_create_diversifier_with(
            || fake_open(&store),
            fake_lookup,
            fake_add,
            |_| Err(KeyError::AccessDenied),
        );
        let error = result.expect_err("read-back failure must fail closed");
        assert!(
            error.contains("Failed to read back"),
            "unexpected error: {error}"
        );
    }

    // claim: issue1-SC-1/3/keyring_diversifier_read_path_returns_exact_secret
    // claim text: the post-add read path returns the exact stored 32-byte diversifier.
    // scenario: Scenario: Readback returns exact secret
    //   Given the diversifier was added successfully
    //   When readback returns a known 32-byte payload
    //   Then the exact readback payload is returned
    #[test]
    fn keyring_diversifier_read_path_returns_exact_secret() {
        let store = SharedFakeStore::default();
        let expected = vec![0x5au8; DIVERSIFIER_LEN];
        let readback = expected.clone();
        let result = get_or_create_diversifier_with(
            || fake_open(&store),
            fake_lookup,
            fake_add,
            move |_| Ok(readback.clone()),
        );

        assert_eq!(
            result.expect("valid read-back payload must be returned"),
            expected
        );
    }

    // claim: issue1-SC-1/3/keyring_diversifier_rejects_invalid_readback_lengths
    // claim text: a read-back payload other than exactly 32 bytes returns Err.
    // scenario: Scenario: Invalid readback diversifier length fails closed
    //   Given the diversifier was added successfully
    //   When readback returns a 31-byte or 33-byte payload
    //   Then the request returns Err
    #[test]
    fn keyring_diversifier_rejects_invalid_readback_lengths() {
        for len in [DIVERSIFIER_LEN - 1, DIVERSIFIER_LEN + 1] {
            let store = SharedFakeStore::default();
            let result = get_or_create_diversifier_with(
                || fake_open(&store),
                fake_lookup,
                fake_add,
                move |_| Ok(vec![0u8; len]),
            );
            let error = result.expect_err("invalid read-back length must fail closed");
            assert!(
                error.contains("exactly 32 bytes"),
                "unexpected error for {len}-byte read-back payload: {error}"
            );
        }
    }

    const CHILD_ID_ENV: &str = "PINENTRY_CACHE_TEST_CHILD_ID";
    const CHILD_DIR_ENV: &str = "PINENTRY_CACHE_TEST_CHILD_DIR";
    const CONCURRENCY_TEST: &str =
        "keyring::tests::keyring_diversifier_concurrent_processes_share_one_secret";
    const CANONICAL_SECRET: [u8; DIVERSIFIER_LEN] = [0xa5; DIVERSIFIER_LEN];

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock must be after epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "pinentry-cache-keyring-test-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create disposable test directory");
            cache_dir::ensure_cache_dir(&path).expect("secure test directory");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn wait_for(path: &Path, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        true
    }

    fn file_lookup(path: &Path) -> Result<Vec<u8>, KeyError> {
        match fs::read(path) {
            Ok(secret) => Ok(secret),
            Err(e) if e.kind() == ErrorKind::NotFound => Err(KeyError::KeyDoesNotExist),
            Err(_) => Err(KeyError::AccessDenied),
        }
    }

    fn file_add(dir: &Path, id: u8, secret: &[u8]) -> Result<(), KeyError> {
        let other = if id == 0 { 1 } else { 0 };
        fs::write(dir.join(format!("add-attempt-{id}")), b"").expect("publish add attempt");
        wait_for(
            &dir.join(format!("add-attempt-{other}")),
            Duration::from_secs(1),
        );

        // Without the outer lock, both processes miss and pass the barrier.
        // Process 1 waits for process 0's canonical read-back before adding,
        // forcing the two callers to return different generated payloads.
        if id == 1 && !wait_for(&dir.join("result-0"), Duration::from_secs(5)) {
            panic!("first process did not publish its result");
        }

        let temporary = dir.join(format!("store-{id}.tmp"));
        fs::write(&temporary, secret).expect("write fake store temporary file");
        fs::rename(&temporary, dir.join("store")).expect("publish fake store");
        fs::write(dir.join(format!("add-{id}")), b"").expect("record fake add");
        Ok(())
    }

    fn run_concurrency_child(id: u8) {
        let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child directory"));
        let store = dir.join("store");
        let result = get_or_create_diversifier_locked(
            || CacheDirLock::acquire(&dir),
            || Ok(store.clone()),
            |path| file_lookup(path),
            |_, secret| file_add(&dir, id, secret),
            |path| {
                if id == 0 {
                    fs::write(path, CANONICAL_SECRET).expect("publish canonical secret");
                    Ok(CANONICAL_SECRET.to_vec())
                } else {
                    file_lookup(path)
                }
            },
        );
        let secret = result.unwrap_or_else(|e| panic!("process {id} failed: {e}"));
        fs::write(dir.join(format!("result-{id}")), secret).expect("publish child result");
    }

    fn run_concurrency_parent() {
        let dir = TestDir::new();
        let spawn_child = |id: u8| {
            Command::new(std::env::current_exe().expect("current test executable"))
                .args([CONCURRENCY_TEST, "--exact", "--nocapture"])
                .env(CHILD_ID_ENV, id.to_string())
                .env(CHILD_DIR_ENV, &dir.0)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn concurrency child")
        };

        // Fix acquisition order: process 0 reaches the fake add barrier before
        // process 1 starts, whether or not the outer lock is present.
        let first = spawn_child(0);
        assert!(
            wait_for(&dir.0.join("add-attempt-0"), Duration::from_secs(5)),
            "first process did not reach fake add"
        );
        let second = spawn_child(1);
        let children = vec![(0, first), (1, second)];

        for (id, child) in children {
            let output = child
                .wait_with_output()
                .expect("wait for concurrency child");
            assert!(
                output.status.success(),
                "process {id} failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let first = fs::read(dir.0.join("result-0")).expect("read first result");
        let second = fs::read(dir.0.join("result-1")).expect("read second result");
        assert_eq!(first, CANONICAL_SECRET.to_vec());
        assert_eq!(first, second, "processes returned different secrets");
        assert_eq!(first.len(), DIVERSIFIER_LEN);
        assert!(
            !dir.0.join("add-1").exists(),
            "second process added instead of reusing the stored secret"
        );
    }

    // claim: issue1-SC-1/3/keyring_diversifier_concurrent_processes_share_one_secret
    // claim text: cooperating processes in one login session return the same
    //   exact canonical 32-byte diversifier and only one process adds it.
    // scenario: Scenario: Concurrent first use shares one diversifier
    //   Given two processes share an empty fake keyring and cache-directory lock
    //   When both request the diversifier concurrently
    //   Then both return the same exact canonical 32-byte payload
    //   And the fake keyring receives one add
    #[test]
    fn keyring_diversifier_concurrent_processes_share_one_secret() {
        if let Ok(id) = std::env::var(CHILD_ID_ENV) {
            let id = id.parse::<u8>().expect("numeric child id");
            run_concurrency_child(id);
        } else {
            run_concurrency_parent();
        }
    }

    // claim: issue1-EXT-2a/E2a/keyring_diversifier_fails_closed_when_lock_fails
    // claim text: a cache-directory lock failure returns Err without opening
    //   the user-session keyring.
    // scenario: Scenario: Cache-directory lock failure fails closed
    //   Given the cache-directory lock cannot be acquired
    //   When the diversifier is requested
    //   Then the request returns Err without opening the keyring
    #[test]
    fn keyring_diversifier_fails_closed_when_lock_fails() {
        let result = get_or_create_diversifier_locked(
            || Err("injected lock failure".to_string()),
            || -> Result<SharedFakeStore, KeyError> {
                panic!("keyring must not open when lock acquisition fails")
            },
            fake_lookup,
            fake_add,
            fake_read,
        );
        let error = result.expect_err("lock failure must fail closed");
        assert!(
            error.contains("injected lock failure"),
            "unexpected error: {error}"
        );
    }
}
