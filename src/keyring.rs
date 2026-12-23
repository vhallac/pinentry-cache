// Keyring diversifier: the KDF secret that binds a cached pin to this login
// session.
//
// Fail-closed rule (issue #1): there is NO un-diversified fallback. If the
// kernel keyring is unavailable or the secret cannot be created/read, every
// caller gets an Err and caching fails with a logged error.

use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};
use rand::RngCore;

pub const DIVERSIFIER_DESCRIPTION: &str = "pinentry-cache:diversifier";
pub const DIVERSIFIER_LEN: usize = 32;

/// Per-login-session secret used as extra KDF input. Created once per login
/// in the user-session keyring (@u) and reused for the lifetime of the
/// session; destroyed when the last session of the user ends (logout) or on
/// reboot. Never written to disk. Returns Err when @u or the key itself is
/// unavailable — callers MUST fail closed, never fall back.
pub fn get_or_create_diversifier() -> Result<Vec<u8>, String> {
    get_or_create_diversifier_with(
        user_keyring,
        read_existing_key,
        add_key,
        read_existing_key,
    )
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
        format!(
            "Failed to read back keyring diversifier \"{DIVERSIFIER_DESCRIPTION}\": {e}"
        )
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
    // The user-session keyring persists across processes within a login
    // session but is destroyed at logout and on reboot — exactly the scope
    // we want for a per-login-session secret. Create it if the session has
    // none yet.
    KeyRing::from_special_id(KeyRingIdentifier::UserSession, true)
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
    use std::{cell::RefCell, rc::Rc};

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
        get_or_create_diversifier_with(
            || fake_open(store),
            fake_lookup,
            fake_add,
            fake_read,
        )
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
        assert!(error.contains("Failed to look up"), "unexpected error: {error}");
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
        assert!(error.contains("Failed to create"), "unexpected error: {error}");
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
        assert!(error.contains("Failed to read back"), "unexpected error: {error}");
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
}
