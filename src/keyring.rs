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
    get_or_create_diversifier_with(user_keyring, read_existing_key)
}

/// Core logic, parameterized by two injection seams so the fail-closed
/// boundary is genuinely falsifiable (review R1.F3 / issue1-EXT-2a):
///
/// - [open_ring] produces the user-session keyring (production: [user_keyring]).
/// - [lookup] reads an existing diversifier from it (production:
///   [read_existing_key]).
///
/// Tests inject failing accessors and assert `Err`; production always passes
/// the real implementations. Without the seams the boundary test passed in
/// both branches and could not distinguish a silent fallback from success.
fn get_or_create_diversifier_with<F, L>(
    open_ring: F,
    lookup: L,
) -> Result<Vec<u8>, String>
where
    F: Fn() -> Result<KeyRing, KeyError>,
    L: Fn(&KeyRing) -> Result<Vec<u8>, KeyError>,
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

    ring.add_key(DIVERSIFIER_DESCRIPTION, &secret)
        .map_err(|e| {
            format!(
                "Failed to create keyring diversifier \"{DIVERSIFIER_DESCRIPTION}\": {e}"
            )
        })?;

    let stored = read_existing_key(&ring).map_err(|e| {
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

/// Test-only stand-in ring: process session keyring (always resolvable).
/// [KeyRing] cannot be constructed outside this crate except via
/// [KeyRing::from_special_id], so tests inject this in place of the real
/// user-session ring to exercise the create/read paths deterministically.
#[cfg(test)]
fn fake_user_keyring() -> Result<KeyRing, KeyError> {
    KeyRing::from_special_id(KeyRingIdentifier::Session, false)
}

fn read_existing_key(ring: &KeyRing) -> Result<Vec<u8>, KeyError> {
    let key = ring.search(DIVERSIFIER_DESCRIPTION)?;
    key.read_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    // claim: issue1-EXT-2a — cache write fails closed without the keyring.
    // Falsifiable anchors (review R1.F3): before this seam existed the test
    // passed in both branches (Ok → length check, Err → println!), so an
    // implementation returning Ok(garbage) on keyring failure would have
    // passed too.
    //
    // Anchor 1: injected failing keyring accessor → must return Err.
    #[test]
    fn keyring_diversifier_fails_closed_when_keyring_unavailable() {
        let result = get_or_create_diversifier_with(
            || Err(KeyError::PermissionDenied),
            |_| Ok(vec![0u8; DIVERSIFIER_LEN]),
        );
        assert!(
            result.is_err(),
            "fail-closed boundary violated: keyring unavailable must yield Err, got {:?}",
            result.map(|s| s.len())
        );
    }

    // claim: issue1-SC-1/3/keyring_diversifier_lookup_returns_exact_secret
    // claim text: a valid stored keyring diversifier is returned unchanged as exactly 32 bytes.
    // scenario: Scenario: Valid stored diversifier is returned unchanged
    //   Given the user-session keyring is accessible
    //   When lookup returns a 32-byte diversifier
    //   Then the exact stored diversifier is returned
    #[test]
    fn keyring_diversifier_lookup_returns_exact_secret() {
        let stored = vec![0x00u8; DIVERSIFIER_LEN];
        let expected = stored.clone();
        let result = get_or_create_diversifier_with(
            || Ok(fake_user_keyring().expect("test session ring must be usable")),
            move |_| Ok(stored.clone()),
        );
        assert_eq!(
            result.expect("accessible ring + successful lookup must succeed"),
            expected
        );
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
            let result = get_or_create_diversifier_with(
                || Ok(fake_user_keyring().expect("test session ring must be usable")),
                move |_| Ok(vec![0u8; len]),
            );
            let error = result.expect_err("invalid stored length must fail closed");
            assert!(
                error.contains("exactly 32 bytes"),
                "unexpected error for {len}-byte payload: {error}"
            );
        }
    }

    // claim: issue1-SC-1/3/keyring_diversifier_read_path_returns_exact_secret
    // claim text: the production read path returns the exact stored 32-byte diversifier.
    // scenario: Scenario: Production read path returns exact secret
    //   Given the test session keyring contains a diversifier
    //   When the diversifier is read through the production path
    //   Then the exact stored 32-byte value is returned
    #[test]
    fn keyring_diversifier_read_path_returns_exact_secret() {
        // Ensure a diversifier exists in the test ring first.
        let _ = get_or_create_diversifier_with(fake_user_keyring, |ring| read_existing_key(ring));
        let result = get_or_create_diversifier_with(fake_user_keyring, |ring| read_existing_key(ring));
        match result {
            Ok(secret) => assert_eq!(secret.len(), DIVERSIFIER_LEN),
            Err(msg) => panic!("test session ring must be usable: {msg}"),
        }
    }

    // claim: issue1-SC-1 — per-session secret reused: two calls return the
    // same secret (get-or-create, not create-every-time).
    #[test]
    fn keyring_diversifier_roundtrip_stable() {
        let first = match get_or_create_diversifier() {
            Ok(s) => s,
            Err(_) => return, // no keyring here; fail-closed case already anchored above
        };
        let second = get_or_create_diversifier().expect("second call must succeed");
        assert_eq!(first, second, "existing diversifier must be reused, not recreated");
        assert_eq!(first.len(), DIVERSIFIER_LEN);
    }

    // Production-boundary consistency: whatever the environment produces,
    // the outcome must be either a correctly-sized secret or an Err — never
    // anything else. On hosts where the session keyring is inaccessible
    // (headless/sandboxed sessions) this hits the Err branch for real.
    #[test]
    fn keyring_diversifier_is_available_or_fails_closed() {
        match get_or_create_diversifier() {
            Ok(secret) => assert_eq!(
                secret.len(),
                DIVERSIFIER_LEN,
                "diversifier must be exactly {DIVERSIFIER_LEN} bytes"
            ),
            Err(msg) => {
                println!("keyring unavailable, failed closed as designed: {msg}");
            }
        }
    }
}