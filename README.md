# Pinentry Caching Proxy

Copyright © 2024, Ahmet Vedat Hallac

`pinentry-cache` is a pinentry proxy which will intercept all assuan messages, and cache the password securely
for a configurable amount of time.

---

## Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [Installation](#installation)
4. [Usage](#usage)
    1. [Starting the Proxy](#starting-the-proxy)
    2. [Stopping the Proxy](#stopping-the-proxy)
5. [Configuration](#configuration)
    1. [Caching Settings](#caching-settings)
    2. [Security Settings](#security-settings)
    3. [Environment Variables](#environment-variables)
6. [Technical Details](#technical-details)
    1. [Caching Mechanism](#caching-mechanism)
    2. [Communication Flow](#communication-flow)
    3. [Security Considerations](#security-considerations)
7. [Contributing](#contributing)
8. [License](#license)

---

## Overview

`pinentry-cache` is inspired by a limitation of gpg-agent's caching policy: either you enter the same (long)
passphrase over and over; or you cache the password for a duration, where anyone who asks for access gets it.
It allows you to cache passphrases for a configurable amount of time, but protects the cache with a one time
password. It is possible to clear the cache immediately and ask for the passphrase again at any time.

## Features

- Caches `pinentry` passphrase for configurable time intervals
- Caches each passpharase identified by its key information
- The cached data is protected by strong encryption (pbkdf2 to derive key from passphrase, AES-256 to encrypt data)
- The encryption key additionally depends on a per-login-session secret held in the kernel keyring — a stolen cache file cannot be decrypted without it
- Cache files and directories are restricted to your own user (mode 0600 / 0700)
- Ability to delete cache data any time

---

## Installation

### Prerequisites

- `pinentry` has no runtime dependencies

### Steps

1. Install the `pinentry-cache` binary. You can install the utility as follows:

```bash
git clone https://git.sr.ht/~vhallac/pinentry-cache
cd pinentry-cache
cargo build --release
cp ./target/release/pinentry-cache ~/.local/bin
```

2. Configure the package. A sample configuration is provided in `conf/config.toml`. You can change the preferred `pinentry` program, but the default `/usr/bin/pinentry` works well in most installations.

3. Modify application configuration to use `~/.local/pinnetry-cache` instead of `/usr/bin/pinentry`.

3.a. *GnuPG*: Add the following line to `~/.gnupg/gpg-agent`:

```
pinentry-program ~/.local/bin/pinentry-cache
```

It is a good idea to set `default-cache-ttl` and `default-cache-ttl-ssh` values to 0.

## Configuration

The following options may be modified in `~/.config/pinentry-cache/config.toml` to control behavior of `pinentry-cache` program:

* `pinentry_program`: Full path to the actual pinentry program configured for the system

* `cache_duration_minutes`: Number of minutes to cache a pass phrase after it is entered

* `log_file`: Full path to the log file. When this configuration item is missing, log outputs are directed to stderr

* `log_level`: The log level to use. Levels are "off", "error", "warn", "info", "debug", and "trace" in increasing log information order. The default level is "error".

## Technical Details

In-depth explanation of the inner workings of the utility.

### Caching Mechanism and Security Considerations

The cached passphrases are written to files under `~/.cache/pinentry-cache`. The file names carry a `v1-`
version prefix and are derived from the `keyinfo` parameter (determined by the `SETKEYINFO` pinentry command);
where all non-alphanumeric characters are hex encoded. The version prefix keeps entries written by the current
version distinguishable from those written by older releases.

The passphrase in the cache file is protected using AES-256/GCM. The key is derived using PBKDF2 with 100000
iterations. In addition, the expiry date, the nonce, and the key derivation salt are kept in the cache file as
cleartext.

On top of that, the KDF salt is concatenated with a random per-login-session secret stored in the kernel
keyring (the user-session keyring, `@u`). This secret never leaves the current login session: it is not
written to disk, and every process started in the same login session reads the same one, while a fresh,
unrelated secret is created at each new login. Per `keyrings(7)` the user-session keyring is destroyed when the
user's last session ends, so logging out and back in (even without a reboot) yields a new secret.

This gives two properties:

- A stolen cache file alone is useless — decrypting it requires both the wrapping passphrase *and* the
  live kernel keyring secret.
- Entries written before the current login session can no longer be decrypted: the proxy detects the failure, deletes the
  stale file, and reports a cache miss (you are simply asked for the passphrase again).

All of this fails closed. If the kernel keyring is unavailable or the secret cannot be read, caching fails
with a logged error; no un-diversified fallback path exists.

File permissions are enforced as defense-in-depth rather than as the security boundary: the cache directory
is created with mode 0700, and pre-existing broader modes are tightened before writing. Cache entries are
written atomically as fresh files with mode 0600 — an existing file with group/other permission bits set is
replaced, never reused.

On startup, the proxy removes leftover unversioned cache files written by older releases from
`$HOME/.config/pinentry-cache` and the XDG cache home (`~/.cache/pinentry-cache` by default, or
`$XDG_CACHE_HOME/pinentry-cache` when explicitly set). The config-directory location also holds the live
configuration. Only regular files matching the whole-name legacy pattern **and containing at least one valid
percent escape** (`%hh`) are removed; pure-alphanumeric names such as `gpg` or `backup1` and other
non-matching names are left untouched. Directories are not removed or recursed into. The live
`config.toml` and every current `v1-` entry survive, including versioned entries in the fallback directory.
