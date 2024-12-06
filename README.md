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

The cached passphrases are written to files under `~/.cache/pinentry-cache`. The file names are derived from
the `keyinfo` parameter (determined by the `SETKEYINFO` pinentry command); where all non-alphanumeric
characters are hex encoded.

The passphrase in the cache file is protected using AES-256/GCM. The key is derived using PBKDF2 with 100000
iterations. In addition, the expiry date, the nonce, and the dey derivation salt are kept in the cache file as
cleartext.
