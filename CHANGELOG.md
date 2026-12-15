# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- One bunker serves several identities from one card. Each `[[identity]]` table in the config adds one, at a NIP-06 account number, with its own bunker key, URL, clients and optionally its own signing policy and secret; `url`, `clients list`, `pending`, `approve` and `revoke` take `--identity`. The identity at `keycard.key_path` keeps its bunker key, state and npub (#35)

### Security

- `pin.rejected` no longer holds a hash of the refused PIN, which could be brute-forced offline from the state directory. It holds the card's key UID and where the PIN came from; a record in the old format is deleted at start (#17)
- With `approve_clients` off, a client still in `pending` from a run with it on needs the current secret, as any new client does; it was admitted with any secret or none. The bunker warns at start when clients are waiting and approval is off (#18)
- The bunker does not start when other users can write to its state directory or, for an identity from `[[identity]]`, to `identities/` in it or to that identity's directory; `url` and `clients` refuse too when an identity whose files they would read keeps them in or below such a directory. Other users could replace `signer.key`, `secret` or `clients` there. A state directory they can only enter or read still gets a warning (#59)
- A config that other users can write to, or one in a directory they can write to, is refused before it is read: by `run`, `url`, `clients`, `service install` and `init`. The directory of each symbolic link followed on the way to the config counts too. `init` and a first run write nothing into such a directory, also when it is made while the questions run. Other users could set the relays, where the bunker key is, and which clients need no secret (#64)
- The text of a card error the bunker does not expect no longer reaches clients, where it could hold a path of the state directory. Clients get `Keycard refused: unexpected error; see the bunker's log` and the log keeps the detail; an untrusted card is refused with its own message (#23)
- When an identity's `user.pubkey` cannot be written, the card stays refused until an open writes the file, at a reinsertion or when pcscd comes back. Before, a failed write was not tried again for the rest of the run, and a later open served the card without the file; with one identity, the next open did. With one identity and no `user.pubkey` before the run, the next run then sent the PIN to the first card opened and took it as the user's. A run that stops before the file is written still leaves the next run without that identity's key UID; when no identity has a `user.pubkey`, the next run sends the PIN to the first card opened, as on a first run

### Changed

- A request event is served only when one of its `p` tags names a bunker key; before, every event a relay sent was tried
- Each directory the bunker creates for its state, its config or the `pin` file next to it is mode 0700, parents included; before, only the innermost one was
- The bunker opens the card in exclusive mode, so no other program can use the card while the bunker has it open. While another program holds the card, the log says so, clients get `Keycard in use by another program`, and the bunker opens the card once it is free
- keycard 0.6.0 or later is required, and with it pyscard 2.0.8 or later
- After a refused PIN, the bunker tries again once the config or the `pin` file next to it changes. A PIN from `KEYCARD_NOSTR_BUNKER_PIN` is tried again only after `pin.rejected` is deleted, and a typed PIN is always tried (#17)

### Fixed

- A blocked PIN is refused as blocked, with the PUK as the way out, instead of being recorded as a wrong PIN (#17)
- A PIN that is not six digits, 0 to 9, is refused at start with its source named in the log, and is no longer sent to the card. An empty `pin` credential and Enter at the prompt count as no PIN, and setup no longer accepts digits of other scripts (#22)
- `pin.rejected` remembers every card that refused the PIN, one line each; before, a second card's refusal or verified PIN forgot the first card, which was then sent the same PIN again (#24)
- A reply carries text outside ASCII as UTF-8 instead of escapes, so `sign_event` takes two to three times as much of it before the NIP-44 size limit, and `nip44_decrypt` and `nip04_decrypt` return a CJK or emoji plaintext of any size their request can carry; a lone surrogate, which UTF-8 cannot carry, stays escaped. A `sign_event` whose reply would not fit is refused before the card signs (#26)
- A config path that is a directory, or a config whose read fails, ends `run`, `url`, `clients`, `service install`, `init` and a first run with one error that names the config and the reason, instead of a traceback. `init` and a first run do the same when writing the config or a file written for it fails (#65)
- The README and the `-c` help name `$XDG_CONFIG_HOME/keycard-nostr-bunker/config.toml`, which is used instead of `~/.config/keycard-nostr-bunker/config.toml` when `XDG_CONFIG_HOME` is set and not empty, and the README says that the state stays in `~/.config/keycard-nostr-bunker` unless `signer.key_file` names another place (#66)

## [0.1.0] - 2026-10-22

### Added

- NIP-46 bunker with `connect`, `get_public_key`, `sign_event`, `ping`, `nip44_encrypt`, `nip44_decrypt`, `nip04_encrypt` and `nip04_decrypt`; NIP-44 for the transport, NIP-04 for older clients
- Keycard applet 4.x: BIP-340 Schnorr signing and ECDH on the card over Secure Channel V2, with the card's identity certificate checked against trusted Keycard CAs; older applets are refused
- Runs without the card and picks it up when it is inserted; reopens a session another program disturbed; refuses a card whose key UID is not the remembered one before any PIN is sent; a wrong PIN is tried once and remembered across restarts, and the last PIN attempt is never spent
- Clients are admitted by `connect` with the secret from the bunker URL, generated when the config has none and replaced after each use, so one URL admits one client (`rotate_secret = false` to keep it); optional approval at a terminal prompt or with `clients approve`
- `clients list`, `pending`, `approve` and `revoke`; revoking rotates the secret, and approval admits only a client that asked
- `connection.authorized_clients` for client pubkeys admitted without the secret
- The permissions a client requests in `connect` are stored and shown in the approval prompt and the client lists; what gets signed is decided by the signing policy, `[signing] policy = "allowed_kinds" | "all"`
- Every request event is verified, its signature, id and age, before it is served, and served ids are kept across restarts
- A strict config loader: unknown keys and wrong types are errors, `key_path` and `ca_public_keys` are validated, and a config that holds a PIN or secret must be private
- The first run writes the config, after a few questions when run in a terminal; `init` asks them again later
- The bunker URL is printed only on a terminal; `keycard-nostr-bunker url` prints it on demand
- State files are written atomically with mode 0600 in a 0700 directory, and the bunker and the `clients` commands take turns through a lock file
- Several relays, with reconnect
- `service install` and `service uninstall` set the bunker up as a systemd user service
- `tools/nip46_client.py`, a minimal NIP-46 client for trying a bunker by hand

[unreleased]: https://github.com/mmlado/keycard-nostr-bunker/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mmlado/keycard-nostr-bunker/releases/tag/v0.1.0
