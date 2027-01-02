# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Where an identity's `admission.lock` can no longer be opened while the bunker runs, every `connect` to that identity fails, as in `connect failed: [Errno 13] Permission denied: '.../admission.lock'`, until the file can be opened again. Before, that alone made no `connect` fail, as the bunker kept the file open from its start

### Fixed

- A line of `clients` or `pending` is read like any other line when the first token of digits after its pubkey is one that Python's `int()` refuses, such as `²` or, under Python's default limit, a number of more than 4300 digits, or when it holds a byte that does not decode as text, such as 0xff in UTF-8. Such a token is read like a word: it is the relay where the line has none before it, and is ignored otherwise. Such a byte is read as its escape, such as `\xff`. When the file is written again, the escape is written instead of the byte, and an ignored word is left out, as from any other line. Before, reading such a line ended `run`, `clients list`, `clients pending`, `clients approve` and `clients revoke` in a traceback; a `clients revoke` of a client in `clients` that ended on such a line in the same identity's `pending` had already removed the client, and did not rotate the secret. A bunker that was running when the line got into the file gave no reply to later requests for that file's identity: with the line in `clients`, from any client that the config does not admit, and with the line in `pending`, from any client that is not admitted, a `connect` included (#83)
- `clients list` and `clients pending` show `unknown time` for a time that cannot be shown as a date, such as one past the year 2147483647. Before, they ended in a traceback (#83)
- `clients revoke` reads `clients` and `pending`, then writes the new secret, and only then takes the client out of the two files. With a generated secret, a run that ends early, in an error or by a signal, has left `secret`, `clients` and `pending` as they were or has already replaced the secret, and the same command, the next time it runs to its end, takes the client out of each file that still holds it, and rotates the secret if one does. A client in `clients` stays admitted through a run that ends before it writes `clients`. Before, the client was taken out first and the secret was rotated last, so a run that ended in between left the client in neither file and the secret as it was, and, unless the client connected again first, the same command, the next time it got to its end, printed `<pubkey> was not an admitted client` (or that it is in `connection.authorized_clients`, for a client listed there) and rotated nothing. That happened to a client in `clients` alone when the same identity's `pending` could not be read, as with a directory in its place or without the permission to read it; to a client in either file or in both when the secret alone could not be written, as with a directory named `secret.tmp` beside it; and when the process got SIGINT, SIGTERM or SIGKILL between the write that took the client out of the last file that held it and the write of the new secret. With a secret fixed in the config no secret is written, as before, and a run that cannot read `clients` or `pending` takes no client out, so the same command, if it runs to its end the next time, takes the client out and gives the warning that the secret is fixed. Before, a run that could not read `pending` took a client in `clients` alone out without that warning, and the same command gave none for a client that was out already (#90)
- The bunker opens `admission.lock` each time it takes the lock, and closes it afterwards, so it locks the file that is there at that time, as `url`, `clients approve` and `clients revoke` do. Before, it kept the file open from its start. Once the file had been removed or replaced under a running bunker, as by a copy of the state directory put in its place, the bunker and those commands no longer waited for each other until the bunker was started again. The `connect` of a new client and a `clients revoke` or `clients approve` at the same moment could then undo each other: a client for which `clients revoke` had printed `Revoked <pubkey>` was still admitted, one for which `clients approve` had printed `Approved <pubkey>` was not admitted and no longer waited in `pending`, or the new client got `ack` and was not admitted

## [0.3.0] - 2026-12-30

### Security

- The replay window keeps up to 4096 request ids for each known client. Before, all known clients shared that limit, so a client admitted to any identity, or waiting for approval at one, could send 4096 events and make the bunker forget a request of another client; replayed within 60 seconds of its `created_at`, that request was served a second time. A line in the `seen` file now ends with the client's pubkey, and the ids on lines written before are still refused (GHSA-v296-7v6x-rj38, reported by ClankCore)
- A log line is cut at 1000 characters and then ends in `[cut]`; before, a client's method name, the text of a relay's NOTICE or CLOSED, and the reason a relay gave for refusing a reply, were logged whole, at any length. A method name goes into the log and into an error to a client up to its first 32 characters (#27)
- A `secret` file that is empty or holds only whitespace gets a new secret, as a missing one does. Before, it stood for an empty secret, which a `connect` with no secret or an empty one matched: such a client was admitted, or was put up for approval when `approve_clients` is on, and `url` printed a URL without `secret=` (#84)

### Changed

- With `approve_clients` on, the bunker asks for approval at a prompt only with stdin and stdout both on a terminal. With stdin on a terminal and stdout a file or a pipe, as in `run | tee log`, new clients now wait for `clients approve`; before, the bunker wrote the prompt to stdout and read the answer from the terminal. Ctrl-D on an empty line at the prompt leaves the client waiting; before, it refused the client (#78)
- A bunker with `approve_clients` on that was in the background of the terminal on its stdin when it began to serve shows no approval prompt for the rest of its run, also after it is brought to the foreground: new clients wait for `clients approve`. Before, it prompted after it was brought to the foreground (#78)
- keycard 0.8.0 or later is required. The bunker connects to a reader by its name instead of its place in the list of readers
- A config that lists a kind outside 0 to 65535 in `allowed_kinds`, under `[signing]` or under an `[[identity]]`, is refused (#75)
- Where an identity's `admission.lock` file cannot be opened or made, `url` for that identity and a starting bunker now end in an error such as `PermissionError`, as `clients approve` and `clients revoke` do, and one such identity keeps the bunker from starting at all. Before, where the `secret` file held a secret or the config set one, `url` printed the URL, and a bunker that started failed every `connect` to that identity (#86)

### Fixed

- `service install` writes a `$` in the config path as `$$`, which systemd passes on as one `$`. Before, systemd put the value of the environment variable in place of a `${NAME}` in that path, and passed a `$$` on as one `$`. `service install` also refuses, before it writes anything, a config whose resolved path holds a line break, and a `keycard-nostr-bunker` command whose resolved path holds an ASCII control character, a quote or a backslash. Before, it wrote a unit that systemd does not start (#79)
- A bunker with `approve_clients` on shows no approval prompt while it is in the background of the terminal on its stdin, nor for the rest of its run if it was there when it began to serve: new clients wait for `clients approve`. Before, the prompt for the first such client stopped a bunker whose shell still ran (`SIGTTOU`) until it was brought to the foreground. A prompt that ends while the bunker is in the background leaves the client waiting. Before, typing at the shell could stop a bunker that was in the background with a prompt open (`SIGTTIN`), and one that was not stopped refused the client when the prompt timed out (#78)
- An error from the terminal when an approval prompt is written or its answer is read leaves the client waiting, with a warning in the log. An error when the new bunker URL is written after the secret rotated does not fail the `connect`: the client is admitted or put up for approval as usual. The log then says to run `url`, unless the URL was held back by another client's open prompt. A write fails like that on a terminal that closed under a bunker that outlived it, as one moved to the background with `bg` whose shell then exited (a log that goes to that terminal is lost with it); a bunker that began to serve in the background shows no prompt, so there only the write of the URL can fail. Before, an error at the prompt or at the URL was sent to the client, as in `connect failed: [Errno 5] Input/output error` (for a URL that was held back, to the client at the prompt), and after one at the URL a bunker with `approve_clients` off did not admit the client, though the URL it had used no longer worked (#78)
- An error from the terminal when the bunker URL is written as the bunker begins to serve does not end the bunker: it serves, and the log says to run `url`. Before, the bunker ended in an `OSError`. A terminal with `stty tostop` set can give that error to a bunker left in its background by a subshell or an inner shell that has exited; a log that goes to that terminal then gets the same error (#78)
- With stdin or stdout closed, `run` and `init` do what they do where that stream is not a terminal. Before, they could end in an `AttributeError`, as every `run` did that came to show its URL with stdout closed (#78)
- When a relay closes the subscription again on a later connection, the bunker subscribes again on that connection, after the delay it logs for the first `CLOSED` there. Before, if the wait from an earlier connection was still running, it logged the delay and did not subscribe again: the new connection stayed without a subscription until the next reconnect, or until the end of the delay logged for a `CLOSED` that came once that wait was over (#77)
- A read of the secret takes the lock on `admission.lock`, as a `connect`, `clients approve` and `clients revoke` do, so `url` and a starting bunker wait while another program holds it. Before, a read that found no `secret` file could make a secret at the same time as another read, a `connect` or a `clients revoke`. One of the two could end in `FileNotFoundError`. The bunker could keep a secret that the file did not hold, and refuse the URL from `url` until the file next changed or the bunker was started again. Or `url` could print a secret that the file did not hold, which the bunker refused (#86)
- A request event with a valid id and signature, whose `created_at` is an integer of up to 4300 digits that does not convert to a float, is rejected with one warning each time it arrives, as any event more than 60 seconds from the clock is; before, each arrival put `NIP-46 request handling failed` and a traceback in the log (#80)
- A line in the `seen` file that holds a byte outside ASCII, or a time of more than 19 digits, is skipped. Before, in a UTF-8 locale, the bunker did not start when `seen` was not UTF-8 text, or held a time of more than 4300 digits or a time with a digit that is not a decimal one, such as `²`
- `sign_event` takes as a kind only a JSON integer from 0 to 65535. Any other kind that Python's JSON reader accepts, and an event without one, gets `kind must be an integer from 0 to 65535`. Before, it took whatever `int()` read as the kind (`true` and `1.9` as kind 1, `"7"` as kind 7), signed kinds outside that range under `policy = "all"` or when listed, repeated a refused kind whole in the error, and gave no reply to a kind of `Infinity` (#75)
- The README says that any program that has the PIN can export the private key from the card at a `key_path` under `m/43'/60'/1581'`, where the default `key_path` is, and that the card does not export it at one under `m/44'/1237'`; before, it said that the private key never leaves the secure element. It names only the clients the bunker was tried with, and says the config and state directory checks look at group and others bits, not at the owner or the directories further up, apart from those that hold a symbolic link followed on the way to the config. It says that a client waiting for approval that connects again gets the approval prompt where the bunker prompts and no prompt for another client is open; before, it said that such a client gets `pending approval`

## [0.2.0] - 2026-12-15

### Added

- One bunker serves several identities from one card. Each `[[identity]]` table in the config adds one at a NIP-06 account number, with its own bunker key, URL and clients, and optionally its own signing policy and secret. `url` and the `clients` commands take `--identity`. The identity at `keycard.key_path` keeps its bunker key, state and npub (#35)

### Security

- `pin.rejected` holds the card's key UID and where the PIN came from instead of a hash of the refused PIN, which could be brute-forced offline. A record in the old format is deleted the next time the bunker opens the card (#17)
- With `approve_clients` off, a client left in `pending` by an earlier run needs the current secret; before, it was admitted with any secret or none. The bunker warns at start when clients are waiting and approval is off (#18)
- The bunker does not start, and `url` and `clients` refuse, when group or others can write to the state directory or to an identity's directory in it; they could replace `signer.key`, `secret` or `clients`. The owner and the directories above the state directory are not checked. A state directory group or others can only read or enter gets a warning (#59)
- A config that group or others can write to, or that is in a directory they can write to, is refused before it is read; the directories of symbolic links followed to it count too. The owner and the directories above the config's are not checked. `init` and a first run write nothing into such a directory (#64)
- An unexpected card error reaches clients as `Keycard refused: unexpected error; see the bunker's log` instead of its text, which could hold a path in the state directory; an untrusted card gets its own message (#23)
- When an identity's `user.pubkey` cannot be written, the card stays refused until the file is written, at a reinsertion or when pcscd comes back. Before, the card was served without the file, so the next run could send the PIN to the first card opened and take it as the user's. A run that stops before the write still leaves the next run without that identity's key UID

### Changed

- A request event is served only when one of its `p` tags names a bunker key; before, every event a relay sent was tried
- Every directory the bunker creates for its state, its config or the `pin` file is mode 0700, parents included
- The bunker opens the card in exclusive mode, so no other program can use it while the bunker has it open. While another program holds the card, clients get `Keycard in use by another program` and the bunker waits for it
- keycard 0.7.0 or later is required, and with it pyscard 2.0.8 or later
- After a refused PIN, the bunker tries again once the config or the `pin` file changes. A PIN from `KEYCARD_NOSTR_BUNKER_PIN` is tried again only after `pin.rejected` is deleted; a typed PIN is always tried (#17)

### Fixed

- A blocked PIN is refused as blocked, pointing to the PUK, instead of being recorded as a wrong PIN (#17)
- A PIN that is not six digits 0 to 9 is refused at start and never sent to the card, and setup no longer takes digits of other scripts. An empty `pin` credential or Enter at the prompt counts as no PIN (#22)
- `pin.rejected` remembers every card that refused the PIN; before, a second card made it forget the first, which was then sent the same PIN again (#24)
- Replies carry text outside ASCII as UTF-8 instead of escapes, so `sign_event` fits two to three times as much of it under the NIP-44 size limit, and the decrypt methods return CJK or emoji plaintext of any size their request can carry. A `sign_event` whose reply would not fit is refused before the card signs (#26)
- A config path that is a directory, or a config whose read or write fails, gives one error naming the config and the reason instead of a traceback (#65)
- The README and the `-c` help name `$XDG_CONFIG_HOME/keycard-nostr-bunker/config.toml`, used when `XDG_CONFIG_HOME` is set and not empty, and the README says that the state stays in `~/.config/keycard-nostr-bunker` unless `signer.key_file` names another place (#66)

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

[unreleased]: https://github.com/mmlado/keycard-nostr-bunker/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/mmlado/keycard-nostr-bunker/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mmlado/keycard-nostr-bunker/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mmlado/keycard-nostr-bunker/releases/tag/v0.1.0
