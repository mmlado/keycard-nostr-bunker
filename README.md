# keycard-nostr-bunker

[![CI](https://github.com/mmlado/keycard-nostr-bunker/actions/workflows/test.yml/badge.svg)](https://github.com/mmlado/keycard-nostr-bunker/actions/workflows/test.yml) [![Release](https://github.com/mmlado/keycard-nostr-bunker/actions/workflows/release.yml/badge.svg)](https://github.com/mmlado/keycard-nostr-bunker/actions/workflows/release.yml) [![codecov](https://codecov.io/gh/mmlado/keycard-nostr-bunker/branch/main/graph/badge.svg)](https://codecov.io/gh/mmlado/keycard-nostr-bunker) [![PyPI version](https://img.shields.io/pypi/v/keycard-nostr-bunker.svg)](https://pypi.org/project/keycard-nostr-bunker/) [![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/) ![Platform](https://img.shields.io/badge/platform-Linux-green.svg) [![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) ![Last commit](https://img.shields.io/github/last-commit/mmlado/keycard-nostr-bunker.svg) ![Stars](https://img.shields.io/github/stars/mmlado/keycard-nostr-bunker.svg?style=social)

A NIP-46 remote signer (bunker) that keeps your Nostr key on a [Keycard](https://keycard.tech).

With a Keycard running applet 4.x, every signature and every ECDH shared secret made with your Nostr key is computed on the card, and the bunker never has its private key. At a `key_path` under `m/44'/1237'` the card does not export it either; under `m/43'/60'/1581'`, where the default `key_path` is, any program that has the PIN can export it ([#19](https://github.com/mmlado/keycard-nostr-bunker/issues/19)). NIP-46 clients connect to the bunker with a `bunker://` URL; it has been tried with Coracle and noStrudel.

```
Nostr client ──NIP-46──▶ relay ──NIP-46──▶ keycard-nostr-bunker ──PC/SC──▶ Keycard
```

1. The bunker subscribes to the configured relays for kind:24133 events addressed to its bunker key.
2. Each request is checked (signature, age), decrypted with NIP-44 (or NIP-04 for older clients) and dispatched.
3. `sign_event` sends the event hash to the card, which returns a BIP-340 Schnorr signature. `nip44_*` and `nip04_*` ask the card for the ECDH shared secret with the peer and do the symmetric part on the host.
4. The reply is encrypted and published back to the relays.

## Three keys

- **Your identity** is the key on the card at `key_path`. The bunker never has it. It learns the public key from the card and remembers it in `user.pubkey`, together with the card's key UID, so another card is refused before any PIN is sent. One bunker can serve more identities from the same card, see [Several identities](#several-identities).
- **The bunker key** in `signer.key` is a software key used only for the NIP-46 transport. Clients address it; it signs replies. It never signs anything as you.
- **A client** is whatever keypair the Nostr app generated for itself. The bunker knows it only as a pubkey and admits it by the secret in the bunker URL, see below.

## Requirements

- Python 3.11 or later
- A Keycard **development card** with applet 4.0.1 or later. Keycards sold in stores still ship applet 3.x, which has no Schnorr and no ECDH, so the bunker refuses them. [Get a development card](https://keycard.tech/products/keycard-for-developers).
- A PC/SC reader and `pcscd` running: `sudo systemctl enable --now pcscd.socket`
- To build `pyscard`, which has no Linux wheels on PyPI: a C compiler, `swig`, Python headers and pcsc-lite headers. Fedora: `sudo dnf install gcc swig python3-devel pcsc-lite-devel`. Debian and Ubuntu: `sudo apt install build-essential swig python3-dev libpcsclite-dev`.

## Installation

```sh
pipx install keycard-nostr-bunker
```

Or from source:

```sh
git clone https://github.com/mmlado/keycard-nostr-bunker
cd keycard-nostr-bunker
python -m venv .venv && source .venv/bin/activate
pip install .
```

## Keycard setup

A development card needs the 4.x applet and an identity certificate first:

1. Build and install the applet from [keycard-tech/status-keycard](https://github.com/keycard-tech/status-keycard) at tag `4.0.1`: `./gradlew convertJavacard`, then `./gradlew install` with only the card's reader connected. This needs OpenJDK 11, and works as is because development cards come with the Keycard development keys.
2. Load an identity certificate from the Test CA: `keycard-cli load-ident --test`, or `python tools/load_test_identity.py` from a keycard-py checkout.
3. Set `trust_test_ca = true` in the config.

Then the card needs a PIN and a key. With [keycard-py](https://github.com/mmlado/keycard-py) (`pip install keycard mnemonic`):

```python
from keycard import KeyCard, constants
from keycard.constants import LoadKeyType
from mnemonic import Mnemonic

# A development card's certificate comes from the Test CA, so trust it here too.
card = KeyCard(ca_public_keys=[constants.OFFICIAL_CA_PUBLIC_KEY, constants.TEST_CA_PUBLIC_KEY])
card.transport.connect()
card.select()
card.init('123456', '987654321098')          # PIN, PUK; opens the secure channel
card.verify_pin('123456')

# 24 words from the card's random number generator: write them down, offline.
words = ' '.join(Mnemonic('english').wordlist[i] for i in card.generate_mnemonic(checksum_size=8))
print(words)
card.load_key(LoadKeyType.BIP39_SEED, bip39_seed=Mnemonic.to_seed(words))
# or, to keep an identity you already have as a mnemonic:
# card.load_key(LoadKeyType.BIP39_SEED, bip39_seed=Mnemonic.to_seed('your twelve words'))
```

The words are the only backup of your Nostr key; see [Backup and recovery](#backup-and-recovery). `card.generate_key()` instead of loading words makes a key that exists on the card alone: lose or break the card, or block its PIN and PUK, and that identity is gone for good.

[keycard-cli](https://github.com/keycard-tech/keycard-cli) does the same with `keycard init` and `keycard shell`.

**Can I keep my npub?** Only if your identity exists as a mnemonic (NIP-06) and you load that seed: with `key_path = "m/44'/1237'/0'/0/0"` the card derives the same key as any NIP-06 wallet. A bare `nsec` cannot be loaded as a derived key, so an nsec-only identity means a new npub.

**Certificates.** Applet 4.x cards prove they are genuine with an Identity Certificate. Store-bought 4.x cards, once they exist, will carry one from the official CA, trusted by default. A development card carries one from the Test CA (`trust_test_ca = true`) or from your own CA (`ca_public_keys`). Trust the Test CA only on machines you control, since anyone can sign with it.

## Backup and recovery

**Your Nostr key** is on the card, and the words you wrote down at setup are its only backup. Keep them offline, never in a file or a photo. They restore the key in two ways:

- **On a new card:** load the same words and keep the same `key_path`. The npub stays the same, and so does the card's key UID, which comes from the key, so the bunker takes the new card as the old one.
- **Without a card:** derive the key from the words on an offline machine and use it as an `nsec` in any client or signer. With `pip install embit`:

```python
from embit import bip32, bip39
from embit.bech32 import Encoding, bech32_encode, convertbits

words = 'your twenty-four words'
key_path = "m/43'/60'/1581'/0'/0"            # the key_path in your config
key = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(words)).derive(key_path.replace("'", 'h')).key
print('public key:', key.get_public_key().xonly().hex())
# To restore, also print the nsec:
# print(bech32_encode(Encoding.BECH32, 'nsec', convertbits(key.secret, 8, 5)))
```

Check the backup once, right after setup: the public key it prints must be the `User pubkey` the bunker logs at start. NIP-06 wallets also restore a key from words, but only on the NIP-06 path, `m/44'/1237'/0'/0/0`, and the NIP is now marked unrecommended, so the derivation above is the dependable way.

**The bunker's state** holds no key of yours. Lose `signer.key`, `clients` and `secret`, and the bunker makes a new bunker key: every client connects again with the new `keycard-nostr-bunker url`.

**A reinstalled client** has a new client key. Give it a fresh URL from `keycard-nostr-bunker url`, and remove the old entry with `clients revoke`.

## Configuration

The first `keycard-nostr-bunker` run writes the config to `$XDG_CONFIG_HOME/keycard-nostr-bunker/config.toml`, or to `~/.config/keycard-nostr-bunker/config.toml` when `XDG_CONFIG_HOME` is unset or empty. With `XDG_CONFIG_HOME` set, the state still goes to `~/.config/keycard-nostr-bunker` unless `signer.key_file` names another place. In a terminal the first run asks a few questions first: the relays, what the card may sign, which certificate your card carries, whether to ask before admitting a client, and whether to store the PIN for running as a service. Enter keeps the suggested answer. Without a terminal it writes the defaults and says where. `keycard-nostr-bunker init` asks again later; it starts from the current values, keeps every setting it does not ask about, and backs up the old file first.

The file is commented, and the rest is set by editing it. The loader is strict: an unknown key or a value of the wrong type is an error, and a config that holds a PIN or secret must give group and others no access, as mode 0600 does. Every command that reads the config refuses it, before reading it, if group or others can write to the file, to the directory it is in, or to the directory of any symbolic link followed on the way to it. The owner and the other directories further up are not checked. `init` and a first run check the same before they ask or write anything.

| Section | Key | Meaning |
|---|---|---|
| `relay` | `urls` | Relays to listen on and publish replies to; two is a good number |
| `keycard` | `pin` | Card PIN; see the PIN sources below |
| | `reader` | Part of the PC/SC reader name to use; empty means any |
| | `key_path` | Derivation path of the Nostr key, under `m/44'/1237'` or `m/43'/60'/1581'` |
| | `trust_test_ca`, `ca_public_keys` | Extra Keycard CAs to trust |
| `signer` | `key_file` | Bunker keypair file; the other state files live next to it |
| `signing` | `policy` | `allowed_kinds` signs only the listed kinds; `all` signs every kind |
| | `allowed_kinds` | Event kinds to sign, each from 0 to 65535; the example config lists the usual ones |
| `connection` | `secret` | Secret in the bunker URL that admits a client; generated if empty |
| | `rotate_secret` | Replace the secret once a client has used it, so a URL serves one client; on unless `secret` is set |
| | `approve_clients` | Ask before admitting a client |
| | `authorized_clients` | Client pubkeys admitted without the secret |
| `[[identity]]` | `name`, `account` | One more identity: the key at NIP-06 account `account`, see below |
| | `policy`, `allowed_kinds` | What this identity signs; `[signing]` when left out |
| | `secret`, `rotate_secret` | This identity's own secret and rotation, as in `[connection]`; with neither, a generated secret that rotates when `[connection]`'s does |

The key path decides the public key. The default is the EIP-1581 subtree, which the Nim predecessor used, so existing users keep their npub. `m/44'/1237'/0'/0/0` gives the same npub as any NIP-06 wallet seeded from the same mnemonic.

### State files

Everything the bunker remembers sits next to `signer.key`, mode 0600 in a 0700 directory. The bunker creates that directory itself. If group or others can write to it, or, for an identity from `[[identity]]`, to `identities/` in it or to that identity's directory there, the bunker does not start. The owner and the directories above the state directory are not checked. `url` and `clients` refuse too when an identity whose files they would read keeps them in or below such a directory. If group or others can only enter or read the state directory or an identity's directory, the bunker says so at start and leaves it as it is, since it may be a directory you share.

| File | Holds |
|---|---|
| `signer.key` | the bunker key |
| `secret` | the generated admission secret; `clients revoke` and `rotate_secret` replace it, and a file that is missing, empty or only whitespace gets a new one |
| `clients` | admitted client pubkeys, with when and through which relay they came |
| `pending` | clients waiting for approval, with the permissions they asked for |
| `admission.lock` | lets the bunker, `url` and the `clients` commands take turns reading `secret` and changing `clients`, `pending` and `secret` |
| `seen` | ids of recent requests from known clients, each with its client's pubkey, so a restart does not serve them twice |
| `user.pubkey` | your public key and the card's key UID |
| `pin.rejected` | one line for each card that refused the PIN: its key UID and where the PIN came from, nothing derived from the PIN; a card's line is removed when its PIN verifies |

Each identity from an `[[identity]]` table has a directory of its own, `identities/<name>/`, with its own `signer.key`, `secret`, `clients`, `pending`, `admission.lock` and `user.pubkey`. `seen` and `pin.rejected` stay one each, in the default identity's directory.

### Several identities

One bunker can serve more than one Nostr identity from the same card, for example yours and one for an agent. Each further identity is an `[[identity]]` table in the config:

```toml
[[identity]]
name = "agent"
account = 1
policy = "allowed_kinds"
allowed_kinds = [1, 7]
```

- The identity is the key at NIP-06 account number `account`, `m/44'/1237'/<account>'/0/0`, the npub a NIP-06 wallet gives for that account of the same mnemonic. Other key paths are not accepted here, and neither is an account whose path is already `keycard.key_path`.
- The identity at `keycard.key_path` is named `default` and stays as it was: the same bunker key, URL, clients and npub.
- Each identity has its own bunker key, bunker URL, secret, clients and pending list. A client is connected to the identity whose URL it was given, and its requests reach that identity's key only. An app that should use two identities connects twice, once with each URL.
- `policy` and `allowed_kinds` decide what the identity signs. With neither, it signs as `[signing]` says. `allowed_kinds` alone limits it to those kinds, even under `[signing] policy = "all"`; `policy` alone takes the kinds from `[signing]`.
- `secret` and `rotate_secret` work as in `[connection]`, for this identity only: a `secret` of its own is used as written and does not rotate, and no two identities may share one. Without `secret` the identity's secret is generated, and without `rotate_secret` it then rotates when `[connection]`'s does, so not when `connection.secret` is set; `rotate_secret = true` turns rotation on for it. `approve_clients` holds for every identity, `connection.secret` and `authorized_clients` for the default identity only.
- `keycard-nostr-bunker url --identity agent` prints that identity's URL. `clients list` and `clients pending` show which identity each client belongs to, `clients approve` asks for `--identity` when a pubkey waits for approval at more than one identity, and `clients revoke` when it is admitted or waiting at more than one. In the log, lines about one identity's clients and requests start with its name in brackets, and a card refusal names the identity in its advice.
- The PIN is verified once for all of them, and a card is refused when the key at any identity's path is not the remembered one.
- A name is up to 32 lowercase letters, digits, `-` and `_`. Renaming an identity gives it a new bunker key and URL, so its clients connect again. Changing its `account` under the same name gets the card refused until you delete `identities/<name>/user.pubkey`.
- Versions of the bunker before identities refuse a config with an `[[identity]]` table.

Nobody reading a relay can tell that the identities share a bunker from their bunker keys. The relay's operator can, since one connection asks for all of them.

## Running

```sh
keycard-nostr-bunker
```

That reads `config.toml` from the current directory if there is one, else `$XDG_CONFIG_HOME/keycard-nostr-bunker/config.toml`, or `~/.config/keycard-nostr-bunker/config.toml` when `XDG_CONFIG_HOME` is unset or empty. `-c FILE` picks another; it goes before or after the subcommand.

```
11:02:04 [INFO] Config: /home/me/.config/keycard-nostr-bunker/config.toml
11:02:04 [INFO] State: /home/me/.config/keycard-nostr-bunker
11:02:04 [INFO] Bunker pubkey: 4f6915de49dbfe3457bcedaf217a25ac188222f96e1a17aa518eb57e5ccf0c89
11:02:04 [INFO] Keycard: applet 4.0 in Generic USB2.0-CRW [Smart Card Reader Interface] 00 00
11:02:05 [INFO] Keycard: PIN verified
11:02:05 [INFO] Keycard: ready
11:02:05 [INFO] User pubkey: 1ed7d46f37d4f0f5f35538679bf77fd9b0a839041acf3a1dbbae5a3e0fd347e1
11:02:05 [INFO] Signing policy: allowed_kinds [0, 1, 3, 4, 5, 6, 7, 13, 10002, 10050, 22242]
11:02:05 [INFO] Admitted clients: 0

bunker://4f6915de49dbfe3457bcedaf217a25ac188222f96e1a17aa518eb57e5ccf0c89?relay=wss://nos.lol&relay=wss://relay.primal.net&secret=X0dxuE2zI2BAOcGKqWTbsg

11:02:05 [INFO] Connected to relay: wss://nos.lol
11:02:10 [INFO] client 8f1f3a2c9e0d4b7a61c5e2f80b93d4a17c6e58f2a0b1d3c4e5f60718293a4b5c admitted, requested: nothing listed
11:02:10 [INFO] NIP-46 connect -> ok
11:02:11 [INFO] NIP-46 sign_event kind 1 -> ok
```

Paste the `bunker://` URL into the client's remote signer field. The URL carries the secret, so it is printed only when the bunker runs in a terminal; a service logs a hint instead, and `keycard-nostr-bunker url` prints it on demand.

| Command | |
|---|---|
| `keycard-nostr-bunker` or `keycard-nostr-bunker run` | start the bunker; the first run writes the config |
| `keycard-nostr-bunker init` | set up the config by answering a few questions |
| `keycard-nostr-bunker run --no-card` | sign with a throwaway key made at start instead of a card, to test the relay side |
| `keycard-nostr-bunker url` | print the bunker URL, secret included, without starting anything; `--identity <name>` for another identity |
| `keycard-nostr-bunker readers` | list PC/SC readers, for the `reader` setting |
| `keycard-nostr-bunker service install` / `uninstall` | systemd user service, see below |
| `keycard-nostr-bunker clients list` / `pending` | admitted clients, clients waiting for approval; `--identity <name>` for one identity's |
| `keycard-nostr-bunker clients approve <pubkey>` / `revoke <pubkey>` | admit or remove a client; `--identity <name>` when it is a client of several |

`-v` turns on debug logging.

### Admitting clients

Clients are admitted by the secret in the `bunker://` URL: the first `connect` with it enrolls the client's pubkey in `clients`, and every other request from a pubkey not in that file is refused with `unauthorized`. The URL is therefore a bearer credential: whoever has it can enroll a client. Treat it like a password and paste it only into apps you trust.

The secret rotates by default: as soon as a client presents it, the bunker replaces it, whether or not you then approve that client, and prints the new URL in a terminal. A URL you already used admits nobody else, and if someone else uses yours first, your client gets `invalid secret` and you know. Admitted clients reconnect without the secret, so rotation only matters when you add one: run `keycard-nostr-bunker url` for the current URL each time. `rotate_secret = false` keeps one URL for any number of clients, until a `clients revoke`. A secret fixed in the config with `connection.secret` does not rotate.

`keycard-nostr-bunker clients revoke <pubkey>` removes a client, drops its request from `pending` if it has one, and rotates the secret at the same time, since the client still knows the old one; the running bunker picks both changes up at once. If the secret is fixed in the config, change it there. The same command is the answer to a leaked URL: revoke anything you do not recognise, and the old URL admits nobody.

`approve_clients = true` tightens admission further. It makes the bunker ask you before admitting. In a terminal it prompts, with a minute to answer, and the answer is the first four characters of the pubkey shown, so a stray keystroke cannot approve anyone. That takes stdin and stdout both on the terminal, and a bunker that is not a background job there. Otherwise, as in a service or with `| tee`, it parks the client in `pending`, logs the pubkey, and the client gets `pending approval` until you run `keycard-nostr-bunker clients approve <pubkey>` and it connects again. A bunker that was a background job when it began to serve parks clients for its whole run; the log says at the start which of the two it does. `clients pending` lists who is waiting, with the time, the relay and the permissions asked for. Only a client that asked can be approved: `clients approve` refuses a key that is not in `pending`. A waiting client that connects again is not asked for the secret again, which matters with `rotate_secret`, since the secret in its URL is already gone: it gets the prompt where the bunker prompts and no prompt for another client is open, and `pending approval` otherwise. That holds only while `approve_clients` is on: with it off, a client still in `pending` needs a current URL, or a `clients approve`, and the bunker says at start how many are waiting. `pending` keeps the 64 most recent requests; a client pushed out has to connect again with a current URL. Approve only a client you have just set up yourself, right after pasting the URL, and refuse anything you did not expect. A hacker with the URL then still needs your approval, on your machine.

To admit a client whose pubkey you already know, without any URL, list it in `connection.authorized_clients`. Those clients skip the secret and the approval and show up in `clients list` as coming from the config. The list is read when the bunker starts. To revoke one, run `clients revoke <pubkey>`, which also removes any record the key got at runtime, then delete it from the config and restart the bunker.

For a desktop, `approve_clients` with the prompt is the comfortable choice. For a headless service, the rotating secret keeps a used URL harmless and `clients approve` over SSH works when you need it.

A client can also say what it needs. NIP-46 lets `connect` carry a permission list such as `sign_event:1,nip44_encrypt`. The bunker stores it with the client and shows it in the approval prompt, `clients pending` and `clients list`, but does not hold the client to it: clients list only what they want pre-approved and expect the rest to work too. Coracle, for one, asks for no `sign_event:1` and still posts notes. What the card signs is decided by `[signing]`, or for an identity from an `[[identity]]` table by its own `policy` and `allowed_kinds`, the same for every client of that identity.

What an admitted client can do is also bounded by `signing`: with `policy = "allowed_kinds"` the bunker signs only those kinds, and a rejected request says so in the log and to the client (`kind 7 is not in signing.allowed_kinds`, or `allowed_kinds` for an identity whose `[[identity]]` table lists its own). Encryption and decryption requests are not filtered.

### Running without the card

The bunker starts whether or not the card is inserted and watches the readers. While the card is out, `connect`, `ping` and `get_public_key` work, the last one from the public key remembered in `user.pubkey`, and signing and ECDH requests get the error `Keycard not present`. Insert the card and the session opens; remove it and the session closes, together with any cached ECDH secrets. If pcscd stops or restarts, the session closes the same way and the card is opened again once pcscd is back. A card whose key UID is not the remembered one is refused before any PIN is sent, so the identity cannot change under a running bunker. Delete `user.pubkey` after changing `key_path`. After loading a new key, delete the `user.pubkey` of every identity; the log names each one.

The bunker opens the card in exclusive mode: while the bunker has the card open, no other program can use it, so stop the bunker before using the card with keycard-cli or a wallet. A card the bunker refuses is not kept open. If another program holds the card when the bunker wants it, the log says that the card is in use by another program, clients get `Keycard in use by another program`, and the bunker opens the card once it is free. A wrong PIN is tried once: `pin.rejected` remembers the refusal across restarts, and the bunker tries again only once the PIN's source changes, that is the config or the `pin` file next to it is edited, or after you delete `pin.rejected`. A PIN from `KEYCARD_NOSTR_BUNKER_PIN` is tried again only after the delete, and a PIN typed at the prompt is always tried. When the card reports a single attempt left, the bunker does not spend it, and a blocked PIN needs the PUK. A refused card shows up in the log with the reason, and clients get `Keycard refused: ...`. For an error the bunker did not expect, clients get `Keycard refused: unexpected error; see the bunker's log` and the detail is in the log only.

The PIN comes from the first of: `keycard.pin` in the config, the `KEYCARD_NOSTR_BUNKER_PIN` environment variable, a systemd credential named `pin`, a prompt when running in a terminal. An empty source is skipped. The PIN is six digits, 0 to 9: a source that holds anything else stops the start, the log names that source, and nothing is sent to the card.

### As a service

```sh
keycard-nostr-bunker service install -c "${XDG_CONFIG_HOME:-$HOME/.config}/keycard-nostr-bunker/config.toml"
```

This writes a systemd user unit for that config, pointing at the `keycard-nostr-bunker` command you ran, then enables and starts it. A service cannot prompt for the PIN, so the install refuses unless `keycard.pin` is set or a file named `pin` sits next to the config; that file is passed to the service as a systemd credential and the PIN stays out of the config. `keycard-nostr-bunker init` writes it if you answer yes to storing the PIN, or create it with:

```sh
(umask 077 && echo 123456 > "${XDG_CONFIG_HOME:-$HOME/.config}/keycard-nostr-bunker/pin")
```

Useful afterwards:

```sh
keycard-nostr-bunker url                         # the bunker URL; it is not in the journal
journalctl --user -u keycard-nostr-bunker -f     # logs
loginctl enable-linger                     # keep running while logged out
keycard-nostr-bunker service uninstall
```

`pcscd` must be running. The bunker stops cleanly on SIGTERM.

**Starting before anyone logs in.** With linger the service starts at boot, but on Fedora, Debian and Ubuntu pcscd serves only programs in an active login session: its polkit policy (`org.debian.pcsc-lite.access_pcsc` and `access_card`) refuses the rest. Until someone logs in, the bunker logs `Access denied` and exits, and systemd starts it again every 5 seconds. A polkit rule lets the service's user reach the card without a session. Run this as that user:

```sh
sudo tee /etc/polkit-1/rules.d/50-keycard-nostr-bunker.rules >/dev/null <<EOF
polkit.addRule(function(action, subject) {
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        subject.user == "$USER") {
        return polkit.Result.YES;
    }
});
EOF
```

polkit reads the rule straight away. It lets every process of that user use the card readers without a login session, over SSH for example; signing still needs the card's PIN.

## Supported NIP-46 methods

| Method | Card operation |
|---|---|
| `connect` | none; enrolls the client when the secret matches |
| `get_public_key` | EXPORT KEY (public) at `key_path`, cached |
| `sign_event` | SIGN, BIP-340 Schnorr, after the signing policy |
| `nip44_encrypt`, `nip44_decrypt` | ECDH on the card, NIP-44 v2 on the host |
| `nip04_encrypt`, `nip04_decrypt` | ECDH on the card, AES-256-CBC on the host |
| `ping` | none |

Every method but `connect` requires an admitted client. Every request must be signed by its pubkey, carry a matching id, and be no more than a minute old; the bunker checks this itself and does not trust the relay.

## Relays

The relay is only a mailbox for signer traffic. It must accept kind 24133 events without NIP-42 AUTH and be reachable from the bunker and from every client; it does not have to be a relay you post to. `wss://relay.nsec.app` exists for NIP-46 traffic; `wss://nos.lol` and `wss://relay.primal.net`, the defaults, work too. `wss://relay.damus.io` rate-limits a busy bunker key, so a reply can be dropped; the log shows `rejected reply ... rate-limited`. Use two. If a relay closes the subscription, the bunker subscribes again after a delay that grows each time; a relay that demands NIP-42 AUTH cannot be used, since the bunker does not authenticate. Both the bunker and the clients only make outbound connections, so NAT and firewalls need no configuration.

## Tests

```sh
pip install -e '.[dev]'
pytest
```

The suite covers BIP-340 and NIP-44 against the official vectors, the NIP-46 dispatcher, and the Keycard signer against a fake card. No card is needed.

## Limitations

- No per-request approval; the signing policy is static.
- No NFC transport.
- Relay AUTH (NIP-42) and the `nostrconnect://` flow are not supported.

## How it is built

keycard-nostr-bunker is developed with substantial help from an AI coding assistant, Claude. I decide what gets built, read and test what goes in, and maintain it myself. What keeps that honest is in the repository: a pytest suite of more than 1200 tests that runs with flake8 and mypy on every pull request, and BIP-340 signing and NIP-44 encryption checked against their official test vectors. Signing and ECDH on the card have also been run end to end on a real Keycard with applet 4.0.1, through a public relay.

## License

MIT
