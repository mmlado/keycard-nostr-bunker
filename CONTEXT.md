# Keycard Nostr Bunker

A NIP-46 remote signer that keeps the user's Nostr key on a Keycard and signs for approved clients over relays.

## Language

### Card PIN

**PIN source**:
One of the four places the bunker takes the card PIN from, tried in a fixed order: the config, the environment, a systemd credential, a terminal prompt.
_Avoid_: PIN origin, PIN provider

**Source mark**:
A value tied to a PIN source that differs whenever the PIN from that source may have changed, and is absent when nothing can tell. It is never derived from the PIN.
_Avoid_: pin source (that is the place, not the mark), fingerprint, hash

**PIN rejection record**:
The state file `pin.rejected`: for each card that rejected the PIN, its key UID with the source mark of that PIN.
_Avoid_: rejection file, PIN hash, lockout file

**Stored PIN**:
The PIN kept in the file `pin` next to the config, which a service receives as a systemd credential.
_Avoid_: PIN file (that is where it lives), saved PIN

### Card

**Card session**:
The bunker's use of the Keycard it serves, for as long as the bunker runs: open once the card is inserted, its PIN verified and its identities checked, closed otherwise. Every identity on the card signs and computes ECDH through it.
_Avoid_: card connection, secure channel (that is the applet's)

**Identity**:
A Nostr key the bunker serves to its clients: the key at one key path on the card, or with `--no-card` a throwaway key made for the run. Each identity has a name and its own bunker key, bunker URL, admission and state directory. The pubkey of an identity on the card is remembered in its `user.pubkey`, with the key UID of the card it came from.
_Avoid_: account (in NIP-06 that is a number inside a key path), profile

**Default identity**:
The identity at `keycard.key_path`, named `default`; its state directory is the directory of `signer.key_file`, which also holds `seen` and `pin.rejected` for every identity.
_Avoid_: main identity, primary identity

### Relays

**Bunker key**:
The key in an identity's `signer.key` that clients address: its pubkey is the one in that identity's `bunker://` URL, it decrypts request events and signs reply events.
_Avoid_: transport key, signer key

**Request event**:
A kind 24133 event that a client addressed to a bunker key, named in its `p` tag.
_Avoid_: request message, relay message

**Reply event**:
The kind 24133 event that the bunker signs with the bunker key and publishes in answer to a request event.
_Avoid_: response event

**Relay connection**:
The bunker's link to one relay: one websocket with one subscription for request events, which reconnects and subscribes again on its own.
_Avoid_: relay socket, relay client

### Operator

**Terminal**:
Where the person running the bunker deals with it: the PIN prompt and the approval prompt are answered there, and the bunker URL is shown there and never in the logs. Asking needs input from a terminal, showing needs output to one, and setup needs both. The approval prompt needs both too, and a bunker that is not in the terminal's background, at the prompt and when it began to serve.
_Avoid_: console, tty, interactive (that is setup's case only)
