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
