# New identities are at NIP-06 account numbers

An identity added in the config is the key at a NIP-06 account number N, `m/44'/1237'/N'/0/0`, not at any path `validate_key_path` accepts. The applet exports no private key at these paths, while under `m/43'/60'/1581'`, which `validate_key_path` also accepts, it exports one once the PIN is verified. A card that holds a mnemonic's BIP-32 seed gives at these paths the keys NIP-06 defines for that mnemonic.

## Consequences

- `keycard.key_path` stays as the default identity, the one served today, so its npub stays. #19 decides its default value.
- An identity at the key path of another, including `keycard.key_path`, is refused: it would be one Nostr key behind two bunker keys, and the signing policy of either would not limit what that key signs.
