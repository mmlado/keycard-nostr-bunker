"""Each identity as clients reach it: its bunker key, state directory, admission and bunker URL.

Each identity has its own (docs/adr/0001-each-identity-has-its-own-bunker-key.md). The
default one, at keycard.key_path, keeps the directory of signer.key; the others live
below it.
"""

from typing import Callable

from .admission import Admission, Approver
from .config import DEFAULT_IDENTITY, Config, IdentityConfig
from .signer import SoftwareSigner
from .state import StateDir


def bunker_url(pubkey_hex: str, relays: list[str], secret: str) -> str:
    params = [f'relay={url}' for url in relays]
    if secret:
        params.append(f'secret={secret}')
    return f'bunker://{pubkey_hex}?' + '&'.join(params)


class Identity:
    """What the config says about one identity's key, bunker key, state directory and admission.

    label is the name in texts that would be ambiguous otherwise: empty while the
    config has one identity, so a bunker with one identity says what it always said.
    """

    def __init__(self, cfg: Config, entry: IdentityConfig | None = None):
        self._relays = cfg.relay.urls
        default = StateDir.for_signer_key(cfg.signer.key_file)
        connection = cfg.connection
        if entry is None:
            entry = IdentityConfig(DEFAULT_IDENTITY, cfg.keycard.key_path, cfg.signing,
                                   connection.secret, connection.rotate_secret)
            self.state = default
            self._authorized = connection.authorized_clients
        else:
            self.state = default.identity(entry.name)
            self._authorized = []
        self._secret, self._rotate = entry.secret, entry.rotate_secret
        self.name = entry.name
        self.key_path = entry.key_path
        self.signing = entry.signing
        self.kinds_setting = entry.kinds_setting
        self.label = entry.name if cfg.extra_identities else ''
        self._bunker_key: SoftwareSigner | None = None

    @property
    def tag(self) -> str:
        """The start of each line the log or the terminal shows for this identity."""
        return f'[{self.label}] ' if self.label else ''

    def bunker_key(self) -> SoftwareSigner | None:
        """The bunker key, or None until the bunker has run once."""
        if self._bunker_key is None and self.state.signer_key.exists():
            self._bunker_key = SoftwareSigner.load(self.state.signer_key)
        return self._bunker_key

    def make_bunker_key(self) -> SoftwareSigner:
        if self._bunker_key is None:
            self._bunker_key = SoftwareSigner.load_or_generate(self.state.signer_key)
        return self._bunker_key

    def admission(self, approver: Approver | None = None,
                  on_rotate: Callable[[], None] | None = None) -> Admission:
        return Admission(self.state, secret=self._secret, rotate=self._rotate,
                         approver=approver, authorized=self._authorized,
                         on_rotate=on_rotate, label=self.label)

    def url(self, admission: Admission) -> str:
        """The bunker URL with the admission's current secret; the bunker key must exist."""
        key = self.bunker_key()
        if key is None:
            raise RuntimeError(f'{self.state.signer_key} does not exist yet')
        return bunker_url(key.pubkey.hex(), self._relays, admission.secret)


def identities(cfg: Config) -> list[Identity]:
    """Every identity the config names, the default one first."""
    return [Identity(cfg)] + [Identity(cfg, entry) for entry in cfg.extra_identities]


def named(cfg: Config, name: str) -> Identity:
    """The identity with this name; raises ValueError naming the others."""
    every = identities(cfg)
    for identity in every:
        if identity.name == name:
            return identity
    raise ValueError(f'no identity named {name}; the config has '
                     + ', '.join(identity.name for identity in every))
