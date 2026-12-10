"""An identity as clients reach it: its bunker key, state directory, admission and bunker URL."""

from typing import Callable

from .admission import Admission, Approver
from .config import Config
from .signer import SoftwareSigner
from .state import StateDir


def bunker_url(pubkey_hex: str, relays: list[str], secret: str) -> str:
    params = [f'relay={url}' for url in relays]
    if secret:
        params.append(f'secret={secret}')
    return f'bunker://{pubkey_hex}?' + '&'.join(params)


class Identity:
    """What the config says about one identity's bunker key, state directory and admission."""

    def __init__(self, cfg: Config):
        self._relays = cfg.relay.urls
        self._connection = cfg.connection
        self.state = StateDir.for_signer_key(cfg.signer.key_file)
        self._bunker_key: SoftwareSigner | None = None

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
        connection = self._connection
        return Admission(self.state, secret=connection.secret, rotate=connection.rotate_secret,
                         approver=approver, authorized=connection.authorized_clients,
                         on_rotate=on_rotate)

    def url(self, admission: Admission) -> str:
        """The bunker URL with the admission's current secret; the bunker key must exist."""
        key = self.bunker_key()
        if key is None:
            raise RuntimeError(f'{self.state.signer_key} does not exist yet')
        return bunker_url(key.pubkey.hex(), self._relays, admission.secret)
