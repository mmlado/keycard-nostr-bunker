"""Keycard-backed signer.

Applet 4.x signs BIP-340 Schnorr and computes ECDH on the card. Older applets
can do neither and are ignored as if no card were inserted.

The signer runs without a card: it watches the PC/SC readers, opens a session
when the card is inserted and drops it when the card is removed. Until then
signing and ECDH raise CardNotPresent. When pcscd goes away the session is
dropped too, and the card is opened again once pcscd is back.
"""

import logging
import threading
import time
from typing import Callable, TypeVar

from keycard import KeyCard, constants
from keycard.constants import DerivationOption, SigningAlgorithm
from keycard.exceptions import CardInUseError, KeyCardError, PINBlockedError, UntrustedCardError
from keycard.transport import Transport
from smartcard.Exceptions import SmartcardException
from smartcard.pcsc.PCSCExceptions import BaseSCardException
from smartcard.System import readers as pcsc_readers

from . import schnorr
from .pcsc import PcscLost, PcscPresence, Presence, hint
from .state import StateDir, write_private
from .config import KeycardConfig
from .errors import CardError
from .pin import CardPin
from .signer import SignerUnavailable

log = logging.getLogger(__name__)

T = TypeVar('T')

MIN_APPLET_VERSION = (4, 0)
WAIT_MS = 1000
RETRY_MIN = 1.0
RETRY_MAX = 30.0
IN_USE_RETRY = 2.0
UNEXPECTED = "unexpected error; see the bunker's log"
IN_USE = 'Keycard in use by another program'


def _logged(e: Exception) -> str:
    fix = getattr(e, 'fix', '')
    return f'{e}; {fix}' if fix else str(e)


def _refusal(reader: str, e: Exception) -> str:
    """Log the error; clients see a CardError's message, never the text of another error."""
    if isinstance(e, CardError):
        log.error('Keycard: %s: %s', reader, _logged(e))
        return str(e)
    log.error('Keycard: %s: %s', reader, e, exc_info=e)
    return UNEXPECTED


class CardNotPresent(CardError, SignerUnavailable):
    pass


def _new_card(ca_public_keys: list[bytes]) -> KeyCard:
    return KeyCard(transport=Transport(exclusive=True), ca_public_keys=ca_public_keys)


def list_readers() -> list[str]:
    try:
        return [str(reader) for reader in pcsc_readers()]
    except (SmartcardException, BaseSCardException) as e:
        raise CardError(f'PC/SC not available: {e}; {hint(e.hresult)}') from e


class _Session:
    def __init__(self, card: KeyCard, reader: str, version: tuple[int, int]):
        self.card = card
        self.reader = reader
        self.version = version
        # Per-peer ECDH results; dies with the session, so nothing survives the card.
        self.shared: dict[bytes, bytes] = {}


class KeycardSigner:
    def __init__(self, cfg: KeycardConfig, pin: CardPin, state: StateDir,
                 card_factory: Callable[[list[bytes]], KeyCard] = _new_card,
                 readers_fn: Callable[[], list[str]] = list_readers,
                 presence_factory: Callable[[], Presence] | None = PcscPresence):
        self._cfg = cfg
        self._pin = pin
        self._pubkey_file = state.user_pubkey
        self._card_factory = card_factory
        self._readers_fn = readers_fn
        self._presence_factory = presence_factory
        self._watcher: threading.Thread | None = None
        self._stopping = threading.Event()
        self._lock = threading.RLock()
        self._session: _Session | None = None
        self._failed: set[str] = set()
        self._held: dict[str, float] = {}
        self.refused: str | None = None
        self._pubkey: bytes | None = None
        self._key_uid: bytes | None = None
        self._load_identity()

    @property
    def pubkey(self) -> bytes:
        if self._pubkey is None:
            raise CardNotPresent(IN_USE if self.held_elsewhere else 'Keycard not present')
        return self._pubkey

    @property
    def present(self) -> bool:
        return self._session is not None

    @property
    def held_elsewhere(self) -> bool:
        return self._session is None and bool(self._held)

    @property
    def version(self) -> tuple[int, int]:
        return self._session.version if self._session else (0, 0)

    def start(self) -> None:
        """Open a session with a card already inserted, then watch the readers."""
        readers = self._readers_fn()
        if not readers:
            log.warning('Keycard: no reader found, waiting for one')
        for reader in readers:
            self.attach(reader)
        if self._presence_factory is not None:
            self._stopping.clear()
            self._watcher = threading.Thread(target=self._watch, args=(self._presence_factory(),),
                                             name='keycard-watch', daemon=True)
            self._watcher.start()

    def stop(self) -> None:
        if self._watcher is not None:
            self._stopping.set()
            self._watcher.join(timeout=WAIT_MS / 1000 + 1)
            self._watcher = None
        with self._lock:
            self._drop()

    def attach(self, reader: str) -> None:
        """Open a session with the card in this reader; errors are logged."""
        with self._lock:
            if self._cfg.reader and self._cfg.reader not in reader:
                log.info('Keycard: ignoring reader %s', reader)
                return
            if self._session is not None:
                if self._session.reader != reader:
                    log.info('Keycard: already using %s, ignoring %s', self._session.reader, reader)
                return
            if reader in self._failed:
                log.debug('Keycard: %s was refused, waiting for a different card', reader)
                return
            try:
                self._open(reader)
            except CardInUseError:
                self._note_in_use(reader)
                return
            except SmartcardException as e:
                log.debug('Keycard: no card in %s: %s', reader, e)
                if reader in self._held:
                    # pcscd still reports a card there, so a failed try does not end the wait.
                    self._held[reader] = time.monotonic() + IN_USE_RETRY
                    return
            except Exception as e:
                self._failed.add(reader)
                self.refused = _refusal(reader, e)
            self._held.pop(reader, None)

    def detach(self, reader: str) -> None:
        with self._lock:
            self._failed.discard(reader)
            self._held.pop(reader, None)
            self.refused = None
            if self._session is not None and self._session.reader == reader:
                log.warning('Keycard: card removed from %s', reader)
                self._drop()

    def _watch(self, presence: Presence) -> None:
        present: set[str] = set()
        lost = False
        delay = RETRY_MIN
        try:
            while not self._stopping.is_set():
                try:
                    now = presence.wait(WAIT_MS)
                except PcscLost as e:
                    if not lost:
                        lost = True
                        present = set()
                        log.warning('Keycard: lost pcscd (%s); waiting for it to come back', e)
                        self._pcscd_lost()
                    self._stopping.wait(delay)
                    delay = min(delay * 2, RETRY_MAX)
                    continue
                if lost:
                    lost = False
                    delay = RETRY_MIN
                    log.info('Keycard: pcscd is back')
                for reader in present - now:
                    self.detach(reader)
                for reader in now - present:
                    self.attach(reader)
                present = now
                self._retry_held(present)
        finally:
            presence.close()

    def _note_in_use(self, reader: str) -> None:
        if reader in self._held:
            log.debug('Keycard: the card in %s is still in use by another program', reader)
        else:
            log.warning('Keycard: the card in %s is in use by another program; '
                        'opening it once it is free', reader)
        self._held[reader] = time.monotonic() + IN_USE_RETRY

    def _retry_held(self, present: set[str]) -> None:
        # Another program letting go of a card does not change which readers hold one.
        with self._lock:
            if self._session is not None:
                return
            due = [reader for reader, at in self._held.items()
                   if reader in present and at <= time.monotonic()]
            for reader in due:
                self.attach(reader)

    def _pcscd_lost(self) -> None:
        """Its card handles died with it; the cards are opened again when it is back."""
        with self._lock:
            self._drop()
            self._failed.clear()
            self._held.clear()
            self.refused = None

    def sign(self, digest: bytes) -> bytes:
        with self._lock:
            return self._call(lambda card: card.sign_with_path(
                digest, self._cfg.key_path,
                algorithm=SigningAlgorithm.SCHNORR_BIP340).signature)

    def ecdh(self, peer_pubkey: bytes) -> bytes:
        peer = schnorr.uncompressed(peer_pubkey)
        with self._lock:
            cached = self._require().shared.get(peer_pubkey)
            if cached is not None:
                return cached
            shared = self._call(lambda card: card.ecdh(peer, self._cfg.key_path))
            self._require().shared[peer_pubkey] = shared
            return shared

    def _open(self, reader: str) -> None:
        readers = self._readers_fn()
        if reader not in readers:
            raise CardError(f'reader {reader} not found')
        card = self._card_factory(self._trusted_cas())
        card.transport.connect(readers.index(reader))
        try:
            self._open_session(card, reader)
        except BaseException:
            try:
                card.transport.disconnect()
            except Exception:
                pass
            raise

    def _open_session(self, card: KeyCard, reader: str) -> None:
        info = card.select()
        version = card.version
        log.info('Keycard: applet %d.%d in %s', version[0], version[1], reader)
        if version < MIN_APPLET_VERSION:
            raise CardError(f'applet {version[0]}.{version[1]} has no Schnorr or ECDH')
        if not info.is_initialized:
            raise CardError('card is not initialized')
        if not info.key_uid:
            raise CardError('card has no key loaded')
        key_uid = bytes(info.key_uid)
        if self._key_uid is not None and key_uid != self._key_uid:
            raise CardError('not the known user card (key UID differs); insert the right card',
                            f'after loading a new key, delete {self._pubkey_file}')

        def verify(pin: str) -> bool:
            try:
                card.open_secure_channel()
            except UntrustedCardError as e:
                raise CardError('card is not from a trusted Keycard CA',
                                'a development card needs keycard.trust_test_ca '
                                'or its CA in keycard.ca_public_keys') from e
            try:
                return card.verify_pin(pin)
            except PINBlockedError as e:
                # Blocked says nothing about this PIN, so it is not recorded as wrong.
                raise CardError(f'PIN not verified: {e}') from e

        self._pin.unlock(key_uid, info.pin_retries, verify)
        log.info('Keycard: PIN verified')
        pubkey = self._export_pubkey(card)
        if self._pubkey is not None and pubkey != self._pubkey:
            raise CardError('the key on the card is not the known user key',
                            f'after changing key_path ({self._cfg.key_path}), '
                            f'delete {self._pubkey_file}')
        if self._pubkey is None or self._key_uid is None:
            self._pubkey, self._key_uid = pubkey, key_uid
            self._save_identity()
        self._session = _Session(card, reader, version)
        self.refused = None
        self._failed.discard(reader)
        log.info('Keycard: ready')

    def _drop(self) -> None:
        if self._session is None:
            return
        try:
            self._session.card.transport.disconnect()
        except Exception:
            pass
        self._session = None

    def _require(self) -> _Session:
        if self._session is None:
            if self.refused:
                raise CardNotPresent(f'Keycard refused: {self.refused}')
            if self._held:
                raise CardNotPresent(IN_USE)
            raise CardNotPresent('Keycard not present')
        return self._session

    def _call(self, op: Callable[[KeyCard], T]) -> T:
        session = self._require()
        try:
            return op(session.card)
        except (SmartcardException, KeyCardError) as e:
            log.warning('Keycard: %s; reopening the session', e)
        except SignerUnavailable:
            raise
        except Exception as e:
            raise CardNotPresent(f'Keycard refused: {_refusal(session.reader, e)}') from e
        reader = session.reader
        self._drop()
        try:
            self._open(reader)
        except CardInUseError as e:
            self._note_in_use(reader)
            raise CardNotPresent(IN_USE) from e
        except SmartcardException as e:
            log.warning('Keycard: reopening %s failed: %s', reader, e)
            raise CardNotPresent('Keycard not present') from e
        except Exception as e:
            self._failed.add(reader)
            self.refused = _refusal(reader, e)
            raise CardNotPresent(f'Keycard refused: {self.refused}') from e
        session = self._require()
        try:
            return op(session.card)
        except SignerUnavailable:
            raise
        except Exception as e:
            raise CardNotPresent(f'Keycard refused: {_refusal(session.reader, e)}') from e

    def _trusted_cas(self) -> list[bytes]:
        cas = [constants.OFFICIAL_CA_PUBLIC_KEY]
        if self._cfg.trust_test_ca:
            cas.append(constants.TEST_CA_PUBLIC_KEY)
        cas.extend(bytes.fromhex(key) for key in self._cfg.ca_public_keys)
        return cas

    def _export_pubkey(self, card: KeyCard) -> bytes:
        exported = card.export_key(
            DerivationOption.DERIVE, public_only=True, keypath=self._cfg.key_path)
        if not exported.public_key:
            raise CardError('card returned no public key')
        return exported.public_key[1:33]

    def _load_identity(self) -> None:
        if not self._pubkey_file.exists():
            return
        lines = self._pubkey_file.read_text().split()
        if lines:
            self._pubkey = bytes.fromhex(lines[0])
        if len(lines) > 1:
            self._key_uid = bytes.fromhex(lines[1])

    def _save_identity(self) -> None:
        assert self._pubkey is not None and self._key_uid is not None
        write_private(self._pubkey_file, f'{self._pubkey.hex()}\n{self._key_uid.hex()}\n')
