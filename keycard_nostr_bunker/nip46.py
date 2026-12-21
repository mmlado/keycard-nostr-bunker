"""NIP-46 request dispatcher."""

import json
import logging
import re
from typing import Any, Callable

from . import envelope, nip01, nip04, nip44
from .admission import Admission, AdmissionError
from .config import SIGNING_KINDS_SETTING, SigningConfig
from .replay import ReplayWindow
from .signer import Signer, SignerUnavailable

log = logging.getLogger(__name__)

_HEX = re.compile(r'[0-9a-f]+')
# The longest method the bunker serves is 14 characters.
METHOD_SHOWN = 32
BAD_KIND = f'kind must be an integer from 0 to {nip01.MAX_KIND}'


class RequestError(Exception):
    pass


class Bunker:
    """Verifies and decrypts kind:24133 requests, serves them, signs the replies.

    transport: the bunker key clients address; user: the identity that signs;
    admission: who may connect and what each client may ask for; label, when
    given, names the identity at the start of each log line; kinds_setting is the
    setting a refused kind is said to be missing from.

    handle may run on several threads at once; the user signer serializes
    its own card access and admission its own state.
    """

    def __init__(self, transport: Signer, user: Signer, signing: SigningConfig,
                 admission: Admission, replay: ReplayWindow | None = None, label: str = '',
                 kinds_setting: str = SIGNING_KINDS_SETTING):
        self.transport = transport
        self.user = user
        self.signing = signing
        self.admission = admission
        self.replay = replay if replay is not None else ReplayWindow()
        self._tag = f'[{label}] ' if label else ''
        self._kinds = kinds_setting
        self._transport_shared: dict[str, bytes] = {}

    def handle(self, event: dict[str, Any], source: str = '') -> dict[str, Any] | None:
        """Serve one request event; returns the reply event, or None.

        source names the relay it came from, for the pending list.
        """
        if event.get('kind') != envelope.KIND:
            return None
        try:
            client = envelope.verify(event)
            if not self.replay.admit(event['id'], event['created_at'], client,
                                     self.admission.known(client)):
                return None
        except (ValueError, TypeError, KeyError) as e:
            log.warning('%sNIP-46 rejected event: %s', self._tag, e)
            return None
        legacy = envelope.is_legacy(event)
        try:
            request = envelope.unseal(event, self._transport_shared_x(client))
        except (ValueError, KeyError) as e:
            log.warning('%sNIP-46 bad request from %s: %s', self._tag, client, e)
            return None
        request_id = request.get('id')
        method = request.get('method')
        if request_id is None or not isinstance(method, str) or not method:
            return None
        params = request.get('params')
        params = params if isinstance(params, list) else []
        shown = _shown(method)
        log.debug('%sNIP-46 %s from %s...', self._tag, shown, client[:8])

        def fits(result: str) -> bool:
            return legacy or envelope.fits({'id': request_id, 'result': result, 'error': None})

        error = None
        try:
            result = self._dispatch(method, params, client, source, fits)
        except (RequestError, AdmissionError, SignerUnavailable) as e:
            result, error = '', str(e)
        except Exception as e:
            log.exception('%sNIP-46 %s failed', self._tag, shown)
            result, error = '', f'{shown} failed: {e}'

        try:
            reply = self._reply(client, request_id, result, error, legacy)
        except ValueError as e:
            log.warning('%sNIP-46 %s: cannot encrypt the reply: %s', self._tag, shown, e)
            error = f'{shown} failed: reply exceeds the NIP-44 size limit'
            try:
                reply = self._reply(client, request_id, '', error, legacy)
            except ValueError:
                return None
        log.info('%sNIP-46 %s -> %s', self._tag, _label(shown, params), error or 'ok')
        return reply

    def _dispatch(self, method: str, params: list, client: str, source: str,
                  fits: Callable[[str], bool]) -> str:
        if method == 'connect':
            secret = str(params[1]) if len(params) > 1 and params[1] is not None else ''
            requested = params[2] if len(params) > 2 else None
            return self.admission.connect(client, secret, requested, source)
        if not self.admission.admitted(client):
            log.info('%sNIP-46 %s from unauthorized %s', self._tag, _shown(method), client)
            raise AdmissionError('unauthorized')
        if method == 'sign_event':
            return self._sign_event(params, fits)
        match method:
            case 'get_public_key':
                return self.user.pubkey.hex()
            case 'ping':
                return 'pong'
            case 'nip44_encrypt':
                return nip44.encrypt(_param(params, 1), self._user_key(_param(params, 0)))
            case 'nip44_decrypt':
                return nip44.decrypt(_param(params, 1), self._user_key(_param(params, 0)))
            case 'nip04_encrypt':
                return nip04.encrypt(_param(params, 1), self._user_shared_x(_param(params, 0)))
            case 'nip04_decrypt':
                return nip04.decrypt(_param(params, 1), self._user_shared_x(_param(params, 0)))
            case _:
                raise RequestError(f'unsupported method: {_shown(method)}')

    def _sign_event(self, params: list, fits: Callable[[str], bool]) -> str:
        unsigned = _unsigned(params)
        kind = _kind(unsigned)
        if kind is None:
            raise RequestError(BAD_KIND)
        if not self._approved(kind):
            raise RequestError(f'kind {kind} is not in {self._kinds}')
        # A signature is 64 bytes whatever it signs, so the reply's size is known before signing.
        event = nip01.finalize_event(unsigned, self.user.pubkey.hex(), lambda digest: bytes(64))
        if not fits(_event_json(event)):
            raise RequestError('sign_event failed: reply exceeds the NIP-44 size limit')
        event['sig'] = self.user.sign(bytes.fromhex(event['id'])).hex()
        return _event_json(event)

    def _approved(self, kind: int) -> bool:
        return self.signing.policy == 'all' or kind in self.signing.allowed_kinds

    def _user_shared_x(self, peer: Any) -> bytes:
        if not isinstance(peer, str) or not _hex(peer.lower(), 64):
            raise RequestError('invalid peer pubkey')
        return self.user.ecdh(bytes.fromhex(peer))

    def _user_key(self, peer: Any) -> bytes:
        return nip44.conversation_key(self._user_shared_x(peer))

    def _transport_shared_x(self, client: str) -> bytes:
        shared = self._transport_shared.get(client)
        if shared is None:
            shared = self.transport.ecdh(bytes.fromhex(client))
            # Only admitted clients are cached, so the cache stays bounded.
            if self.admission.admitted(client):
                self._transport_shared[client] = shared
        return shared

    def _reply(self, client: str, request_id: Any, result: str, error: str | None,
               legacy: bool) -> dict[str, Any]:
        return envelope.seal({'id': request_id, 'result': result, 'error': error},
                             self.transport, client, self._transport_shared_x(client), legacy)


class Router:
    """Hands each request event to the bunker whose bunker key its p tag names."""

    def __init__(self, bunkers: list[Bunker]):
        self._by_key = {bunker.transport.pubkey.hex(): bunker for bunker in bunkers}
        if len(self._by_key) != len(bunkers):
            raise ValueError('two bunkers have the same bunker key')

    @property
    def bunker_keys(self) -> list[str]:
        return list(self._by_key)

    def handle(self, event: dict[str, Any], source: str = '') -> dict[str, Any] | None:
        bunker = self._addressed(event)
        if bunker is None:
            log.debug('NIP-46 event names no bunker key of ours')
            return None
        return bunker.handle(event, source)

    def _addressed(self, event: dict[str, Any]) -> Bunker | None:
        tags = event.get('tags')
        for tag in tags if isinstance(tags, list) else []:
            if isinstance(tag, list) and len(tag) > 1 and tag[0] == 'p' \
                    and isinstance(tag[1], str) and tag[1] in self._by_key:
                return self._by_key[tag[1]]
        return None


def _hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and _HEX.fullmatch(value) is not None


def _event_json(event: dict[str, Any]) -> str:
    return json.dumps(event, separators=(',', ':'), ensure_ascii=False)


def _unsigned(params: list) -> dict[str, Any]:
    raw = _param(params, 0)
    unsigned = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(unsigned, dict):
        raise RequestError('event is not an object')
    return unsigned


def _kind(unsigned: dict[str, Any]) -> int | None:
    kind = unsigned.get('kind')
    # Not isinstance: JSON true would pass as an int.
    return kind if type(kind) is int and 0 <= kind <= nip01.MAX_KIND else None


def _label(method: str, params: list) -> str:
    """The method as the log shows it: for sign_event with the kind."""
    if method == 'sign_event':
        try:
            kind = _kind(_unsigned(params))
        except (RequestError, ValueError):
            kind = None
        if kind is not None:
            return f'sign_event kind {kind}'
    return method


def _shown(method: str) -> str:
    return method if len(method) <= METHOD_SHOWN else method[:METHOD_SHOWN] + '...'


def _param(params: list, index: int) -> Any:
    if len(params) <= index:
        raise RequestError(f'missing parameter {index}')
    return params[index]
