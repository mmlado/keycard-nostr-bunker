"""KeycardSigner against a fake card."""

import logging
import queue
import threading
import time
from types import SimpleNamespace

import pytest
from keycard import constants
from keycard.constants import DerivationOption, SigningAlgorithm
from keycard.exceptions import APDUError, CardInUseError, PINBlockedError, UntrustedCardError
from smartcard.Exceptions import CardConnectionException, NoCardException

from keycard_nostr_bunker import card as card_module
from keycard_nostr_bunker import schnorr
from keycard_nostr_bunker.card import CardError, CardNotPresent, KeycardSigner, list_readers
from keycard_nostr_bunker.config import KeycardConfig
from keycard_nostr_bunker.pcsc import PcscLost
from keycard_nostr_bunker.pin import CardPin
from keycard_nostr_bunker.signer import SignerUnavailable
from keycard_nostr_bunker.state import StateDir

SECKEY = (7).to_bytes(32, 'big')
KEY_UID = b'\x01' * 32
PATH = "m/43'/60'/1581'/0'/0"
READER = 'Fake Reader 00 00'


class FakeTransport:
    def __init__(self, card):
        self.card = card
        self.connected = None

    def connect(self, index=0):
        if self.card.empty:
            raise NoCardException('no card', hresult=0)
        if self.card.held:
            raise CardInUseError('Another program holds the card')
        self.connected = index

    def disconnect(self):
        self.connected = None


class FakeCard:
    def __init__(self, version, cas, pin='123456', key_loaded=True, seckey=SECKEY, empty=False,
                 key_uid=KEY_UID, pin_retries=3, blocked=False, raises=None, fail_next=None,
                 held=False):
        self.cas = cas
        self.empty = empty
        self.held = held
        self.transport = FakeTransport(self)
        self.version = version
        self.pin = pin
        self.key_loaded = key_loaded
        self.seckey = seckey
        self.key_uid = key_uid
        self.pin_retries = pin_retries
        self.blocked = blocked
        self.channel_open = False
        self.pin_verified = False
        self.raises = raises or {}
        self.fail_next = fail_next
        self.calls = []

    def _maybe_raise(self, method):
        if method in self.raises:
            raise self.raises[method]

    def select(self):
        self._maybe_raise('select')
        return SimpleNamespace(is_initialized=True, pin_retries=self.pin_retries,
                               key_uid=self.key_uid if self.key_loaded else b'')

    def open_secure_channel(self):
        self._maybe_raise('open_secure_channel')
        self.channel_open = True

    def verify_pin(self, pin):
        self.calls.append(('verify_pin', pin))
        if self.blocked:
            raise PINBlockedError()
        self.pin_verified = pin == self.pin
        return self.pin_verified

    def export_key(self, derivation_option, public_only, keypath=None, **_):
        self._maybe_raise('export_key')
        assert self.channel_open and self.pin_verified
        assert derivation_option == DerivationOption.DERIVE and keypath == PATH
        self.calls.append(('export_key', public_only))
        return SimpleNamespace(public_key=schnorr.uncompressed(schnorr.pubkey(self.seckey)),
                               private_key=None)

    def _maybe_fail(self):
        if self.fail_next is not None:
            error, self.fail_next = self.fail_next, None
            raise error

    def sign_with_path(self, digest, path, algorithm, **_):
        self._maybe_fail()
        assert path == PATH and algorithm == SigningAlgorithm.SCHNORR_BIP340
        self.calls.append(('sign', digest))
        return SimpleNamespace(signature=schnorr.sign(self.seckey, digest))

    def ecdh(self, public_key, path):
        self._maybe_fail()
        assert path == PATH and len(public_key) == 65 and public_key[0] == 4
        self.calls.append(('ecdh', public_key))
        return schnorr.ecdh_x(self.seckey, public_key[1:33])


class FakePresence:
    """What pcscd reports, one fed event per wait; feed returns once the watcher handled it."""

    def __init__(self):
        self.events = queue.Queue()
        self.current = set()
        self.handled = None
        self.closed = False

    def wait(self, timeout_ms):
        if self.handled is not None:
            self.handled.set()
            self.handled = None
        try:
            event, self.handled = self.events.get(timeout=timeout_ms / 1000)
        except queue.Empty:
            return set(self.current)
        if isinstance(event, Exception):
            raise event
        self.current = set(event)
        return set(event)

    def close(self):
        self.closed = True

    def feed(self, *events):
        handled = [threading.Event() for _ in events]
        for event, done in zip(events, handled):
            self.events.put((event, done))
        assert handled[-1].wait(5), 'the watcher did not handle the event'


@pytest.fixture
def rig(tmp_path, monkeypatch):
    """A signer factory; `cards` records every card the factory handed out."""
    monkeypatch.setattr(card_module, 'WAIT_MS', 20)
    monkeypatch.setattr(card_module, 'RETRY_MIN', 0.01)
    monkeypatch.setattr(card_module, 'RETRY_MAX', 0.02)
    monkeypatch.setattr(card_module, 'IN_USE_RETRY', 0.01)
    cards, presences, signers = [], [], []
    state = {'readers': [READER], 'card_kwargs': {}}
    config_file = tmp_path / 'config.toml'
    config_file.write_text('')

    def presence():
        presences.append(FakePresence())
        return presences[-1]

    def make(version=(4, 0), pin='123456', start=True, **cfg_kwargs):
        # No PIN in the signer's config, so only the CardPin can supply it.
        cfg = KeycardConfig(**cfg_kwargs)

        def factory(cas):
            cards.append(FakeCard(version, cas, **state['card_kwargs']))
            return cards[-1]

        card_pin = CardPin.resolve(pin, config_file, StateDir(tmp_path), environ={},
                                   prompt=lambda text: None)
        signer = KeycardSigner(cfg, card_pin, StateDir(tmp_path), factory,
                               lambda: list(state['readers']), presence)
        signers.append(signer)
        if start:
            signer.start()
        return signer

    yield SimpleNamespace(make=make, cards=cards, presences=presences, state=state, path=tmp_path)
    for signer in signers:
        signer.stop()


def verify_calls(card):
    return [c for c in card.calls if c[0] == 'verify_pin']


def test_signs_and_ecdh_on_card(rig):
    signer = rig.make()
    assert signer.present and signer.version == (4, 0) and signer.refused is None
    assert signer.pubkey == schnorr.pubkey(SECKEY)
    identity = (rig.path / 'user.pubkey').read_text()
    assert identity == f'{schnorr.pubkey(SECKEY).hex()}\n{KEY_UID.hex()}\n'
    digest = bytes(range(32))
    assert schnorr.verify(signer.pubkey, digest, signer.sign(digest))
    peer = (11).to_bytes(32, 'big')
    assert signer.ecdh(schnorr.pubkey(peer)) == schnorr.ecdh_x(peer, signer.pubkey)
    assert [c[0] for c in rig.cards[0].calls] == ['verify_pin', 'export_key', 'sign', 'ecdh']
    assert rig.cards[0].transport.connected == 0


def test_ecdh_cached_per_session(rig):
    signer = rig.make()
    peer = schnorr.pubkey((11).to_bytes(32, 'big'))
    assert signer.ecdh(peer) == signer.ecdh(peer)
    assert len([c for c in rig.cards[0].calls if c[0] == 'ecdh']) == 1
    signer.detach(READER)
    with pytest.raises(CardNotPresent):
        signer.ecdh(peer)
    signer.attach(READER)
    signer.ecdh(peer)
    assert len([c for c in rig.cards[1].calls if c[0] == 'ecdh']) == 1


def test_watcher_follows_the_card(rig):
    signer = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert signer.present and len(rig.cards) == 1
    pcscd.feed(set())
    assert not signer.present
    pcscd.feed({READER})
    assert signer.present and len(rig.cards) == 2


def test_lost_pcscd_closes_the_session_until_it_is_back(rig, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.card')
    signer = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(PcscLost('RPC transport error.'))
    assert not signer.present and rig.cards[0].transport.connected is None
    with pytest.raises(CardNotPresent, match='not present'):
        signer.sign(bytes(32))
    pcscd.feed(PcscLost('Service not available.'))
    pcscd.feed({READER})
    assert signer.present and len(rig.cards) == 2 and len(verify_calls(rig.cards[1])) == 1
    assert caplog.text.count('lost pcscd (RPC transport error.)') == 1
    assert 'Service not available' not in caplog.text
    assert caplog.text.count('pcscd is back') == 1


def test_refused_card_is_tried_again_after_pcscd_is_back(rig):
    signer = rig.make((3, 1))
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert len(rig.cards) == 1
    pcscd.feed(PcscLost('RPC transport error.'))
    assert signer.refused is None
    pcscd.feed({READER})
    assert len(rig.cards) == 2 and 'Schnorr' in signer.refused


def test_stop_ends_the_watcher(rig):
    signer = rig.make()
    watcher = signer._watcher
    signer.stop()
    assert not watcher.is_alive() and rig.presences[-1].closed
    assert not signer.present


def test_no_reader_at_start(rig):
    rig.state['readers'] = []
    signer = rig.make()
    assert not signer.present
    with pytest.raises(CardNotPresent):
        signer.pubkey
    with pytest.raises(CardNotPresent, match='not present'):
        signer.sign(bytes(32))
    rig.state['readers'] = [READER]
    signer.attach(READER)
    assert signer.present and signer.pubkey == schnorr.pubkey(SECKEY)


def test_empty_reader_then_insert(rig):
    rig.state['card_kwargs'] = {'empty': True}
    signer = rig.make()
    assert not signer.present and signer.refused is None
    rig.state['card_kwargs'] = {}
    signer.attach(READER)
    assert signer.present


def test_cached_pubkey_without_card(rig):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey(SECKEY).hex() + '\n')
    rig.state['readers'] = []
    signer = rig.make()
    assert signer.pubkey == schnorr.pubkey(SECKEY)
    with pytest.raises(CardNotPresent):
        signer.ecdh(schnorr.pubkey((11).to_bytes(32, 'big')))


def test_old_identity_file_gets_the_key_uid(rig):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey(SECKEY).hex() + '\n')
    rig.make()
    assert (rig.path / 'user.pubkey').read_text().splitlines()[1] == KEY_UID.hex()


def test_wrong_card_refused_before_the_pin(rig, caplog):
    (rig.path / 'user.pubkey').write_text(f'{schnorr.pubkey(SECKEY).hex()}\n{"02" * 32}\n')
    signer = rig.make()
    assert not signer.present
    assert 'key UID' in signer.refused and str(rig.path) not in signer.refused
    assert f'delete {rig.path / "user.pubkey"}' in caplog.text
    assert verify_calls(rig.cards[0]) == []
    assert rig.cards[0].transport.connected is None
    with pytest.raises(CardNotPresent, match='refused'):
        signer.sign(bytes(32))


def test_wrong_key_refused_after_the_pin(rig, caplog):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey((9).to_bytes(32, 'big')).hex() + '\n')
    signer = rig.make()
    assert not signer.present and 'not the known user key' in signer.refused
    assert str(rig.path) not in signer.refused and str(rig.path) in caplog.text
    assert rig.cards[0].transport.connected is None


def test_detach_drops_session_and_clears_refusal(rig):
    signer = rig.make()
    signer.detach('Other Reader')
    assert signer.present
    signer.detach(READER)
    assert not signer.present
    with pytest.raises(CardNotPresent):
        signer.sign(bytes(32))


def test_session_reopened_after_a_transmit_error(rig):
    signer = rig.make()
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    digest = bytes(range(32))
    assert schnorr.verify(signer.pubkey, digest, signer.sign(digest))
    assert len(rig.cards) == 2 and signer.present
    assert rig.cards[0].transport.connected is None and rig.cards[1].transport.connected == 0
    rig.cards[1].fail_next = APDUError(0x6982)
    assert schnorr.verify(signer.pubkey, digest, signer.sign(digest))
    assert len(rig.cards) == 3


def test_reopen_fails_when_the_card_is_gone(rig, caplog):
    signer = rig.make()
    rig.presences[-1].feed({READER})
    rig.cards[0].fail_next = CardConnectionException('removed')
    rig.state['card_kwargs'] = {'empty': True}
    with pytest.raises(CardNotPresent) as raised:
        signer.sign(bytes(32))
    assert str(raised.value) == 'Keycard not present'
    assert not signer.present and signer.refused is None
    assert not signer.held_elsewhere and in_use_warnings(caplog) == []
    assert refusal_of_a_request(signer) == 'Keycard not present'


def test_second_card_ignored_while_one_is_attached(rig):
    signer = rig.make()
    signer.attach('Second Reader')
    signer.attach(READER)
    assert len(rig.cards) == 1 and signer.present


def test_reader_filter(rig):
    rig.state['readers'] = [READER, 'Other Reader 01 00']
    signer = rig.make(reader='Other')
    assert signer.present and rig.cards[0].transport.connected == 1
    assert len(rig.cards) == 1


def test_wrong_pin_tried_once_and_remembered_across_a_reinsertion(rig, caplog):
    signer = rig.make(pin='000000')
    assert not signer.present and 'wrong PIN' in signer.refused
    assert verify_calls(rig.cards[0]) == [('verify_pin', '000000')]
    signer.detach(READER)
    (rig.path / 'pin.rejected').unlink()
    signer.attach(READER)
    assert len(rig.cards) == 2 and not signer.present
    assert verify_calls(rig.cards[1]) == [] and not rig.cards[1].channel_open
    assert 'rejected for this card earlier' in signer.refused
    assert str(rig.path) not in signer.refused
    assert f'delete {rig.path / "pin.rejected"}' in caplog.text


def test_a_wrong_pin_is_remembered_for_every_card_that_refused_it(rig):
    signer = rig.make(pin='000000')
    assert 'wrong PIN' in signer.refused
    signer.detach(READER)
    rig.state['card_kwargs'] = {'key_uid': b'\x02' * 32}
    signer.attach(READER)
    assert 'wrong PIN' in signer.refused
    assert verify_calls(rig.cards[1]) == [('verify_pin', '000000')]
    signer.stop()
    rig.state['card_kwargs'] = {}
    restarted = rig.make(pin='000000')
    assert not restarted.present and 'rejected for this card earlier' in restarted.refused
    assert rig.cards[2].key_uid == KEY_UID and verify_calls(rig.cards[2]) == []


def test_last_pin_attempt_is_not_spent(rig):
    rig.state['card_kwargs'] = {'pin_retries': 1}
    signer = rig.make()
    assert not signer.present
    assert signer.refused == ('only 1 PIN attempt left; not spending it. '
                              'Check the PIN with keycard-cli, or unblock it with the PUK')
    assert verify_calls(rig.cards[0]) == [] and not rig.cards[0].channel_open


def test_no_attempts_left_is_refused_as_blocked(rig):
    rig.state['card_kwargs'] = {'pin_retries': 0}
    signer = rig.make()
    assert signer.refused == 'PIN is blocked; unblock it with the PUK'
    assert verify_calls(rig.cards[0]) == [] and not rig.cards[0].channel_open


def test_a_refused_pin_is_not_logged_as_verified(rig, caplog):
    caplog.set_level(logging.INFO)
    signer = rig.make(pin='000000')
    assert 'wrong PIN' in signer.refused
    assert 'Keycard: PIN verified' not in caplog.messages


def test_a_reader_error_during_verify_pin_is_not_a_refusal(rig, monkeypatch):
    def lost(card, pin):
        card.calls.append(('verify_pin', pin))
        raise CardConnectionException('removed')

    monkeypatch.setattr(FakeCard, 'verify_pin', lost)
    signer = rig.make()
    assert not signer.present and signer.refused is None
    assert not (rig.path / 'pin.rejected').exists()


def test_a_pin_blocked_at_verify_is_refused_as_not_verified(rig):
    rig.state['card_kwargs'] = {'blocked': True}
    signer = rig.make()
    assert not signer.present and signer.refused == 'PIN not verified: PIN is blocked'
    assert not (rig.path / 'pin.rejected').exists()


def test_refused_reader_waits_for_a_different_card(rig):
    rig.state['card_kwargs'] = {'key_loaded': False}
    signer = rig.make()
    assert not signer.present and 'no key' in signer.refused
    assert rig.cards[0].transport.connected is None
    signer.attach(READER)
    assert len(rig.cards) == 1
    signer.detach(READER)
    assert signer.refused is None
    rig.state['card_kwargs'] = {}
    signer.attach(READER)
    assert signer.present


def test_old_applet_refused(rig):
    signer = rig.make((3, 1))
    assert not signer.present and 'Schnorr' in signer.refused
    assert verify_calls(rig.cards[0]) == []


UNEXPECTED = "unexpected error; see the bunker's log"
REFUSED_UNEXPECTED = f'Keycard refused: {UNEXPECTED}'

UNEXPECTED_ERRORS = pytest.mark.parametrize('method,error', [
    ('select', ValueError('bad state in /var/lib/bunker')),
    ('select', APDUError(0x6F00)),
    ('export_key', APDUError(0x6F00)),
    ('open_secure_channel', APDUError(0x6F00)),
], ids=['select-ValueError', 'select-APDUError', 'export_key-APDUError',
        'open_secure_channel-APDUError'])


def refusal_of_a_request(signer):
    with pytest.raises(CardNotPresent) as raised:
        signer.sign(bytes(32))
    return str(raised.value)


def logged_with_traceback(caplog, text):
    return any(r.levelno == logging.ERROR and r.exc_info and text in r.getMessage()
               for r in caplog.records)


def test_an_unreadable_pin_record_at_start_gives_clients_the_fixed_text(rig, caplog):
    record = rig.path / 'pin.rejected'
    record.mkdir()
    signer = rig.make()
    assert not signer.present and signer.refused == UNEXPECTED
    assert verify_calls(rig.cards[0]) == [] and not rig.cards[0].channel_open
    assert refusal_of_a_request(signer) == REFUSED_UNEXPECTED
    assert str(rig.path) not in signer.refused
    assert logged_with_traceback(caplog, str(record))


def test_an_unreadable_pin_record_on_a_reopen_refuses_the_reader(rig, caplog):
    signer = rig.make()
    record = rig.path / 'pin.rejected'
    record.mkdir()
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    assert refusal_of_a_request(signer) == REFUSED_UNEXPECTED
    assert not signer.present and signer.refused == UNEXPECTED
    assert len(rig.cards) == 2 and verify_calls(rig.cards[1]) == []
    assert logged_with_traceback(caplog, str(record))
    signer.attach(READER)
    assert len(rig.cards) == 2
    signer.detach(READER)
    record.rmdir()
    signer.attach(READER)
    assert signer.present and len(rig.cards) == 3


@UNEXPECTED_ERRORS
def test_an_unexpected_error_at_start_gives_clients_the_fixed_text(rig, caplog, method, error):
    rig.state['card_kwargs'] = {'raises': {method: error}}
    signer = rig.make()
    assert not signer.present and signer.refused == UNEXPECTED
    assert refusal_of_a_request(signer) == REFUSED_UNEXPECTED
    assert logged_with_traceback(caplog, f'{READER}: {error}')


@UNEXPECTED_ERRORS
def test_an_unexpected_error_on_a_reopen_gives_clients_the_fixed_text(rig, caplog, method, error):
    signer = rig.make()
    rig.state['card_kwargs'] = {'raises': {method: error}}
    rig.cards[0].fail_next = APDUError(0x6982)
    assert refusal_of_a_request(signer) == REFUSED_UNEXPECTED
    assert not signer.present and signer.refused == UNEXPECTED
    assert logged_with_traceback(caplog, f'{READER}: {error}')
    signer.attach(READER)
    assert len(rig.cards) == 2


@pytest.mark.parametrize('error', [
    CardConnectionException('reset again'), APDUError(0x6F00), ValueError('bad digest')],
    ids=['CardConnectionException', 'APDUError', 'ValueError'])
def test_an_operation_failing_after_a_reopen_gives_clients_the_fixed_text(rig, caplog, error):
    signer = rig.make()
    rig.state['card_kwargs'] = {'fail_next': error}
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    assert refusal_of_a_request(signer) == REFUSED_UNEXPECTED
    assert signer.present and signer.refused is None
    assert logged_with_traceback(caplog, f'{READER}: {error}')
    digest = bytes(range(32))
    assert schnorr.verify(signer.pubkey, digest, signer.sign(digest))
    assert len(rig.cards) == 2


def test_an_operation_failing_with_an_unexpected_error_keeps_the_session(rig, caplog):
    signer = rig.make()
    rig.cards[0].fail_next = ValueError(f'bad input from {rig.path}')
    peer = schnorr.pubkey((11).to_bytes(32, 'big'))
    with pytest.raises(CardNotPresent) as raised:
        signer.ecdh(peer)
    assert str(raised.value) == REFUSED_UNEXPECTED
    assert signer.present and signer.refused is None
    assert logged_with_traceback(caplog, str(rig.path))
    assert signer.ecdh(peer) == schnorr.ecdh_x((11).to_bytes(32, 'big'), signer.pubkey)
    assert len(rig.cards) == 1
    rig.cards[0].fail_next = CardConnectionException('removed')
    rig.state['card_kwargs'] = {'empty': True}
    assert refusal_of_a_request(signer) == 'Keycard not present'
    rig.state['card_kwargs'] = {}
    signer.attach(READER)
    assert signer.present


def test_an_unavailable_signer_from_an_operation_passes_through(rig):
    signer = rig.make()
    busy = SignerUnavailable('signer busy')
    rig.cards[0].fail_next = busy
    with pytest.raises(SignerUnavailable) as raised:
        signer.sign(bytes(32))
    assert raised.value is busy and signer.present
    rig.state['card_kwargs'] = {'fail_next': busy}
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    with pytest.raises(SignerUnavailable) as raised:
        signer.sign(bytes(32))
    assert raised.value is busy and signer.present and len(rig.cards) == 2


@pytest.mark.parametrize('reopen', [False, True], ids=['start', 'reopen'])
def test_an_untrusted_card_is_refused_with_its_own_message(rig, caplog, reopen):
    refused = 'card is not from a trusted Keycard CA'
    untrusted = UntrustedCardError('Identity Certificate is not signed by a trusted Keycard CA')
    signer = rig.make() if reopen else None
    rig.state['card_kwargs'] = {'raises': {'open_secure_channel': untrusted}}
    if signer is None:
        signer = rig.make()
    else:
        rig.cards[0].fail_next = APDUError(0x6982)
        assert refusal_of_a_request(signer) == f'Keycard refused: {refused}'
    assert not signer.present and signer.refused == refused
    assert refusal_of_a_request(signer) == f'Keycard refused: {refused}'
    assert verify_calls(rig.cards[-1]) == []
    assert (f'Keycard: {READER}: {refused}; a development card needs keycard.trust_test_ca '
            'or its CA in keycard.ca_public_keys') in caplog.messages
    assert not (rig.path / 'pin.rejected').exists()


def test_new_card_connects_exclusively():
    card = card_module._new_card([constants.OFFICIAL_CA_PUBLIC_KEY])
    assert card.transport.exclusive is True and card.transport.connection is None


IN_USE = 'Keycard in use by another program'
IN_USE_LOGGED = (f'Keycard: the card in {READER} is in use by another program; '
                 'opening it once it is free')


def in_use_warnings(caplog):
    return [r for r in caplog.records
            if r.levelno == logging.WARNING and 'in use by another program' in r.getMessage()]


def wait_for(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, 'timed out'
        time.sleep(0.005)


def test_a_card_held_at_start_is_opened_once_free(rig, caplog):
    rig.state['card_kwargs'] = {'held': True}
    signer = rig.make()
    assert not signer.present and signer.held_elsewhere and signer.refused is None
    assert [r.getMessage() for r in in_use_warnings(caplog)] == [IN_USE_LOGGED]
    assert refusal_of_a_request(signer) == IN_USE
    with pytest.raises(CardNotPresent, match=IN_USE):
        signer.pubkey
    rig.presences[-1].feed({READER})
    wait_for(lambda: len(rig.cards) >= 4)
    assert not signer.present and len(in_use_warnings(caplog)) == 1
    rig.state['card_kwargs'] = {}
    wait_for(lambda: signer.present)
    assert not signer.held_elsewhere
    assert verify_calls(rig.cards[-1]) == [('verify_pin', '123456')]
    digest = bytes(range(32))
    assert schnorr.verify(signer.pubkey, digest, signer.sign(digest))


def test_a_card_that_arrives_held_is_opened_once_free(rig, caplog):
    rig.state['card_kwargs'] = {'empty': True}
    signer = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert not signer.present and refusal_of_a_request(signer) == 'Keycard not present'
    assert in_use_warnings(caplog) == []
    pcscd.feed(set())
    rig.state['card_kwargs'] = {'held': True}
    pcscd.feed({READER})
    assert [r.getMessage() for r in in_use_warnings(caplog)] == [IN_USE_LOGGED]
    assert refusal_of_a_request(signer) == IN_USE
    rig.state['card_kwargs'] = {}
    wait_for(lambda: signer.present)
    assert len(in_use_warnings(caplog)) == 1


def test_a_card_held_on_a_reopen_is_opened_once_free(rig, caplog):
    signer = rig.make()
    rig.presences[-1].feed({READER})
    rig.state['card_kwargs'] = {'held': True}
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    assert refusal_of_a_request(signer) == IN_USE
    assert not signer.present and signer.refused is None
    assert rig.cards[0].transport.connected is None
    assert [r.getMessage() for r in in_use_warnings(caplog)] == [IN_USE_LOGGED]
    rig.state['card_kwargs'] = {}
    wait_for(lambda: signer.present)
    digest = bytes(range(32))
    assert schnorr.verify(signer.pubkey, digest, signer.sign(digest))
    assert len(in_use_warnings(caplog)) == 1


def test_a_held_card_taken_out_is_no_longer_waited_for(rig):
    rig.state['card_kwargs'] = {'held': True}
    signer = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert refusal_of_a_request(signer) == IN_USE
    pcscd.feed(set())
    assert refusal_of_a_request(signer) == 'Keycard not present'
    attempts = len(rig.cards)
    time.sleep(0.1)
    assert len(rig.cards) == attempts


def test_lost_pcscd_ends_the_wait_for_a_held_card(rig):
    rig.state['card_kwargs'] = {'held': True}
    signer = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert refusal_of_a_request(signer) == IN_USE
    pcscd.feed(PcscLost('RPC transport error.'), set())
    assert refusal_of_a_request(signer) == 'Keycard not present'


def test_a_held_card_is_tried_again_only_after_the_interval(rig, monkeypatch):
    monkeypatch.setattr(card_module, 'IN_USE_RETRY', 0.5)
    rig.state['card_kwargs'] = {'held': True}
    rig.make()
    rig.presences[-1].feed({READER})
    attempts = len(rig.cards)
    time.sleep(0.2)
    assert len(rig.cards) == attempts
    wait_for(lambda: len(rig.cards) > attempts)


def test_a_failed_try_of_a_held_card_keeps_the_wait(rig):
    rig.state['card_kwargs'] = {'held': True}
    signer = rig.make()
    rig.presences[-1].feed({READER})
    # pcscd still reports the card while one try fails with an ordinary card error.
    rig.state['card_kwargs'] = {'empty': True}
    wait_for(lambda: any(card.empty for card in rig.cards))
    assert refusal_of_a_request(signer) == IN_USE and signer.held_elsewhere
    rig.state['card_kwargs'] = {}
    wait_for(lambda: signer.present)


def test_a_held_card_waits_while_another_card_is_open(rig, caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.card')
    other = 'Other Reader 01 00'
    rig.state['readers'] = [other, READER]
    held = {other}
    connect = FakeTransport.connect

    def held_connect(transport, index=0):
        if rig.state['readers'][index] in held:
            raise CardInUseError('Another program holds the card')
        connect(transport, index)

    monkeypatch.setattr(FakeTransport, 'connect', held_connect)
    signer = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({other, READER})
    assert signer.present and rig.cards[-1].transport.connected == 1
    assert not signer.held_elsewhere
    time.sleep(0.1)
    assert caplog.text.count('already using') == 1
    pcscd.feed({other})
    assert not signer.present and refusal_of_a_request(signer) == IN_USE
    held.clear()
    wait_for(lambda: signer.present)
    assert rig.cards[-1].transport.connected == 0


def test_trusted_cas(rig):
    dev = '0317830be73e60535a18b9ebac1795d5247ad66073c943ece13fd05cd2ae7a3388'
    rig.make(trust_test_ca=True, ca_public_keys=[dev])
    assert rig.cards[0].cas == [constants.OFFICIAL_CA_PUBLIC_KEY, constants.TEST_CA_PUBLIC_KEY,
                                bytes.fromhex(dev)]


@pytest.mark.parametrize('hresult,hint', [
    (0x8010001D, 'is pcscd running'), (0x8010006A, 'polkit')])
def test_list_readers_without_pcscd(monkeypatch, hresult, hint):
    from smartcard.pcsc.PCSCExceptions import EstablishContextException

    def broken():
        raise EstablishContextException(hresult)

    monkeypatch.setattr(card_module, 'pcsc_readers', broken)
    with pytest.raises(CardError, match=hint):
        list_readers()
