"""The card session and its identities against a fake card."""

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
from keycard_nostr_bunker.card import CardError, CardNotPresent, CardSession, list_readers
from keycard_nostr_bunker.config import KeycardConfig
from keycard_nostr_bunker.pcsc import PcscLost
from keycard_nostr_bunker.pin import CardPin
from keycard_nostr_bunker.signer import SignerUnavailable
from keycard_nostr_bunker.state import StateDir

SECKEY = (7).to_bytes(32, 'big')
KEY_UID = b'\x01' * 32
PATH = "m/43'/60'/1581'/0'/0"
SECKEY2 = (5).to_bytes(32, 'big')
PATH2 = "m/44'/1237'/1'/0/0"
READER = 'Fake Reader 00 00'


class FakeTransport:
    def __init__(self, card, reader):
        self.card = card
        self.reader = reader
        self.connected = None

    def connect(self):
        if self.card.empty:
            raise NoCardException('no card', hresult=0)
        if self.card.held:
            raise CardInUseError('Another program holds the card')
        self.connected = self.reader

    def disconnect(self):
        self.connected = None


class FakeCard:
    def __init__(self, version, cas, reader, pin='123456', key_loaded=True, empty=False,
                 key_uid=KEY_UID, pin_retries=3, blocked=False, raises=None, fail_next=None,
                 held=False, keys=None):
        self.cas = cas
        self.empty = empty
        self.held = held
        self.transport = FakeTransport(self, reader)
        self.version = version
        self.pin = pin
        self.key_loaded = key_loaded
        self.keys = keys or {PATH: SECKEY}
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
        assert derivation_option == DerivationOption.DERIVE and keypath in self.keys
        self.calls.append(('export_key', public_only))
        return SimpleNamespace(public_key=schnorr.uncompressed(schnorr.pubkey(self.keys[keypath])),
                               private_key=None)

    def _maybe_fail(self):
        if self.fail_next is not None:
            error, self.fail_next = self.fail_next, None
            raise error

    def sign_with_path(self, digest, path, algorithm, **_):
        self._maybe_fail()
        assert path in self.keys and algorithm == SigningAlgorithm.SCHNORR_BIP340
        self.calls.append(('sign', digest))
        return SimpleNamespace(signature=schnorr.sign(self.keys[path], digest))

    def ecdh(self, public_key, path):
        self._maybe_fail()
        assert path in self.keys and len(public_key) == 65 and public_key[0] == 4
        self.calls.append(('ecdh', public_key))
        return schnorr.ecdh_x(self.keys[path], public_key[1:33])


class FakePresence:
    """What pcscd reports, one fed event per wait; feed returns once the watcher handled it."""

    def __init__(self):
        self.events = queue.Queue()
        self.current = set()
        self.handled = None
        self.closed = False
        # A hung pcscd call ignores the timeout.
        self.hung = False

    def wait(self, timeout_ms):
        if self.handled is not None:
            self.handled.set()
            self.handled = None
        try:
            event, self.handled = self.events.get(timeout=None if self.hung else timeout_ms / 1000)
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
    """Makes a card session with one identity; `cards` records every card the factory handed out."""
    monkeypatch.setattr(card_module, 'WAIT_MS', 20)
    monkeypatch.setattr(card_module, 'RETRY_MIN', 0.01)
    monkeypatch.setattr(card_module, 'RETRY_MAX', 0.02)
    monkeypatch.setattr(card_module, 'IN_USE_RETRY', 0.01)
    cards, presences, sessions = [], [], []
    state = {'readers': [READER], 'card_kwargs': {}}
    config_file = tmp_path / 'config.toml'
    config_file.write_text('')
    # Each identity has its own state directory (ADR 0001).
    agent_file = tmp_path / 'agent' / 'user.pubkey'
    agent_file.parent.mkdir()

    def presence():
        presences.append(FakePresence())
        return presences[-1]

    def make(version=(4, 0), pin='123456', start=True, identity=True, **cfg_kwargs):
        # No PIN in the session's config, so only the CardPin can supply it.
        cfg = KeycardConfig(**cfg_kwargs)

        def factory(cas, reader):
            cards.append(FakeCard(version, cas, reader, **state['card_kwargs']))
            return cards[-1]

        card_pin = CardPin.resolve(pin, config_file, StateDir(tmp_path), environ={},
                                   prompt=lambda text: None)
        session = CardSession(cfg, card_pin, factory, lambda: list(state['readers']), presence)
        user = (session.add_identity(cfg.key_path, StateDir(tmp_path).user_pubkey)
                if identity else None)
        sessions.append(session)
        if start:
            session.start()
        return session, user

    yield SimpleNamespace(make=make, cards=cards, presences=presences, state=state, path=tmp_path,
                          agent_file=agent_file)
    for session in sessions:
        session.stop()


def verify_calls(card):
    return [c for c in card.calls if c[0] == 'verify_pin']


def pubkey_file_text(pubkey):
    return f'{pubkey.hex()}\n{KEY_UID.hex()}\n'


def test_signs_and_ecdh_on_card(rig):
    session, user = rig.make()
    assert session.present and session.version == (4, 0) and session.refused is None
    assert user.pubkey == schnorr.pubkey(SECKEY)
    remembered = (rig.path / 'user.pubkey').read_text()
    assert remembered == pubkey_file_text(schnorr.pubkey(SECKEY))
    digest = bytes(range(32))
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    peer = (11).to_bytes(32, 'big')
    assert user.ecdh(schnorr.pubkey(peer)) == schnorr.ecdh_x(peer, user.pubkey)
    assert [c[0] for c in rig.cards[0].calls] == ['verify_pin', 'export_key', 'sign', 'ecdh']
    assert rig.cards[0].transport.connected == READER


def test_ecdh_cached_per_session(rig):
    _, user = rig.make()
    pcscd = rig.presences[-1]
    peer = schnorr.pubkey((11).to_bytes(32, 'big'))
    assert user.ecdh(peer) == user.ecdh(peer)
    assert len([c for c in rig.cards[0].calls if c[0] == 'ecdh']) == 1
    pcscd.feed({READER}, set())
    with pytest.raises(CardNotPresent):
        user.ecdh(peer)
    pcscd.feed({READER})
    user.ecdh(peer)
    assert len([c for c in rig.cards[1].calls if c[0] == 'ecdh']) == 1


def test_ecdh_is_cached_per_peer(rig):
    _, user = rig.make()
    a, b = (11).to_bytes(32, 'big'), (13).to_bytes(32, 'big')
    assert user.ecdh(schnorr.pubkey(a)) == schnorr.ecdh_x(a, user.pubkey)
    assert user.ecdh(schnorr.pubkey(b)) == schnorr.ecdh_x(b, user.pubkey)


def test_ecdh_after_a_reopen_is_cached_on_the_new_card(rig):
    _, user = rig.make()
    peer = schnorr.pubkey((11).to_bytes(32, 'big'))
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    user.ecdh(peer)
    user.ecdh(peer)
    assert len(rig.cards) == 2
    assert len([c for c in rig.cards[1].calls if c[0] == 'ecdh']) == 1


def test_watcher_follows_the_card(rig):
    session, _ = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert session.present and len(rig.cards) == 1
    pcscd.feed(set())
    assert not session.present
    pcscd.feed({READER})
    assert session.present and len(rig.cards) == 2


def test_lost_pcscd_closes_the_session_until_it_is_back(rig, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.card')
    session, user = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(PcscLost('RPC transport error.'))
    assert not session.present and rig.cards[0].transport.connected is None
    with pytest.raises(CardNotPresent, match='not present'):
        user.sign(bytes(32))
    pcscd.feed(PcscLost('Service not available.'))
    pcscd.feed({READER})
    assert session.present and len(rig.cards) == 2 and len(verify_calls(rig.cards[1])) == 1
    assert caplog.text.count('lost pcscd (RPC transport error.)') == 1
    assert 'Service not available' not in caplog.text
    assert caplog.text.count('pcscd is back') == 1


def test_refused_card_is_tried_again_after_pcscd_is_back(rig):
    session, _ = rig.make((3, 1))
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert len(rig.cards) == 1
    pcscd.feed(PcscLost('RPC transport error.'))
    assert session.refused is None
    pcscd.feed({READER})
    assert len(rig.cards) == 2 and 'Schnorr' in session.refused


def test_stop_ends_the_watcher(rig):
    session, _ = rig.make()
    watcher = session._watcher
    session.stop()
    assert not watcher.is_alive() and rig.presences[-1].closed
    assert not session.present


def test_no_reader_at_start(rig):
    rig.state['readers'] = []
    session, user = rig.make()
    assert not session.present
    with pytest.raises(SignerUnavailable):
        user.pubkey
    with pytest.raises(CardNotPresent, match='not present'):
        user.sign(bytes(32))
    rig.state['readers'] = [READER]
    rig.presences[-1].feed({READER})
    assert session.present and user.pubkey == schnorr.pubkey(SECKEY)


def test_empty_reader_then_insert(rig):
    rig.state['card_kwargs'] = {'empty': True}
    session, _ = rig.make()
    assert not session.present and session.refused is None
    rig.state['card_kwargs'] = {}
    rig.presences[-1].feed({READER})
    assert session.present


def test_cached_pubkey_without_card(rig):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey(SECKEY).hex() + '\n')
    rig.state['readers'] = []
    _, user = rig.make()
    assert user.pubkey == schnorr.pubkey(SECKEY)
    with pytest.raises(CardNotPresent):
        user.ecdh(schnorr.pubkey((11).to_bytes(32, 'big')))


def test_old_identity_file_gets_the_key_uid(rig):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey(SECKEY).hex() + '\n')
    rig.make()
    assert (rig.path / 'user.pubkey').read_text().splitlines()[1] == KEY_UID.hex()


def test_wrong_card_refused_before_the_pin(rig, caplog):
    (rig.path / 'user.pubkey').write_text(f'{schnorr.pubkey(SECKEY).hex()}\n{"02" * 32}\n')
    session, user = rig.make()
    assert not session.present
    assert 'key UID' in session.refused and str(rig.path) not in session.refused
    assert f'delete {rig.path / "user.pubkey"}' in caplog.text
    assert verify_calls(rig.cards[0]) == []
    assert rig.cards[0].transport.connected is None
    with pytest.raises(CardNotPresent, match='refused'):
        user.sign(bytes(32))


def test_wrong_key_refused_after_the_pin(rig, caplog):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey((9).to_bytes(32, 'big')).hex() + '\n')
    session, _ = rig.make()
    assert not session.present and 'not the known user key' in session.refused
    assert str(rig.path) not in session.refused and str(rig.path) in caplog.text
    assert rig.cards[0].transport.connected is None


def two_identities(rig, agent_file=None):
    rig.state['card_kwargs'] = {'keys': {PATH: SECKEY, PATH2: SECKEY2}}
    session, user = rig.make(start=False)
    agent = session.add_identity(PATH2, agent_file or rig.agent_file)
    session.start()
    return session, user, agent


def test_two_identities_share_one_card_session_and_one_pin(rig):
    session, user, agent = two_identities(rig)
    assert session.present and len(rig.cards) == 1
    assert verify_calls(rig.cards[0]) == [('verify_pin', '123456')]
    assert user.pubkey == schnorr.pubkey(SECKEY) and agent.pubkey == schnorr.pubkey(SECKEY2)
    digest = bytes(range(32))
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    assert schnorr.verify(agent.pubkey, digest, agent.sign(digest))
    assert rig.agent_file.read_text() == pubkey_file_text(agent.pubkey)
    assert (rig.path / 'user.pubkey').read_text() == pubkey_file_text(user.pubkey)


def test_ecdh_is_cached_per_identity(rig):
    _, user, agent = two_identities(rig)
    peer = (11).to_bytes(32, 'big')
    assert user.ecdh(schnorr.pubkey(peer)) == schnorr.ecdh_x(peer, user.pubkey)
    assert agent.ecdh(schnorr.pubkey(peer)) == schnorr.ecdh_x(peer, agent.pubkey)
    assert user.ecdh(schnorr.pubkey(peer)) != agent.ecdh(schnorr.pubkey(peer))
    assert len([c for c in rig.cards[0].calls if c[0] == 'ecdh']) == 2


def test_a_second_identity_with_another_key_refuses_the_card_and_writes_nothing(rig, caplog):
    agent_file = rig.agent_file
    wrong = schnorr.pubkey((9).to_bytes(32, 'big')).hex() + '\n'
    agent_file.write_text(wrong)
    session, _, _ = two_identities(rig, agent_file)
    assert not session.present and 'not the known user key' in session.refused
    assert f"after changing key_path ({PATH2}), delete {agent_file}" in caplog.text
    assert not (rig.path / 'user.pubkey').exists() and agent_file.read_text() == wrong
    assert rig.cards[0].transport.connected is None


def test_a_second_identity_from_another_card_refuses_it_before_the_pin(rig, caplog):
    agent_file = rig.agent_file
    agent_file.write_text(f'{schnorr.pubkey(SECKEY2).hex()}\n{"02" * 32}\n')
    session, _, _ = two_identities(rig, agent_file)
    assert not session.present and 'key UID' in session.refused
    assert f'delete {agent_file}' in caplog.text
    assert verify_calls(rig.cards[0]) == []


def test_a_first_identity_from_another_card_refuses_it_before_the_pin(rig):
    (rig.path / 'user.pubkey').write_text(f'{schnorr.pubkey(SECKEY).hex()}\n{"02" * 32}\n')
    session, _, _ = two_identities(rig)
    assert not session.present and 'key UID' in session.refused
    assert verify_calls(rig.cards[0]) == []
    assert not rig.agent_file.exists()


def test_a_first_identity_with_another_key_refuses_the_card_and_keeps_its_file(rig):
    wrong = schnorr.pubkey((9).to_bytes(32, 'big')).hex() + '\n'
    (rig.path / 'user.pubkey').write_text(wrong)
    session, _, _ = two_identities(rig)
    assert not session.present and 'not the known user key' in session.refused
    assert (rig.path / 'user.pubkey').read_text() == wrong
    assert not rig.agent_file.exists()


@pytest.mark.parametrize('readers', [[READER], []])
def test_an_identity_cannot_be_added_once_the_session_has_started(rig, readers):
    rig.state['readers'] = readers
    session, _ = rig.make()
    with pytest.raises(RuntimeError, match='add identities before start'):
        session.add_identity(PATH2, rig.agent_file)


def test_a_key_path_without_an_identity_is_not_used(rig):
    rig.state['card_kwargs'] = {'keys': {PATH: SECKEY, PATH2: SECKEY2}}
    session, _ = rig.make()
    with pytest.raises(ValueError, match='no identity at'):
        session.sign(PATH2, bytes(32))
    with pytest.raises(ValueError, match='no identity at'):
        session.ecdh(PATH2, schnorr.pubkey(SECKEY))
    assert [c[0] for c in rig.cards[0].calls] == ['verify_pin', 'export_key']


def test_a_session_without_an_identity_opens_no_card(rig):
    session, _ = rig.make(identity=False)
    assert not session.present and 'no identity' in session.refused
    assert not rig.cards[0].channel_open and rig.cards[0].calls == []


def exports(card):
    return [c for c in card.calls if c[0] == 'export_key']


@pytest.mark.parametrize('first,second', [
    ('user.pubkey', 'user.pubkey'),
    ('user.pubkey', 'agent/../user.pubkey'),
    ('agent/../user.pubkey', 'user.pubkey'),
    ('user.pubkey', 'link/user.pubkey'),
])
def test_two_identities_cannot_share_a_pubkey_file(rig, first, second):
    (rig.path / 'link').symlink_to(rig.path)
    session, _ = rig.make(start=False, identity=False)
    session.add_identity(PATH, rig.path / first)
    with pytest.raises(ValueError, match='already the pubkey file'):
        session.add_identity(PATH2, rig.path / second)
    session.start()
    assert session.present and len(exports(rig.cards[0])) == 1


@pytest.mark.parametrize('path', [PATH, "m/43'/60'/1581'/00'/0"])
def test_two_identities_cannot_share_a_key_path(rig, path):
    session, _ = rig.make(start=False)
    with pytest.raises(ValueError, match='already the key path'):
        session.add_identity(path, rig.agent_file)
    session.start()
    assert session.present and len(exports(rig.cards[0])) == 1


def test_only_removing_the_open_card_drops_the_session(rig):
    session, user = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER, 'Other Reader'}, {READER})
    assert session.present
    pcscd.feed(set())
    assert not session.present
    with pytest.raises(CardNotPresent):
        user.sign(bytes(32))


def test_session_reopened_after_a_transmit_error(rig):
    session, user = rig.make()
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    digest = bytes(range(32))
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    assert len(rig.cards) == 2 and session.present
    assert rig.cards[0].transport.connected is None and rig.cards[1].transport.connected == READER
    rig.cards[1].fail_next = APDUError(0x6982)
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    assert len(rig.cards) == 3


def test_reopen_fails_when_the_card_is_gone(rig, caplog):
    session, user = rig.make()
    rig.presences[-1].feed({READER})
    rig.cards[0].fail_next = CardConnectionException('removed')
    rig.state['card_kwargs'] = {'empty': True}
    with pytest.raises(CardNotPresent) as raised:
        user.sign(bytes(32))
    assert str(raised.value) == 'Keycard not present'
    assert not session.present and session.refused is None
    assert not session.held_elsewhere and in_use_warnings(caplog) == []
    assert refusal_of_a_request(user) == 'Keycard not present'


def test_a_watcher_that_outlives_stop_opens_no_card(rig):
    session, _ = rig.make()
    pcscd = rig.presences[-1]
    pcscd.hung = True
    pcscd.feed(set())
    session.stop()
    pcscd.events.put(({READER}, threading.Event()))
    wait_for(lambda: pcscd.closed)
    assert not session.present and len(rig.cards) == 1


def test_second_card_ignored_while_one_is_attached(rig):
    session, _ = rig.make()
    rig.presences[-1].feed({READER, 'Second Reader'})
    assert len(rig.cards) == 1 and session.present


def test_reader_filter(rig):
    rig.state['readers'] = [READER, 'Other Reader 01 00']
    session, _ = rig.make(reader='Other')
    assert session.present and rig.cards[0].transport.connected == 'Other Reader 01 00'
    assert len(rig.cards) == 1


def test_a_reader_pcsc_no_longer_lists_is_not_opened(rig):
    rig.state['readers'] = []
    session, _ = rig.make()
    rig.presences[-1].feed({READER})
    assert not session.present and session.refused == f'reader {READER} not found'
    assert rig.cards == []


def test_wrong_pin_tried_once_and_remembered_across_a_reinsertion(rig, caplog):
    session, _ = rig.make(pin='000000')
    assert not session.present and 'wrong PIN' in session.refused
    assert verify_calls(rig.cards[0]) == [('verify_pin', '000000')]
    pcscd = rig.presences[-1]
    pcscd.feed({READER}, set())
    (rig.path / 'pin.rejected').unlink()
    pcscd.feed({READER})
    assert len(rig.cards) == 2 and not session.present
    assert verify_calls(rig.cards[1]) == [] and not rig.cards[1].channel_open
    assert 'rejected for this card earlier' in session.refused
    assert str(rig.path) not in session.refused
    assert f'delete {rig.path / "pin.rejected"}' in caplog.text


def test_a_wrong_pin_is_remembered_for_every_card_that_refused_it(rig):
    session, _ = rig.make(pin='000000')
    assert 'wrong PIN' in session.refused
    pcscd = rig.presences[-1]
    pcscd.feed({READER}, set())
    rig.state['card_kwargs'] = {'key_uid': b'\x02' * 32}
    pcscd.feed({READER})
    assert 'wrong PIN' in session.refused
    assert verify_calls(rig.cards[1]) == [('verify_pin', '000000')]
    session.stop()
    rig.state['card_kwargs'] = {}
    restarted, _ = rig.make(pin='000000')
    assert not restarted.present and 'rejected for this card earlier' in restarted.refused
    assert rig.cards[2].key_uid == KEY_UID and verify_calls(rig.cards[2]) == []


def test_last_pin_attempt_is_not_spent(rig):
    rig.state['card_kwargs'] = {'pin_retries': 1}
    session, _ = rig.make()
    assert not session.present
    assert session.refused == ('only 1 PIN attempt left; not spending it. '
                               'Check the PIN with keycard-cli, or unblock it with the PUK')
    assert verify_calls(rig.cards[0]) == [] and not rig.cards[0].channel_open


def test_no_attempts_left_is_refused_as_blocked(rig):
    rig.state['card_kwargs'] = {'pin_retries': 0}
    session, _ = rig.make()
    assert session.refused == 'PIN is blocked; unblock it with the PUK'
    assert verify_calls(rig.cards[0]) == [] and not rig.cards[0].channel_open


def test_a_refused_pin_is_not_logged_as_verified(rig, caplog):
    caplog.set_level(logging.INFO)
    session, _ = rig.make(pin='000000')
    assert 'wrong PIN' in session.refused
    assert 'Keycard: PIN verified' not in caplog.messages


def test_a_reader_error_during_verify_pin_is_not_a_refusal(rig, monkeypatch):
    def lost(card, pin):
        card.calls.append(('verify_pin', pin))
        raise CardConnectionException('removed')

    monkeypatch.setattr(FakeCard, 'verify_pin', lost)
    session, _ = rig.make()
    assert not session.present and session.refused is None
    assert not (rig.path / 'pin.rejected').exists()


def test_a_pin_blocked_at_verify_is_refused_as_not_verified(rig):
    rig.state['card_kwargs'] = {'blocked': True}
    session, _ = rig.make()
    assert not session.present and session.refused == 'PIN not verified: PIN is blocked'
    assert not (rig.path / 'pin.rejected').exists()


def test_refused_reader_waits_for_a_different_card(rig):
    rig.state['card_kwargs'] = {'key_loaded': False}
    session, _ = rig.make()
    assert not session.present and 'no key' in session.refused
    assert rig.cards[0].transport.connected is None
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert len(rig.cards) == 1
    pcscd.feed(set())
    assert session.refused is None
    rig.state['card_kwargs'] = {}
    pcscd.feed({READER})
    assert session.present


def test_old_applet_refused(rig):
    session, _ = rig.make((3, 1))
    assert not session.present and 'Schnorr' in session.refused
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


def refusal_of_a_request(identity):
    with pytest.raises(CardNotPresent) as raised:
        identity.sign(bytes(32))
    return str(raised.value)


def logged_with_traceback(caplog, text):
    return any(r.levelno == logging.ERROR and r.exc_info and text in r.getMessage()
               for r in caplog.records)


def test_an_unreadable_pin_record_at_start_gives_clients_the_fixed_text(rig, caplog):
    record = rig.path / 'pin.rejected'
    record.mkdir()
    session, user = rig.make()
    assert not session.present and session.refused == UNEXPECTED
    assert verify_calls(rig.cards[0]) == [] and not rig.cards[0].channel_open
    assert refusal_of_a_request(user) == REFUSED_UNEXPECTED
    assert str(rig.path) not in session.refused
    assert logged_with_traceback(caplog, str(record))


def test_an_unreadable_pin_record_on_a_reopen_refuses_the_reader(rig, caplog):
    session, user = rig.make()
    record = rig.path / 'pin.rejected'
    record.mkdir()
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    assert refusal_of_a_request(user) == REFUSED_UNEXPECTED
    assert not session.present and session.refused == UNEXPECTED
    assert len(rig.cards) == 2 and verify_calls(rig.cards[1]) == []
    assert logged_with_traceback(caplog, str(record))
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert len(rig.cards) == 2
    pcscd.feed(set())
    record.rmdir()
    pcscd.feed({READER})
    assert session.present and len(rig.cards) == 3


def test_a_pubkey_file_that_cannot_be_written_is_written_at_the_next_insertion(rig, caplog):
    blocked = rig.path / 'user.pubkey.tmp'
    blocked.mkdir()
    session, user = rig.make()
    assert not session.present and session.refused == UNEXPECTED
    assert logged_with_traceback(caplog, str(blocked))
    assert not (rig.path / 'user.pubkey').exists() and user.pubkey == schnorr.pubkey(SECKEY)
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(set())
    blocked.rmdir()
    pcscd.feed({READER})
    assert session.present and user.pubkey == schnorr.pubkey(SECKEY)
    assert (rig.path / 'user.pubkey').read_text() == pubkey_file_text(user.pubkey)


def test_a_second_pubkey_file_that_cannot_be_written_is_written_at_the_next_insertion(rig):
    blocked = rig.agent_file.with_name('user.pubkey.tmp')
    blocked.mkdir()
    session, _, _ = two_identities(rig)
    assert not session.present and session.refused == UNEXPECTED
    assert not rig.agent_file.exists()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(set())
    blocked.rmdir()
    pcscd.feed({READER})
    assert session.present and len(rig.cards) == 2
    assert (rig.path / 'user.pubkey').read_text() == pubkey_file_text(schnorr.pubkey(SECKEY))
    assert rig.agent_file.read_text() == pubkey_file_text(schnorr.pubkey(SECKEY2))


@pytest.mark.parametrize('failing', ['only', 'first', 'second'])
def test_after_a_failed_write_another_card_is_refused_before_the_pin(rig, failing):
    user_file = rig.path / 'user.pubkey'
    failed_file = rig.agent_file if failing == 'second' else user_file
    blocked = failed_file.with_name('user.pubkey.tmp')
    blocked.mkdir()
    if failing == 'only':
        session, _ = rig.make()
        keys = {user_file: SECKEY}
    else:
        session, _, _ = two_identities(rig)
        keys = {user_file: SECKEY, rig.agent_file: SECKEY2}
    assert not session.present and session.refused == UNEXPECTED
    card = dict(rig.state['card_kwargs'])
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(set())
    blocked.rmdir()
    rig.state['card_kwargs'] = {'key_uid': b'\x02' * 32,
                                'keys': {PATH: (9).to_bytes(32, 'big'),
                                         PATH2: (11).to_bytes(32, 'big')}}
    pcscd.feed({READER})
    assert not session.present and 'key UID' in session.refused
    assert verify_calls(rig.cards[-1]) == [] and not failed_file.exists()
    pcscd.feed(set())
    rig.state['card_kwargs'] = card
    pcscd.feed({READER})
    assert session.present
    assert ({f: f.read_text() for f in keys}
            == {f: pubkey_file_text(schnorr.pubkey(k)) for f, k in keys.items()})


def test_a_remembered_pubkey_file_is_not_written_again(rig):
    (rig.path / 'user.pubkey').write_text(pubkey_file_text(schnorr.pubkey(SECKEY)))
    (rig.path / 'user.pubkey.tmp').mkdir()
    session, _ = rig.make()
    assert session.present and session.refused is None


def test_a_pubkey_file_written_at_an_open_is_not_written_again(rig):
    session, _ = rig.make()
    assert session.present and (rig.path / 'user.pubkey').exists()
    (rig.path / 'user.pubkey.tmp').mkdir()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(set())
    pcscd.feed({READER})
    assert session.present and len(rig.cards) == 2


def test_an_old_pubkey_file_keeps_its_key_when_the_key_uid_cannot_be_written(rig):
    old = schnorr.pubkey(SECKEY).hex() + '\n'
    (rig.path / 'user.pubkey').write_text(old)
    blocked = rig.path / 'user.pubkey.tmp'
    blocked.mkdir()
    session, user = rig.make()
    assert not session.present and session.refused == UNEXPECTED
    assert user.pubkey == schnorr.pubkey(SECKEY)
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(set())
    blocked.rmdir()
    rig.state['card_kwargs'] = {'keys': {PATH: (9).to_bytes(32, 'big')}}
    pcscd.feed({READER})
    assert not session.present and 'not the known user key' in session.refused
    assert (rig.path / 'user.pubkey').read_text() == old


def test_an_old_pubkey_file_refuses_another_card_before_the_pin_while_the_key_uid_is_unwritten(rig):
    (rig.path / 'user.pubkey').write_text(schnorr.pubkey(SECKEY).hex() + '\n')
    blocked = rig.path / 'user.pubkey.tmp'
    blocked.mkdir()
    session, _ = rig.make()
    assert not session.present and session.refused == UNEXPECTED
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    pcscd.feed(set())
    blocked.rmdir()
    rig.state['card_kwargs'] = {'key_uid': b'\x02' * 32, 'keys': {PATH: (9).to_bytes(32, 'big')}}
    pcscd.feed({READER})
    assert not session.present and 'key UID' in session.refused
    assert verify_calls(rig.cards[-1]) == []


@UNEXPECTED_ERRORS
def test_an_unexpected_error_at_start_gives_clients_the_fixed_text(rig, caplog, method, error):
    rig.state['card_kwargs'] = {'raises': {method: error}}
    session, user = rig.make()
    assert not session.present and session.refused == UNEXPECTED
    assert refusal_of_a_request(user) == REFUSED_UNEXPECTED
    assert logged_with_traceback(caplog, f'{READER}: {error}')


@UNEXPECTED_ERRORS
def test_an_unexpected_error_on_a_reopen_gives_clients_the_fixed_text(rig, caplog, method, error):
    session, user = rig.make()
    rig.state['card_kwargs'] = {'raises': {method: error}}
    rig.cards[0].fail_next = APDUError(0x6982)
    assert refusal_of_a_request(user) == REFUSED_UNEXPECTED
    assert not session.present and session.refused == UNEXPECTED
    assert logged_with_traceback(caplog, f'{READER}: {error}')
    rig.presences[-1].feed({READER})
    assert len(rig.cards) == 2


@pytest.mark.parametrize('error', [
    CardConnectionException('reset again'), APDUError(0x6F00), ValueError('bad digest')],
    ids=['CardConnectionException', 'APDUError', 'ValueError'])
def test_an_operation_failing_after_a_reopen_gives_clients_the_fixed_text(rig, caplog, error):
    session, user = rig.make()
    rig.state['card_kwargs'] = {'fail_next': error}
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    assert refusal_of_a_request(user) == REFUSED_UNEXPECTED
    assert session.present and session.refused is None
    assert logged_with_traceback(caplog, f'{READER}: {error}')
    digest = bytes(range(32))
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    assert len(rig.cards) == 2


def test_an_operation_failing_with_an_unexpected_error_keeps_the_session(rig, caplog):
    session, user = rig.make()
    rig.cards[0].fail_next = ValueError(f'bad input from {rig.path}')
    peer = schnorr.pubkey((11).to_bytes(32, 'big'))
    with pytest.raises(CardNotPresent) as raised:
        user.ecdh(peer)
    assert str(raised.value) == REFUSED_UNEXPECTED
    assert session.present and session.refused is None
    assert logged_with_traceback(caplog, str(rig.path))
    assert user.ecdh(peer) == schnorr.ecdh_x((11).to_bytes(32, 'big'), user.pubkey)
    assert len(rig.cards) == 1
    rig.cards[0].fail_next = CardConnectionException('removed')
    rig.state['card_kwargs'] = {'empty': True}
    assert refusal_of_a_request(user) == 'Keycard not present'
    rig.state['card_kwargs'] = {}
    rig.presences[-1].feed({READER})
    assert session.present


def test_an_unavailable_signer_from_an_operation_passes_through(rig):
    session, user = rig.make()
    busy = SignerUnavailable('signer busy')
    rig.cards[0].fail_next = busy
    with pytest.raises(SignerUnavailable) as raised:
        user.sign(bytes(32))
    assert raised.value is busy and session.present
    rig.state['card_kwargs'] = {'fail_next': busy}
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    with pytest.raises(SignerUnavailable) as raised:
        user.sign(bytes(32))
    assert raised.value is busy and session.present and len(rig.cards) == 2


@pytest.mark.parametrize('reopen', [False, True], ids=['start', 'reopen'])
def test_an_untrusted_card_is_refused_with_its_own_message(rig, caplog, reopen):
    refused = 'card is not from a trusted Keycard CA'
    untrusted = UntrustedCardError('Identity Certificate is not signed by a trusted Keycard CA')
    session, user = rig.make() if reopen else (None, None)
    rig.state['card_kwargs'] = {'raises': {'open_secure_channel': untrusted}}
    if session is None:
        session, user = rig.make()
    else:
        rig.cards[0].fail_next = APDUError(0x6982)
        assert refusal_of_a_request(user) == f'Keycard refused: {refused}'
    assert not session.present and session.refused == refused
    assert refusal_of_a_request(user) == f'Keycard refused: {refused}'
    assert verify_calls(rig.cards[-1]) == []
    assert (f'Keycard: {READER}: {refused}; a development card needs keycard.trust_test_ca '
            'or its CA in keycard.ca_public_keys') in caplog.messages
    assert not (rig.path / 'pin.rejected').exists()


def test_new_card_connects_exclusively_to_its_reader():
    card = card_module._new_card([constants.OFFICIAL_CA_PUBLIC_KEY], READER)
    assert card.transport.exclusive is True and card.transport.connection is None
    assert card.transport.reader == READER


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
    session, user = rig.make()
    assert not session.present and session.held_elsewhere and session.refused is None
    assert [r.getMessage() for r in in_use_warnings(caplog)] == [IN_USE_LOGGED]
    assert refusal_of_a_request(user) == IN_USE
    with pytest.raises(CardNotPresent, match=IN_USE):
        user.pubkey
    rig.presences[-1].feed({READER})
    wait_for(lambda: len(rig.cards) >= 4)
    assert not session.present and len(in_use_warnings(caplog)) == 1
    rig.state['card_kwargs'] = {}
    wait_for(lambda: session.present)
    assert not session.held_elsewhere
    assert verify_calls(rig.cards[-1]) == [('verify_pin', '123456')]
    digest = bytes(range(32))
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    rig.cards[-1].fail_next = CardConnectionException('card removed')
    rig.state['card_kwargs'] = {'empty': True}
    assert refusal_of_a_request(user) == 'Keycard not present'
    assert not session.held_elsewhere


def test_a_held_card_pcscd_does_not_report_is_not_tried_again(rig):
    rig.state['card_kwargs'] = {'held': True}
    rig.make()
    time.sleep(0.1)
    assert len(rig.cards) == 1


def test_a_card_that_arrives_held_is_opened_once_free(rig, caplog):
    rig.state['card_kwargs'] = {'empty': True}
    session, user = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert not session.present and refusal_of_a_request(user) == 'Keycard not present'
    assert in_use_warnings(caplog) == []
    pcscd.feed(set())
    rig.state['card_kwargs'] = {'held': True}
    pcscd.feed({READER})
    assert [r.getMessage() for r in in_use_warnings(caplog)] == [IN_USE_LOGGED]
    assert refusal_of_a_request(user) == IN_USE
    rig.state['card_kwargs'] = {}
    wait_for(lambda: session.present)
    assert len(in_use_warnings(caplog)) == 1


def test_a_card_held_on_a_reopen_is_opened_once_free(rig, caplog):
    session, user = rig.make()
    rig.presences[-1].feed({READER})
    rig.state['card_kwargs'] = {'held': True}
    rig.cards[0].fail_next = CardConnectionException('card was reset')
    assert refusal_of_a_request(user) == IN_USE
    assert not session.present and session.refused is None
    assert rig.cards[0].transport.connected is None
    assert [r.getMessage() for r in in_use_warnings(caplog)] == [IN_USE_LOGGED]
    rig.state['card_kwargs'] = {}
    wait_for(lambda: session.present)
    digest = bytes(range(32))
    assert schnorr.verify(user.pubkey, digest, user.sign(digest))
    assert len(in_use_warnings(caplog)) == 1


def test_a_held_card_taken_out_is_no_longer_waited_for(rig):
    rig.state['card_kwargs'] = {'held': True}
    _, user = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert refusal_of_a_request(user) == IN_USE
    pcscd.feed(set())
    assert refusal_of_a_request(user) == 'Keycard not present'
    attempts = len(rig.cards)
    time.sleep(0.1)
    assert len(rig.cards) == attempts


def test_lost_pcscd_ends_the_wait_for_a_held_card(rig):
    rig.state['card_kwargs'] = {'held': True}
    _, user = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({READER})
    assert refusal_of_a_request(user) == IN_USE
    pcscd.feed(PcscLost('RPC transport error.'), set())
    assert refusal_of_a_request(user) == 'Keycard not present'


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
    session, user = rig.make()
    rig.presences[-1].feed({READER})
    # pcscd still reports the card while one try fails with an ordinary card error.
    rig.state['card_kwargs'] = {'empty': True}
    wait_for(lambda: any(card.empty for card in rig.cards))
    assert refusal_of_a_request(user) == IN_USE and session.held_elsewhere
    rig.state['card_kwargs'] = {}
    wait_for(lambda: session.present)


def test_a_held_card_waits_while_another_card_is_open(rig, caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.card')
    other = 'Other Reader 01 00'
    rig.state['readers'] = [other, READER]
    held = {other}
    connect = FakeTransport.connect

    def held_connect(transport):
        if transport.reader in held:
            raise CardInUseError('Another program holds the card')
        connect(transport)

    monkeypatch.setattr(FakeTransport, 'connect', held_connect)
    session, user = rig.make()
    pcscd = rig.presences[-1]
    pcscd.feed({other, READER})
    assert session.present and rig.cards[-1].transport.connected == READER
    assert not session.held_elsewhere
    time.sleep(0.1)
    assert caplog.text.count('already using') == 1
    pcscd.feed({other})
    assert not session.present and refusal_of_a_request(user) == IN_USE
    held.clear()
    wait_for(lambda: session.present)
    assert rig.cards[-1].transport.connected == other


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
