"""The card PIN, through CardPin's interface, with real files."""

import hashlib
import os
import re
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from keycard_nostr_bunker.errors import CardError
from keycard_nostr_bunker.pin import (CREDENTIAL, CardPin, service_pin_problem, store_pin,
                                      stored_pin_file)
from keycard_nostr_bunker.state import StateDir

KEY_UID = b'\x01' * 32
OTHER_UID = b'\x02' * 32
ENV = 'KEYCARD_NOSTR_BUNKER_PIN'
NO_PIN = 'no PIN: set keycard.pin, KEYCARD_NOSTR_BUNKER_PIN, or a systemd credential named pin'
EARLIER = 'PIN was rejected for this card earlier; fix the PIN and restart'
WRONG = 'wrong PIN; not retrying, to keep the card from blocking'


def nobody(text):
    return None


def no_prompt(text):
    pytest.fail('asked for the PIN although a source had it')


class Card:
    """A verify callable that records every PIN it is sent."""

    def __init__(self, pin='123456'):
        self.pin = pin
        self.tried = []

    def __call__(self, pin):
        self.tried.append(pin)
        return pin == self.pin


@pytest.fixture
def rig(tmp_path):
    config = tmp_path / 'conf' / 'config.toml'
    config.parent.mkdir()
    config.write_text('')
    credentials = tmp_path / 'credentials'
    credentials.mkdir()
    state = StateDir(tmp_path / 'state')

    def resolve(config_pin='', environ=None, prompt=nobody, path=config):
        return CardPin.resolve(config_pin, path, state, environ=environ or {}, prompt=prompt)

    return SimpleNamespace(config=config, credentials=credentials, record=state.pin_rejected,
                           resolve=resolve, path=tmp_path)


@pytest.fixture
def linked(rig):
    """The config named through a symlink, so the path as given and the resolved one differ."""
    elsewhere = rig.path / 'elsewhere'
    elsewhere.mkdir()
    link = elsewhere / 'config.toml'
    link.symlink_to(rig.config)
    return link, rig.config.resolve().with_name('pin')


def pin_of(card_pin):
    card = Card()
    card_pin.unlock(KEY_UID, 3, lambda pin: card(pin) or True)
    return card.tried[0]


def refused_record(card_pin, rig):
    """The record a refused PIN leaves; it shows the mark."""
    with pytest.raises(CardError, match=WRONG):
        card_pin.unlock(KEY_UID, 3, lambda pin: False)
    return rig.record.read_text()


def file_mark(path):
    st = os.stat(path)
    return f'{path.resolve()} {st.st_ino} {st.st_mtime_ns}'


def touch(path):
    """A later mtime, without relying on the clock ticking between two writes."""
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def rewrite(path, text):
    """A new file in its place, as editors and write_private leave it."""
    new = path.with_name(path.name + '.new')
    new.write_text(text)
    new.replace(path)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


# where the PIN comes from

def test_a_config_pin_is_used_verbatim_before_every_other_source(rig):
    (rig.credentials / CREDENTIAL).write_text('333333\n')
    environ = {ENV: '222222', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve(' 1234 56 ', environ, no_prompt)) == ' 1234 56 '


def test_a_config_pin_is_marked_by_the_config_file(rig):
    link = rig.path / 'link.toml'
    link.symlink_to(rig.config)
    record = refused_record(rig.resolve('000000', path=link), rig)
    assert record == f'{KEY_UID.hex()} {file_mark(rig.config)}\n'


def test_an_environment_pin_is_used_verbatim_before_the_credential_and_the_prompt(rig):
    (rig.credentials / CREDENTIAL).write_text('333333\n')
    environ = {ENV: ' 222222 ', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve('', environ, no_prompt)) == ' 222222 '


def test_an_environment_pin_has_no_mark(rig):
    assert refused_record(rig.resolve(environ={ENV: '000000'}), rig) == f'{KEY_UID.hex()} -\n'


def test_a_credential_is_stripped_and_used_before_the_prompt(rig):
    (rig.credentials / CREDENTIAL).write_text(' 333333 \n')
    environ = {ENV: '', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve('', environ, no_prompt)) == '333333'


def test_an_empty_credential_is_the_pin(rig):
    (rig.credentials / CREDENTIAL).write_text('\n')
    environ = {'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve(environ=environ, prompt=no_prompt)) == ''


def test_a_credential_is_marked_by_the_stored_pin_next_to_the_resolved_config(rig, linked):
    link, _ = linked
    (link.parent / CREDENTIAL).write_text('000000\n')
    stored = store_pin(rig.config, '000000')
    (rig.credentials / CREDENTIAL).write_text('000000\n')
    card_pin = rig.resolve(environ={'CREDENTIALS_DIRECTORY': str(rig.credentials)}, path=link)
    assert refused_record(card_pin, rig) == f'{KEY_UID.hex()} {file_mark(stored)}\n'


def test_a_credential_without_a_stored_pin_has_no_mark(rig):
    (rig.credentials / CREDENTIAL).write_text('000000\n')
    card_pin = rig.resolve(environ={'CREDENTIALS_DIRECTORY': str(rig.credentials)})
    assert refused_record(card_pin, rig) == f'{KEY_UID.hex()} -\n'


def test_a_credentials_directory_without_the_pin_falls_through_to_the_prompt(rig):
    asked = []
    card_pin = rig.resolve(environ={'CREDENTIALS_DIRECTORY': str(rig.credentials)},
                           prompt=lambda text: asked.append(text) or '444444')
    assert pin_of(card_pin) == '444444' and asked == ['Keycard PIN: ']


def test_an_empty_typed_pin_is_the_pin(rig):
    assert pin_of(rig.resolve(prompt=lambda text: '')) == ''


def test_a_typed_pin_gets_a_new_mark_every_run(rig):
    first = refused_record(rig.resolve(prompt=lambda text: '000000'), rig)
    rig.record.unlink()
    second = refused_record(rig.resolve(prompt=lambda text: '000000'), rig)
    pattern = rf'{KEY_UID.hex()} prompt [0-9a-f]{{16}}\n'
    assert re.fullmatch(pattern, first) and re.fullmatch(pattern, second)
    assert first != second


def test_without_a_source_there_is_no_pin(rig):
    with pytest.raises(CardError) as e:
        rig.resolve(environ={ENV: ''})
    assert str(e.value) == NO_PIN and e.value.fix == ''


def test_the_default_prompt_does_not_ask_without_a_terminal(rig, monkeypatch):
    monkeypatch.setattr(sys, 'stdin', SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr('keycard_nostr_bunker.pin.getpass.getpass', no_prompt)
    with pytest.raises(CardError, match=re.escape(NO_PIN)):
        CardPin.resolve('', rig.config, StateDir(rig.path / 'state'), environ={})


def test_the_default_prompt_asks_at_a_terminal(rig, monkeypatch):
    asked = []
    monkeypatch.setattr(sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr('keycard_nostr_bunker.pin.getpass.getpass',
                        lambda text: asked.append(text) or '555555')
    card_pin = CardPin.resolve('', rig.config, StateDir(rig.path / 'state'), environ={})
    assert pin_of(card_pin) == '555555' and asked == ['Keycard PIN: ']


# when the PIN may be sent

def test_a_verified_pin_is_sent_once_and_clears_any_record(rig):
    rig.record.parent.mkdir()
    rig.record.write_text(f'{OTHER_UID.hex()} -\n')
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and not rig.record.exists()


def test_a_verified_pin_without_a_record_leaves_none(rig):
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and not rig.record.exists()


@pytest.mark.parametrize('retries', [None, 2, 3])
def test_the_pin_is_sent_while_more_than_one_attempt_is_left(rig, retries):
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, retries, card)
    assert card.tried == ['123456']


def test_a_wrong_pin_is_recorded_and_not_sent_again_this_run(rig):
    card_pin = rig.resolve('000000')
    card = Card()
    with pytest.raises(CardError) as wrong:
        card_pin.unlock(KEY_UID, 3, card)
    assert str(wrong.value) == WRONG and wrong.value.fix == ''
    assert rig.record.read_text() == f'{KEY_UID.hex()} {file_mark(rig.config)}\n'
    assert mode(rig.record) == 0o600
    rig.record.unlink()
    with pytest.raises(CardError) as again:
        card_pin.unlock(KEY_UID, 3, card)
    assert str(again.value) == EARLIER
    assert again.value.fix == f'or delete {rig.record} to try the same PIN again'
    assert card.tried == ['000000'] and not rig.record.exists()


def test_a_wrong_pin_for_one_card_is_still_sent_to_another(rig):
    card_pin = rig.resolve('000000')
    with pytest.raises(CardError, match=WRONG):
        card_pin.unlock(KEY_UID, 3, lambda pin: False)
    card = Card('000000')
    card_pin.unlock(OTHER_UID, 3, card)
    assert card.tried == ['000000']


def test_a_blocked_pin_is_refused_without_sending_or_remembering_it(rig):
    card_pin = rig.resolve('123456')
    card = Card()
    with pytest.raises(CardError) as e:
        card_pin.unlock(KEY_UID, 0, card)
    assert str(e.value) == 'PIN is blocked; unblock it with the PUK'
    assert card.tried == [] and not rig.record.exists()
    card_pin.unlock(KEY_UID, 3, card)
    assert card.tried == ['123456']


def test_the_last_attempt_is_not_spent_and_the_card_is_refused_for_the_run(rig):
    card_pin = rig.resolve('123456')
    card = Card()
    with pytest.raises(CardError) as e:
        card_pin.unlock(KEY_UID, 1, card)
    assert str(e.value) == ('only 1 PIN attempt left; not spending it. '
                            'Check the PIN with keycard-cli, or unblock it with the PUK')
    assert card.tried == [] and not rig.record.exists()
    with pytest.raises(CardError, match=EARLIER):
        card_pin.unlock(KEY_UID, 3, card)
    assert card.tried == [] and not rig.record.exists()


@pytest.mark.parametrize('error', [CardError('PIN not verified: PIN is blocked'),
                                   OSError('reader gone')])
def test_an_error_from_verify_passes_through_and_nothing_is_remembered(rig, error):
    card_pin = rig.resolve('123456')

    def failing(pin):
        raise error

    with pytest.raises(type(error)) as e:
        card_pin.unlock(KEY_UID, 3, failing)
    assert e.value is error and not rig.record.exists()
    card = Card()
    card_pin.unlock(KEY_UID, 3, card)
    assert card.tried == ['123456']


def test_a_card_refused_by_the_record_stays_refused_after_the_record_is_deleted(rig):
    refused_record(rig.resolve('000000'), rig)
    card_pin = rig.resolve('000000')
    card = Card('000000')
    with pytest.raises(CardError, match=EARLIER):
        card_pin.unlock(KEY_UID, 3, card)
    rig.record.unlink()
    with pytest.raises(CardError, match=EARLIER):
        card_pin.unlock(KEY_UID, 3, card)
    assert card.tried == []


def test_a_record_that_cannot_be_read_is_an_error_and_the_pin_is_not_sent(rig):
    rig.record.mkdir(parents=True)
    card = Card()
    with pytest.raises(IsADirectoryError):
        rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == []


def test_an_earlier_refusal_is_reported_before_the_attempt_count(rig):
    refused_record(rig.resolve('000000'), rig)
    with pytest.raises(CardError, match=EARLIER):
        rig.resolve('000000').unlock(KEY_UID, 0, Card())


# the record across restarts

def test_the_same_pin_from_an_unchanged_config_is_not_sent_after_a_restart(rig):
    refused_record(rig.resolve('000000'), rig)
    card = Card()
    with pytest.raises(CardError) as e:
        rig.resolve('000000').unlock(KEY_UID, 3, card)
    assert str(e.value) == EARLIER and str(rig.record) not in str(e.value)
    assert e.value.fix == f'or delete {rig.record} to try the same PIN again'
    assert card.tried == []


@pytest.mark.parametrize('change', [touch, lambda path: rewrite(path, '[keycard]\n')])
def test_a_pin_is_tried_again_after_the_config_changed(rig, change):
    refused_record(rig.resolve('000000'), rig)
    change(rig.config)
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and not rig.record.exists()


def test_a_credential_is_tried_again_after_the_stored_pin_changed(rig):
    stored = store_pin(rig.config, '000000')
    (rig.credentials / CREDENTIAL).write_text('000000\n')
    environ = {'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    refused_record(rig.resolve(environ=environ), rig)
    with pytest.raises(CardError, match=EARLIER):
        rig.resolve(environ=environ).unlock(KEY_UID, 3, Card())
    (rig.credentials / CREDENTIAL).write_text('123456\n')
    touch(stored)
    card = Card()
    rig.resolve(environ=environ).unlock(KEY_UID, 3, card)
    assert card.tried == ['123456']


def test_an_environment_pin_is_refused_until_the_record_is_deleted(rig):
    environ = {ENV: '000000'}
    refused_record(rig.resolve(environ=environ), rig)
    card = Card('000000')
    with pytest.raises(CardError, match=EARLIER):
        rig.resolve(environ=environ).unlock(KEY_UID, 3, card)
    assert card.tried == []
    rig.record.unlink()
    rig.resolve(environ=environ).unlock(KEY_UID, 3, card)
    assert card.tried == ['000000']


def test_a_record_with_a_mark_refuses_a_source_without_one(rig):
    refused_record(rig.resolve('000000'), rig)
    card = Card()
    with pytest.raises(CardError, match=EARLIER):
        rig.resolve(environ={ENV: '123456'}).unlock(KEY_UID, 3, card)
    assert card.tried == []


def test_a_typed_pin_is_tried_again_after_a_restart(rig):
    refused_record(rig.resolve(prompt=lambda text: '000000'), rig)
    card = Card()
    rig.resolve(prompt=lambda text: '123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456']


def test_a_record_without_a_mark_does_not_refuse_a_source_with_one(rig):
    refused_record(rig.resolve(environ={ENV: '000000'}), rig)
    assert rig.record.read_text() == f'{KEY_UID.hex()} -\n'
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456']


def test_a_record_for_another_card_does_not_refuse_this_one_and_is_kept(rig):
    refused_record(rig.resolve('000000'), rig)
    other = rig.record.read_text().replace(KEY_UID.hex(), OTHER_UID.hex())
    rig.record.write_text(other)
    card_pin = rig.resolve('000000')
    with pytest.raises(CardError, match='attempt left'):
        card_pin.unlock(KEY_UID, 1, Card())
    assert rig.record.read_text() == other
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456']


@pytest.mark.parametrize('old', [hashlib.sha256(KEY_UID + b'123456').hexdigest() + '\n', ''])
def test_an_old_record_is_dropped_and_the_pin_tried(rig, caplog, old):
    rig.record.parent.mkdir()
    rig.record.write_text(old)
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and not rig.record.exists()
    assert caplog.messages == [f'Keycard: dropped an old {rig.record}; the PIN will be tried once']


def test_an_old_record_is_dropped_before_the_attempt_count(rig, caplog):
    rig.record.parent.mkdir()
    rig.record.write_text(hashlib.sha256(KEY_UID + b'123456').hexdigest() + '\n')
    with pytest.raises(CardError, match='attempt left'):
        rig.resolve('123456').unlock(KEY_UID, 1, Card())
    assert not rig.record.exists() and 'dropped an old' in caplog.text


def test_an_old_record_is_not_read_while_the_card_is_refused_this_run(rig, caplog):
    card_pin = rig.resolve('123456')
    with pytest.raises(CardError, match='attempt left'):
        card_pin.unlock(KEY_UID, 1, Card())
    rig.record.parent.mkdir()
    rig.record.write_text('\n')
    with pytest.raises(CardError, match=EARLIER):
        card_pin.unlock(KEY_UID, 3, Card())
    assert rig.record.read_text() == '\n' and caplog.messages == []


# the stored PIN

def test_store_pin_writes_a_private_file_next_to_the_config(rig):
    config = rig.path / 'new' / 'config.toml'
    path = store_pin(config, '123456')
    assert path == rig.path / 'new' / 'pin' == stored_pin_file(config)
    assert path.read_text() == '123456\n' and mode(path) == 0o600
    assert mode(path.parent) == 0o700


def test_stored_pin_file_does_not_resolve_the_config_path(linked):
    link, stored = linked
    assert stored_pin_file(link) == link.parent / 'pin' != stored
    assert stored_pin_file(Path('config.toml')) == Path('pin')


def test_a_service_without_any_pin_has_a_problem(linked):
    link, stored = linked
    (link.parent / 'pin').write_text('123456\n')
    assert service_pin_problem('', link) == (
        f'A service has no terminal to ask for the PIN. Either write the PIN to {stored} '
        f'(mode 0600), or set keycard.pin in {link} and chmod 600 that file')


@pytest.mark.parametrize('bit', [0o040, 0o020, 0o010, 0o004, 0o002, 0o001])
@pytest.mark.parametrize('config_pin', ['', '123456'])
def test_a_stored_pin_others_can_reach_is_a_problem(linked, bit, config_pin):
    link, stored = linked
    stored.write_text('123456\n')
    stored.chmod(0o600 | bit)
    assert service_pin_problem(config_pin, link) == (
        f'{stored} is readable by other users; run: chmod 600 {stored}')


def test_a_private_stored_pin_is_no_problem(linked):
    link, stored = linked
    stored.write_text('123456\n')
    stored.chmod(0o600)
    assert service_pin_problem('', link) is None


def test_a_config_pin_without_a_stored_pin_is_no_problem(linked):
    link, stored = linked
    assert service_pin_problem('123456', link) is None
