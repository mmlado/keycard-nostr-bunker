"""The card PIN, through CardPin's interface, with real files."""

import hashlib
import logging
import os
import re
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from keycard_nostr_bunker.errors import CardError
from keycard_nostr_bunker.pin import (CREDENTIAL, CardPin, service_pin_problem, six_digits,
                                      store_pin, stored_pin_file)
from keycard_nostr_bunker.state import StateDir

KEY_UID = b'\x01' * 32
OTHER_UID = b'\x02' * 32
ENV = 'KEYCARD_NOSTR_BUNKER_PIN'
NO_PIN = 'no PIN: set keycard.pin, KEYCARD_NOSTR_BUNKER_PIN, or a systemd credential named pin'
EARLIER = 'PIN was rejected for this card earlier; fix the PIN and restart'
WRONG = 'wrong PIN; not retrying, to keep the card from blocking'
MALFORMED = 'the PIN {} is not six digits, 0 to 9; nothing was sent to the card'
EMPTY_CREDENTIAL = 'Keycard: the systemd credential pin is empty'
FULLWIDTH = '\uff11\uff12\uff13\uff14\uff15\uff16'
ARABIC_INDIC = '\u0661\u0662\u0663\u0664\u0665\u0666'
SUPERSCRIPT = '\u00b2\u00b3\u2074\u2075\u2076\u2077'
NOT_SIX_DIGITS = ['12345', '1234567', '12345a', '12 456', '-12345', FULLWIDTH, ARABIC_INDIC,
                  SUPERSCRIPT]
SPACED = [' 123456', '123456 ', '123456\n', '\t123456']
BLANK = ['   ', '\t']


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

def test_a_config_pin_is_used_before_every_other_source(rig):
    (rig.credentials / CREDENTIAL).write_text('333333\n')
    environ = {ENV: '222222', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve('111111', environ, no_prompt)) == '111111'


def test_a_config_pin_is_marked_by_the_config_file(rig):
    link = rig.path / 'link.toml'
    link.symlink_to(rig.config)
    record = refused_record(rig.resolve('000000', path=link), rig)
    assert record == f'{KEY_UID.hex()} {file_mark(rig.config)}\n'


def test_an_environment_pin_is_used_before_the_credential_and_the_prompt(rig):
    (rig.credentials / CREDENTIAL).write_text('333333\n')
    environ = {ENV: '222222', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve('', environ, no_prompt)) == '222222'


def test_an_environment_pin_has_no_mark(rig):
    assert refused_record(rig.resolve(environ={ENV: '000000'}), rig) == f'{KEY_UID.hex()} -\n'


def test_a_credential_is_stripped_and_used_before_the_prompt(rig):
    (rig.credentials / CREDENTIAL).write_text(' 333333 \n')
    environ = {ENV: '', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve('', environ, no_prompt)) == '333333'


@pytest.mark.parametrize('stored', ['\t333333\r\n', '\n\n333333  '])
def test_a_credential_with_whitespace_around_six_digits_is_accepted(rig, stored):
    (rig.credentials / CREDENTIAL).write_text(stored)
    environ = {'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    assert pin_of(rig.resolve(environ=environ, prompt=no_prompt)) == '333333'


@pytest.mark.parametrize('stored', ['', '\n', ' \t \r\n'])
def test_an_empty_credential_is_skipped_with_a_warning_and_the_prompt_asked(rig, caplog, stored):
    (rig.credentials / CREDENTIAL).write_text(stored)
    asked = []
    card_pin = rig.resolve(environ={'CREDENTIALS_DIRECTORY': str(rig.credentials)},
                           prompt=lambda text: asked.append(text) or '444444')
    assert pin_of(card_pin) == '444444' and asked == ['Keycard PIN: ']
    assert caplog.record_tuples == [('keycard_nostr_bunker.pin', logging.WARNING,
                                     EMPTY_CREDENTIAL)]


def test_an_empty_credential_without_a_terminal_is_no_pin(rig, caplog):
    (rig.credentials / CREDENTIAL).write_text('\n')
    with pytest.raises(CardError) as e:
        rig.resolve(environ={'CREDENTIALS_DIRECTORY': str(rig.credentials)})
    assert str(e.value) == NO_PIN and e.value.fix == ''
    assert caplog.messages == [EMPTY_CREDENTIAL]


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


def test_enter_at_the_prompt_is_no_pin_and_nothing_is_recorded(rig):
    with pytest.raises(CardError) as e:
        rig.resolve(prompt=lambda text: '')
    assert str(e.value) == NO_PIN and e.value.fix == ''
    assert not rig.record.exists()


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


# the PIN's form

@pytest.mark.parametrize('pin', ['123456', '000000'])
def test_six_ascii_digits_are_six_digits(pin):
    assert six_digits(pin)


@pytest.mark.parametrize('pin', ['', '12345', '1234567', '12345a', ' 123456', '123456 ',
                                 '123456\n', '12 456', '-12345', '+12345', FULLWIDTH,
                                 ARABIC_INDIC, SUPERSCRIPT])
def test_anything_else_is_not_six_digits(pin):
    assert not six_digits(pin)


def from_config(rig, pin):
    return {'config_pin': pin, 'prompt': no_prompt}


def from_environment(rig, pin):
    return {'environ': {ENV: pin}, 'prompt': no_prompt}


def from_credential(rig, pin):
    (rig.credentials / CREDENTIAL).write_text(pin + '\n')
    return {'environ': {'CREDENTIALS_DIRECTORY': str(rig.credentials)}, 'prompt': no_prompt}


def from_prompt(rig, pin):
    return {'prompt': lambda text: pin}


SOURCES = [(from_config, 'in keycard.pin'), (from_environment, f'in {ENV}'),
           (from_credential, 'in the systemd credential pin'),
           (from_prompt, 'typed at the prompt')]


def refused_for_its_form(rig, source, where, pin):
    with pytest.raises(CardError) as e:
        rig.resolve(**source(rig, pin))
    assert str(e.value) == MALFORMED.format(where) and e.value.fix == ''


@pytest.mark.parametrize('pin', NOT_SIX_DIGITS + SPACED + BLANK)
@pytest.mark.parametrize('source, where', [s for s in SOURCES if s[0] is not from_credential])
def test_a_pin_that_is_not_six_digits_is_refused_and_its_source_named(rig, source, where, pin):
    refused_for_its_form(rig, source, where, pin)


@pytest.mark.parametrize('pin', NOT_SIX_DIGITS + [' 12345 ', '\t1234567'])
def test_a_credential_that_is_not_six_digits_is_refused_and_named(rig, pin):
    refused_for_its_form(rig, from_credential, 'in the systemd credential pin', pin)


def test_a_non_utf8_credential_is_refused_and_named(rig):
    (rig.credentials / CREDENTIAL).write_bytes(b'123\xe9567\n')
    with pytest.raises(CardError) as e:
        rig.resolve(environ={'CREDENTIALS_DIRECTORY': str(rig.credentials)}, prompt=no_prompt)
    assert str(e.value) == MALFORMED.format('in the systemd credential pin')


def test_a_malformed_typed_pin_is_not_asked_again(rig):
    asked = []
    with pytest.raises(CardError, match=re.escape(MALFORMED.format('typed at the prompt'))):
        rig.resolve(prompt=lambda text: asked.append(text) or '12345')
    assert asked == ['Keycard PIN: ']


@pytest.mark.parametrize('pin', ['12345', '   '])
def test_a_malformed_config_pin_stops_the_start_although_later_sources_hold_a_pin(rig, pin):
    (rig.credentials / CREDENTIAL).write_text('333333\n')
    environ = {ENV: '222222', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    with pytest.raises(CardError, match=re.escape(MALFORMED.format('in keycard.pin'))):
        rig.resolve(pin, environ, no_prompt)


@pytest.mark.parametrize('pin', ['2222222', '   '])
def test_a_malformed_environment_pin_stops_the_start_although_later_sources_hold_a_pin(rig, pin):
    (rig.credentials / CREDENTIAL).write_text('333333\n')
    environ = {ENV: pin, 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    with pytest.raises(CardError, match=re.escape(MALFORMED.format(f'in {ENV}'))):
        rig.resolve('', environ, no_prompt)


def test_a_malformed_credential_stops_the_start_before_the_prompt(rig):
    (rig.credentials / CREDENTIAL).write_text('33333a\n')
    environ = {ENV: '', 'CREDENTIALS_DIRECTORY': str(rig.credentials)}
    with pytest.raises(CardError,
                       match=re.escape(MALFORMED.format('in the systemd credential pin'))):
        rig.resolve('', environ, no_prompt)


@pytest.mark.parametrize('source, where', SOURCES)
def test_a_malformed_pin_leaves_the_record_as_it_was(rig, source, where):
    rig.record.parent.mkdir()
    rig.record.write_text(f'{KEY_UID.hex()} -\n')
    refused_for_its_form(rig, source, where, '12345')
    assert rig.record.read_text() == f'{KEY_UID.hex()} -\n'


# when the PIN may be sent

def test_a_verified_pin_is_sent_once_and_clears_its_card_record(rig):
    rig.record.parent.mkdir()
    rig.record.write_text(f'{KEY_UID.hex()} -\n')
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


# the record of several cards

def line(key_uid, mark):
    return f'{key_uid.hex()} {mark}\n'


def refused_by(card_pin, key_uid):
    with pytest.raises(CardError, match=WRONG):
        card_pin.unlock(key_uid, 3, lambda pin: False)


def refused_after_a_restart(rig, key_uid, config_pin='000000', **source):
    card = Card()
    with pytest.raises(CardError, match=EARLIER):
        rig.resolve(config_pin, **source).unlock(key_uid, 3, card)
    assert card.tried == []


@pytest.mark.parametrize('restart', [False, True], ids=['one run', 'a restart between'])
def test_every_card_that_refused_the_pin_is_refused_after_a_restart(rig, restart):
    card_pin = rig.resolve('000000')
    refused_by(card_pin, KEY_UID)
    if restart:
        card_pin = rig.resolve('000000')
    refused_by(card_pin, OTHER_UID)
    record = line(KEY_UID, file_mark(rig.config)) + line(OTHER_UID, file_mark(rig.config))
    assert rig.record.read_text() == record
    refused_after_a_restart(rig, KEY_UID)
    refused_after_a_restart(rig, OTHER_UID)
    assert rig.record.read_text() == record


def test_a_record_of_one_card_from_before_is_honoured_and_kept(rig):
    old = f'{KEY_UID.hex()} {file_mark(rig.config)}\n'
    rig.record.parent.mkdir()
    rig.record.write_text(old)
    refused_after_a_restart(rig, KEY_UID)
    refused_by(rig.resolve('000000'), OTHER_UID)
    assert rig.record.read_text() == old + line(OTHER_UID, file_mark(rig.config))
    refused_after_a_restart(rig, KEY_UID)


def test_a_verified_pin_removes_only_its_card_line(rig):
    refused_by(rig.resolve('000000'), OTHER_UID)
    refused_by(rig.resolve(environ={ENV: '000000'}), KEY_UID)
    other = line(OTHER_UID, file_mark(rig.config))
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and rig.record.read_text() == other
    refused_after_a_restart(rig, OTHER_UID)
    touch(rig.config)
    rig.resolve('123456').unlock(OTHER_UID, 3, card)
    assert card.tried == ['123456', '123456'] and not rig.record.exists()


def test_a_verified_pin_for_a_card_without_a_line_leaves_the_record_untouched(rig):
    refused_by(rig.resolve('000000'), OTHER_UID)
    st = rig.record.stat()
    before = rig.record.read_text(), st.st_ino, st.st_mtime_ns
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    st = rig.record.stat()
    assert card.tried == ['123456']
    assert (rig.record.read_text(), st.st_ino, st.st_mtime_ns) == before


def test_a_card_refused_again_with_another_mark_has_one_line_and_the_others_are_kept(rig):
    refused_by(rig.resolve('000000'), KEY_UID)
    refused_by(rig.resolve('000000'), OTHER_UID)
    other = line(OTHER_UID, file_mark(rig.config))
    touch(rig.config)
    card = Card()
    with pytest.raises(CardError, match=WRONG):
        rig.resolve('000000').unlock(KEY_UID, 3, card)
    assert card.tried == ['000000']
    assert rig.record.read_text() == other + line(KEY_UID, file_mark(rig.config))
    refused_after_a_restart(rig, KEY_UID)


@pytest.mark.parametrize('text', [f'{KEY_UID.hex()} -\n{OTHER_UID.hex()}\n',
                                  f'{OTHER_UID.hex()}\n{KEY_UID.hex()} -\n', '\n \t\n'],
                         ids=['one field last', 'one field first', 'blank lines only'])
def test_a_record_with_a_line_of_one_field_or_no_line_is_dropped_whole(rig, caplog, text):
    rig.record.parent.mkdir()
    rig.record.write_text(text)
    card = Card()
    rig.resolve(environ={ENV: '123456'}).unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and not rig.record.exists()
    assert caplog.messages == [f'Keycard: dropped an old {rig.record}; the PIN will be tried once']


def test_blank_lines_and_whitespace_around_lines_are_ignored(rig, caplog):
    text = f'\n{KEY_UID.hex()} -\r\n \t\n  {OTHER_UID.hex()}\t- \r\n\n'
    rig.record.parent.mkdir()
    rig.record.write_bytes(text.encode())
    refused_after_a_restart(rig, KEY_UID, '', environ={ENV: '000000'})
    refused_after_a_restart(rig, OTHER_UID, '', environ={ENV: '000000'})
    assert rig.record.read_bytes() == text.encode() and caplog.messages == []


def test_a_carriage_return_inside_a_mark_does_not_end_its_line(rig):
    config = rig.path / 'carriage\rreturn' / 'config.toml'
    config.parent.mkdir()
    config.write_text('')
    refused_by(rig.resolve('000000', path=config), KEY_UID)
    assert rig.record.read_bytes() == line(KEY_UID, file_mark(config)).encode()
    refused_after_a_restart(rig, KEY_UID, path=config)


def test_of_two_lines_for_one_card_the_last_counts(rig):
    marked, unmarked = line(KEY_UID, file_mark(rig.config)), line(KEY_UID, '-')
    rig.record.parent.mkdir()
    rig.record.write_text(unmarked + marked)
    refused_after_a_restart(rig, KEY_UID, '123456')
    rig.record.write_text(marked + unmarked)
    card = Card()
    rig.resolve('123456').unlock(KEY_UID, 3, card)
    assert card.tried == ['123456'] and not rig.record.exists()


def test_a_config_path_with_a_line_break_is_recorded_without_a_mark(rig):
    config = rig.path / 'line\nbreak' / 'config.toml'
    config.parent.mkdir()
    config.write_text('')
    refused_by(rig.resolve('000000', path=config), KEY_UID)
    assert rig.record.read_text() == line(KEY_UID, '-')
    refused_after_a_restart(rig, KEY_UID, path=config)
    rewrite(config, '[keycard]\n')
    refused_after_a_restart(rig, KEY_UID, path=config)
    rig.record.unlink()
    card = Card('000000')
    rig.resolve('000000', path=config).unlock(KEY_UID, 3, card)
    assert card.tried == ['000000']


def test_a_record_of_several_cards_is_private_and_holds_only_key_uids_and_marks(rig):
    rig.record.parent.mkdir()
    rig.record.write_text(line(KEY_UID, file_mark(rig.config)))
    rig.record.chmod(0o644)
    refused_by(rig.resolve(environ={ENV: '000000'}), OTHER_UID)
    assert rig.record.read_text() == line(KEY_UID, file_mark(rig.config)) + line(OTHER_UID, '-')
    assert mode(rig.record) == 0o600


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
