"""Client admission, tested through its own interface; two instances on one
state directory stand in for the bunker and the CLI."""

import codecs
import fcntl
import locale
import logging
import os
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from types import SimpleNamespace
from typing import NamedTuple

import pytest
from terminals import child_env

from keycard_nostr_bunker import admission
from keycard_nostr_bunker.admission import (CONFIG, PENDING_LIMIT, Admission, AdmissionError,
                                            ClientRecord, defer)
from keycard_nostr_bunker.perms import Permissions
from keycard_nostr_bunker.state import StateDir

A, B, C = ('a' * 64), ('b' * 64), ('c' * 64)
SECRET = 's3cret'
RELAY = 'wss://relay.example'
# Whitespace outside ASCII is whitespace only where the file is read as UTF-8.
utf8_only = pytest.mark.skipif(
    not sys.flags.utf8_mode and codecs.lookup(locale.getencoding()).name != 'utf-8',
    reason='the default encoding is not UTF-8')
SPACE = [chr(code) for code in range(sys.maxunicode + 1) if chr(code).isspace()]
NEW_SECRET = re.compile(r'[A-Za-z0-9_-]{22}')


def each_space(content):
    """One file per whitespace character: content(character) as bytes."""
    return [pytest.param(content(c).encode(), id=f'U+{ord(c):04X}',
                         marks=() if c.isascii() else utf8_only) for c in SPACE]


BLANK = [b'', b'\n', b'  \n', b'\t\r\n', pytest.param(b' ' * 4096 + b'\n', id='4096 spaces'),
         *each_space(lambda c: c + '\n')]
QUIET = ([], [], ('', ''))
REFUSAL = ([('keycard_nostr_bunker.admission', 'WARNING', f'connect from {A} with a wrong secret')],
           [], ('', ''))


def memory(**kwargs):
    kwargs.setdefault('secret', SECRET)
    return Admission(None, **kwargs)


def refused(message, call, *args):
    with pytest.raises(AdmissionError) as e:
        call(*args)
    assert str(e.value) == message or message in str(e.value), str(e.value)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


# records

@pytest.mark.parametrize('line,since,via,items', [
    (f'{A} 1700000000 {RELAY} perms=nip44_encrypt,sign_event:1', 1700000000, RELAY,
     {'nip44_encrypt', 'sign_event:1'}),
    (f'{A} 1700000000 {RELAY}', 1700000000, RELAY, None),
    (f'{A} 1700000000 approved', 1700000000, 'approved', None),
    (f'{A} 1700000000 perms=', 1700000000, '', set()),
    (A, None, '', None),
])
def test_record_round_trip(line, since, via, items):
    record = ClientRecord.parse(line)
    assert record is not None
    assert (record.pubkey, record.since, record.via) == (A, since, via)
    assert record.perms.items == (None if items is None else frozenset(items))
    assert ClientRecord.parse(record.line()) == record


def test_blank_record_line():
    assert ClientRecord.parse('   ') is None


STAMP = 1700000001
DIGITS = '9' * 4301
# str.isdigit takes these and int() refuses them.
TWO, CIRCLED = '\u00b2', '\u2460'
ARABIC_INDIC = '\u0661\u0667' + '\u0660' * 7 + '\u0661'
FULL_WIDTH = '\uff11\uff17' + '\uff10' * 7 + '\uff11'


class Damaged(NamedTuple):
    """A line of `clients` or `pending`, the record it gives and the line written back."""

    raw: bytes
    pubkey: str
    since: int | None
    via: str
    written: str


REFUSED = {
    'superscript two': Damaged(f'{B} {TWO}'.encode(), B, None, TWO, f'{B} {TWO}'),
    '1 and superscript two before a relay':
        Damaged(f'{B} 1{TWO} {RELAY}'.encode(), B, None, f'1{TWO}', f'{B} 1{TWO}'),
    'a circled one': Damaged(f'{B} {CIRCLED}'.encode(), B, None, CIRCLED, f'{B} {CIRCLED}'),
    'superscript two after a relay':
        Damaged(f'{B} {RELAY} {TWO}'.encode(), B, None, RELAY, f'{B} {RELAY}'),
    '4301 digits': Damaged(f'{B} {DIGITS}'.encode(), B, None, DIGITS, f'{B} {DIGITS}'),
    'superscript two before a time':
        Damaged(f'{B} {TWO} {STAMP}'.encode(), B, STAMP, TWO, f'{B} {STAMP} {TWO}'),
}
NOT_TEXT = {
    'a byte 0xff after the relay':
        Damaged(f'{B} {STAMP} {RELAY}'.encode() + b'\xff', B, STAMP, RELAY + r'\xff',
                f'{B} {STAMP} {RELAY}' + r'\xff'),
    'the bytes 0xff 0xfe': Damaged(b'\xff\xfe', r'\xff\xfe', None, '', r'\xff\xfe'),
}
DAMAGED = {**REFUSED, **NOT_TEXT}
FIRST = f'{A} 1700000000 {RELAY} perms=sign_event:1\n'.encode()
GOOD = f'{B} {STAMP} {RELAY}'.encode()
LAST = f'{C} 1700000002 {RELAY}\n'.encode()


def three_records(path, middle):
    path.write_bytes(FIRST + middle + b'\n' + LAST)


def fields(record):
    return record.pubkey, record.since, record.via


@pytest.mark.parametrize('case', REFUSED.values(), ids=list(REFUSED))
def test_digits_that_int_refuses_are_read_like_a_token_that_is_no_number(case):
    assert fields(ClientRecord.parse(case.raw.decode())) == (case.pubkey, case.since, case.via)


def test_the_time_goes_by_the_digit_limit_in_force():
    sys.set_int_max_str_digits(640)
    assert fields(ClientRecord.parse(f"{B} {'9' * 641}")) == (B, None, '9' * 641)
    sys.set_int_max_str_digits(0)
    assert fields(ClientRecord.parse(f'{B} {STAMP} {RELAY}')) == (B, STAMP, RELAY)
    assert fields(ClientRecord.parse(f'{B} {DIGITS}')) == (B, 10 ** 4301 - 1, '')


@pytest.mark.parametrize('line,since,via', [
    pytest.param(f'{B} {ARABIC_INDIC}', STAMP, '', id='Arabic-Indic digits'),
    pytest.param(f'{B} {FULL_WIDTH}', STAMP, '', id='full-width digits'),
    pytest.param(f"{B} {'9' * 20} {RELAY}", 10 ** 20 - 1, RELAY, id='20 nines'),
    pytest.param(f"{B} {'9' * 4300}", 10 ** 4300 - 1, '', id='4300 nines'),
    pytest.param(f'{B} {STAMP} {TWO}', STAMP, TWO, id='superscript two after the time'),
    pytest.param(f'{B} {STAMP} {DIGITS}', STAMP, DIGITS, id='4301 digits after the time'),
    pytest.param(f'{B} {STAMP} {RELAY} {TWO}', STAMP, RELAY,
                 id='superscript two after the time and a relay'),
    pytest.param(f'{B} {TWO} {CIRCLED}', None, TWO, id='superscript two and a circled one'),
    pytest.param(f"{B} {'0' * 4300}1", None, '0' * 4300 + '1', id='4300 zeros and a one'),
    pytest.param(f'{B} -1 {RELAY}', None, '-1', id='-1'),
    pytest.param(f'{B} +5 {RELAY}', None, '+5', id='+5'),
    pytest.param(f'{B} 1_000 {RELAY}', None, '1_000', id='1_000'),
])
def test_the_time_is_the_first_token_of_digits_that_int_reads(line, since, via):
    assert fields(ClientRecord.parse(line)) == (B, since, via)


@pytest.mark.parametrize('pubkey', ['word', B.upper()])
def test_the_first_token_is_the_pubkey_as_written(pubkey):
    assert fields(ClientRecord.parse(f'{pubkey} {STAMP} {RELAY}')) == (pubkey, STAMP, RELAY)


@utf8_only
@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('case', NOT_TEXT.values(), ids=list(NOT_TEXT))
def test_a_byte_that_is_not_text_is_read_as_its_escape(tmp_path, name, case):
    three_records(tmp_path / name, case.raw)
    adm = Admission(StateDir(tmp_path))
    records = adm.clients() if name == 'clients' else adm.pending()
    assert [fields(record) for record in records] == [
        (A, 1700000000, RELAY), (case.pubkey, case.since, case.via), (C, 1700000002, RELAY)]


@utf8_only
def test_text_beside_a_byte_that_is_not_text_is_kept(tmp_path):
    relay = 'wss://\u00e9.example'
    (tmp_path / 'clients').write_bytes(
        f'{A} {STAMP} {relay}\n{B} {STAMP} {relay}'.encode() + b'\xff\n')
    assert [record.via for record in Admission(StateDir(tmp_path)).clients()] == [
        relay, relay + r'\xff']


@utf8_only
@pytest.mark.parametrize('raw,pubkey', [
    pytest.param(B.encode() + b'\xff', B + r'\xff', id='a byte 0xff after a pubkey'),
    pytest.param(B.encode() + b'\0', B + '\0', id='NUL after a pubkey'),
    pytest.param(f'\ufeff{B}'.encode(), f'\ufeff{B}', id='a byte order mark before a pubkey')])
def test_a_first_token_with_more_than_a_pubkey_admits_nobody(tmp_path, raw, pubkey):
    (tmp_path / 'clients').write_bytes(raw + f' {STAMP} {RELAY}\n'.encode())
    adm = Admission(StateDir(tmp_path))
    assert [record.pubkey for record in adm.clients()] == [pubkey] and not adm.admitted(B)


def test_a_later_line_of_a_pubkey_replaces_an_earlier_one(tmp_path):
    (tmp_path / 'clients').write_text(f'{A} {STAMP} {RELAY}\n{B} {STAMP}\n{A}\n')
    assert [fields(record) for record in Admission(StateDir(tmp_path)).clients()] == [
        (A, None, ''), (B, STAMP, '')]


@pytest.mark.parametrize('name', ['clients', 'pending'])
def test_a_record_file_that_cannot_be_read_is_not_taken_for_empty(tmp_path, name):
    (tmp_path / name).mkdir()
    adm = Admission(StateDir(tmp_path))
    with pytest.raises(IsADirectoryError):
        adm.clients() if name == 'clients' else adm.pending()


@utf8_only
def test_a_damaged_line_keeps_its_permissions(tmp_path):
    three_records(tmp_path / 'clients', f'{B} {TWO} perms=ping,x'.encode() + b'\xff')
    [_, damaged, _] = Admission(StateDir(tmp_path)).clients()
    assert damaged.perms.items == {'ping', r'x\xff'}


RELAYS_OF_CLIENTS = """
import sys
from pathlib import Path
from keycard_nostr_bunker.admission import Admission
from keycard_nostr_bunker.state import StateDir
print([ascii(record.via) for record in Admission(StateDir(Path(sys.argv[1]))).clients()])
"""


@pytest.mark.parametrize('flag,relay', [('utf8=0', r'wss://\xc3\xa9.example'),
                                        ('utf8', 'wss://\u00e9.example')])
def test_record_files_are_read_in_the_default_encoding_of_read_text(tmp_path, flag, relay):
    (tmp_path / 'clients').write_bytes(f'{B} {STAMP} wss://\u00e9.example\n'.encode())
    child = subprocess.run(
        [sys.executable, '-X', flag, '-c', RELAYS_OF_CLIENTS, str(tmp_path)],
        env={**child_env(), 'LC_ALL': 'C'}, capture_output=True, text=True, timeout=30)
    assert child.stdout.strip() == str([ascii(relay)]), child.stderr[-300:]


def test_a_vertical_tab_ends_a_record_line(tmp_path):
    (tmp_path / 'clients').write_bytes(FIRST.rstrip(b'\n') + b'\x0b' + LAST)
    assert [fields(record) for record in Admission(StateDir(tmp_path)).clients()] == [
        (A, 1700000000, RELAY), (C, 1700000002, RELAY)]


# the secret

def test_secret_is_required_and_a_fixed_one_cannot_rotate():
    with pytest.raises(ValueError):
        Admission(None)
    with pytest.raises(ValueError):
        Admission(None, secret='x', rotate=True)
    assert memory().secret == SECRET


def test_secret_file_is_generated_private_and_shared(tmp_path):
    bunker, cli = Admission(StateDir(tmp_path)), Admission(StateDir(tmp_path))
    first = bunker.secret
    assert len(first) >= 16 and mode(tmp_path / 'secret') == 0o600
    assert cli.secret == first
    (tmp_path / 'secret').unlink()
    assert bunker.secret not in ('', first)


def loose(path, content):
    path.write_bytes(content)
    path.chmod(0o644)


def new_secret_in(path):
    content = path.read_bytes().decode(errors='replace')
    return content[:-1] if content.endswith('\n') and NEW_SECRET.fullmatch(content[:-1]) else None


@pytest.mark.parametrize('content', BLANK)
def test_a_blank_secret_file_is_replaced_like_a_missing_one(tmp_path, emitted, content):
    loose(tmp_path / 'secret', content)
    rotations = []
    bunker = Admission(StateDir(tmp_path), on_rotate=lambda: rotations.append(1))
    cli = Admission(StateDir(tmp_path))
    secret = bunker.secret
    assert secret and new_secret_in(tmp_path / 'secret') == secret
    assert mode(tmp_path / 'secret') == 0o600
    assert cli.secret == secret and bunker.secret == secret
    (tmp_path / 'secret').write_bytes(b'')
    again = bunker.secret
    assert again != secret and new_secret_in(tmp_path / 'secret') == again
    assert rotations == []
    other = tmp_path / 'other'
    other.mkdir(mode=0o700)
    loose(other / 'secret', content)
    assert Admission(StateDir(other)).secret not in (secret, again)
    assert emitted() == QUIET


def test_the_secret_for_a_blank_file_is_made_as_for_a_missing_one(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets, 'token_urlsafe', lambda nbytes: 'x' * nbytes)
    loose(tmp_path / 'secret', b'\n')
    assert Admission(StateDir(tmp_path)).secret == 'x' * 16


def test_the_secret_for_a_blank_file_rotates_and_follows_the_file(tmp_path):
    loose(tmp_path / 'secret', b'\n')
    adm = Admission(StateDir(tmp_path), rotate=True)
    secret = adm.secret
    assert new_secret_in(tmp_path / 'secret') == secret
    assert adm.connect(A, secret, '', RELAY) == 'ack'
    assert new_secret_in(tmp_path / 'secret') not in (None, secret)
    (tmp_path / 'secret').write_text('edited\n')
    assert adm.secret == 'edited'


def test_a_blank_secret_symlink_is_replaced_and_its_target_kept(tmp_path):
    loose(tmp_path / 'target', b'\n')
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    (state / 'secret').symlink_to(tmp_path / 'target')
    secret = Admission(StateDir(state)).secret
    assert not (state / 'secret').is_symlink() and new_secret_in(state / 'secret') == secret
    assert (tmp_path / 'target').read_bytes() == b'\n' and mode(tmp_path / 'target') == 0o644


@pytest.mark.parametrize('content', BLANK)
def test_a_connect_with_a_wrong_secret_replaces_a_blank_secret_file(tmp_path, emitted, content):
    loose(tmp_path / 'secret', content)
    adm = Admission(StateDir(tmp_path))
    refused('invalid secret', adm.connect, A, 'wrong', '', RELAY)
    assert emitted() == REFUSAL
    assert new_secret_in(tmp_path / 'secret')


@pytest.mark.parametrize('content', BLANK)
def test_a_blank_secret_file_admits_nobody(tmp_path, emitted, content):
    loose(tmp_path / 'secret', content)
    adm = Admission(StateDir(tmp_path))
    refused('invalid secret', adm.connect, A, '', '', RELAY)
    assert emitted() == REFUSAL
    assert not adm.admitted(A) and adm.clients() == []
    secret = adm.secret
    assert secret and new_secret_in(tmp_path / 'secret') == secret
    assert adm.connect(A, secret, '', RELAY) == 'ack'


def test_a_secret_file_emptied_under_a_running_bunker_is_replaced(tmp_path):
    adm = Admission(StateDir(tmp_path))
    first = adm.secret
    assert adm.connect(B, first, '', RELAY) == 'ack'
    clients = (tmp_path / 'clients').read_bytes()
    (tmp_path / 'secret').write_bytes(b'')
    refused('invalid secret', adm.connect, A, '', '', RELAY)
    refused('invalid secret', adm.connect, A, first, '', RELAY)
    secret = adm.secret
    assert secret != first and new_secret_in(tmp_path / 'secret') == secret
    assert not adm.admitted(A) and adm.admitted(B)
    assert (tmp_path / 'clients').read_bytes() == clients


def test_a_secret_file_emptied_while_a_client_waits_leaves_pending_alone(tmp_path):
    adm = Admission(StateDir(tmp_path), approver=defer)
    refused('pending approval', adm.connect, B, adm.secret, '', RELAY)
    pending = (tmp_path / 'pending').read_bytes()
    (tmp_path / 'secret').write_bytes(b'')
    secret = adm.secret
    assert secret and new_secret_in(tmp_path / 'secret') == secret
    assert pending and (tmp_path / 'pending').read_bytes() == pending


def test_a_blank_secret_file_that_cannot_be_replaced_admits_nobody(tmp_path):
    loose(tmp_path / 'secret', b'\n')
    (tmp_path / 'secret.tmp').mkdir()
    adm = Admission(StateDir(tmp_path))
    with pytest.raises(OSError):
        adm.secret
    with pytest.raises(OSError):
        adm.connect(A, 'wrong', '', RELAY)
    with pytest.raises((OSError, AdmissionError)):
        adm.connect(A, '', '', RELAY)
    assert not adm.admitted(A)


def test_a_secret_file_emptied_that_cannot_be_replaced_drops_the_old_secret(tmp_path):
    adm = Admission(StateDir(tmp_path))
    first = adm.secret
    (tmp_path / 'secret.tmp').mkdir()
    (tmp_path / 'secret').write_bytes(b'')
    with pytest.raises(OSError):
        adm.secret
    with pytest.raises(OSError):
        adm.connect(A, first, '', RELAY)
    assert not adm.admitted(A)


def test_a_secret_file_that_is_not_text_admits_nobody(tmp_path):
    loose(tmp_path / 'secret', b'\xff\n')
    adm = Admission(StateDir(tmp_path))
    for offered in '', '\ufffd', '\\xff':
        with pytest.raises((UnicodeDecodeError, AdmissionError)):
            adm.connect(A, offered, '', RELAY)
    assert not adm.admitted(A)


@pytest.mark.parametrize('content', each_space(lambda c: f'{c}abc{c}\n'))
def test_whitespace_around_a_secret_is_not_part_of_it(tmp_path, content):
    loose(tmp_path / 'secret', content)
    adm = Admission(StateDir(tmp_path))
    assert adm.secret == 'abc' and (tmp_path / 'secret').read_bytes() == content
    assert mode(tmp_path / 'secret') == 0o644
    assert adm.connect(A, 'abc', '', RELAY) == 'ack'


@pytest.mark.parametrize('content,secret', [
    (b'abc\n', 'abc'), (b'  abc  \n', 'abc'), (b'a b', 'a b'), (b'a\tb\n', 'a\tb'), (b'0\n', '0')])
def test_a_secret_file_that_is_not_blank_is_kept(tmp_path, content, secret):
    loose(tmp_path / 'secret', content)
    adm = Admission(StateDir(tmp_path))
    assert adm.secret == secret and (tmp_path / 'secret').read_bytes() == content
    assert mode(tmp_path / 'secret') == 0o644
    assert adm.connect(A, secret, '', RELAY) == 'ack'


def test_a_fixed_secret_leaves_a_blank_secret_file_alone(tmp_path):
    loose(tmp_path / 'secret', b'\n')
    adm = Admission(StateDir(tmp_path), secret=SECRET)
    refused('invalid secret', adm.connect, A, '', '', RELAY)
    assert adm.secret == SECRET and (tmp_path / 'secret').read_bytes() == b'\n'


# connect with the secret

def test_connect_with_the_secret_admits():
    adm = memory(now=lambda: 1700000000)
    assert not adm.admitted(A)
    assert adm.connect(A, SECRET, '', RELAY) == 'ack'
    assert adm.admitted(A)
    [record] = adm.clients()
    assert (record.pubkey, record.since, record.via, record.perms) == (
        A, 1700000000, RELAY, Permissions(None))


def test_wrong_or_missing_secret_is_refused():
    adm = memory()
    refused('invalid secret', adm.connect, A, 'wrong', '', RELAY)
    refused('invalid secret', adm.connect, A, '', '', RELAY)
    assert not adm.admitted(A) and adm.clients() == []


def test_admitted_client_reconnects_without_the_secret():
    adm = memory()
    adm.connect(A, SECRET, '', RELAY)
    assert adm.connect(A, '', '', RELAY) == 'ack'


def test_admitted_clients_survive_a_restart(tmp_path):
    first = Admission(StateDir(tmp_path))
    first.connect(A, first.secret, 'sign_event:1', RELAY)
    second = Admission(StateDir(tmp_path))
    assert second.admitted(A)
    assert second.clients()[0].perms.items == frozenset({'sign_event:1'})


@utf8_only
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_a_connect_writes_a_damaged_line_back(tmp_path, emitted, case):
    three_records(tmp_path / 'clients', case.raw)
    adm = Admission(StateDir(tmp_path), secret=SECRET, now=lambda: STAMP)
    assert adm.connect('d' * 64, SECRET, '', RELAY) == 'ack'
    [(_, level, _)], *rest = emitted()
    assert level == 'INFO' and rest == [[], ('', '')]
    assert (tmp_path / 'clients').read_bytes() == (
        FIRST + case.written.encode() + b'\n' + LAST + f"{'d' * 64} {STAMP} {RELAY}\n".encode())


# requested permissions

def test_requested_permissions_are_kept_as_first_sent():
    adm = memory()
    adm.connect(A, SECRET, 'sign_event:1,nip44_encrypt', RELAY)
    adm.connect(B, SECRET, '!!, sign event', RELAY)
    assert adm.connect(A, SECRET, 'sign_event', RELAY) == 'ack'
    assert {r.pubkey: r.perms.items for r in adm.clients()} == {
        A: frozenset({'sign_event:1', 'nip44_encrypt'}), B: frozenset()}


# clients from the config

def test_config_clients_need_no_secret_and_are_unrestricted():
    adm = memory(authorized=[B])
    assert adm.connect(B, '', '', RELAY) == 'ack' and adm.admitted(B)
    assert [(r.pubkey, r.via) for r in adm.clients()] == [(B, CONFIG)]
    refused('already admitted by connection.authorized_clients', adm.approve, B)


def test_revoking_a_key_in_both_config_and_file_clears_the_file(tmp_path):
    old = Admission(StateDir(tmp_path))
    old.connect(A, old.secret, '', RELAY)
    cli = Admission(StateDir(tmp_path), authorized=[A])
    result = cli.revoke(A)
    assert result.removed and result.in_config and result.rotated
    assert cli.admitted(A)
    after_restart = Admission(StateDir(tmp_path))
    assert not after_restart.admitted(A)


# approval

def test_approver_decides_and_sees_the_request():
    asked = []

    def approver(client, perms):
        asked.append((client, perms.describe()))
        return client == A

    adm = memory(approver=approver)
    assert adm.connect(A, SECRET, 'sign_event:1', RELAY) == 'ack'
    refused('connection refused', adm.connect, B, SECRET, '', RELAY)
    assert asked == [(A, 'sign_event:1'), (B, 'nothing listed')]
    assert adm.admitted(A) and not adm.admitted(B) and adm.pending() == []


def test_approver_is_not_asked_without_the_secret():
    adm = memory(approver=lambda client, perms: pytest.fail('asked'))
    refused('invalid secret', adm.connect, A, 'wrong', '', RELAY)


def test_deferred_client_waits_and_is_approved_from_the_cli(tmp_path):
    bunker = Admission(StateDir(tmp_path), approver=defer)
    refused('pending approval', bunker.connect, A, bunker.secret, 'sign_event:1', RELAY)
    assert not bunker.admitted(A)
    [waiting] = Admission(StateDir(tmp_path)).pending()
    assert (waiting.pubkey, waiting.via) == (A, RELAY)
    assert waiting.perms.items == frozenset({'sign_event:1'})
    approved = Admission(StateDir(tmp_path)).approve(A)
    assert approved.perms.items == frozenset({'sign_event:1'})
    assert bunker.admitted(A) and bunker.pending() == []


def test_retry_while_pending_is_not_asked_for_a_rotated_secret(tmp_path):
    rotations = []
    bunker = Admission(StateDir(tmp_path), rotate=True, approver=defer,
                       on_rotate=lambda: rotations.append(1))
    url_secret = bunker.secret
    refused('pending approval', bunker.connect, A, url_secret, 'sign_event:1', RELAY)
    assert bunker.secret != url_secret and rotations == [1]
    refused('pending approval', bunker.connect, A, url_secret, 'sign_event:1', RELAY)
    Admission(StateDir(tmp_path)).approve(A)
    assert bunker.connect(A, url_secret, '', RELAY) == 'ack'
    assert rotations == [1]


@pytest.mark.parametrize('before,after', [
    ({'rotate': True}, {'rotate': True}),
    ({'secret': 'old'}, {'secret': 'new'}),
])
def test_without_an_approver_a_parked_client_needs_the_current_secret(tmp_path, before, after):
    parked = Admission(StateDir(tmp_path), approver=defer, **before)
    old = parked.secret
    refused('pending approval', parked.connect, A, old, '', RELAY)
    bunker = Admission(StateDir(tmp_path), **after)
    refused('invalid secret', bunker.connect, A, old, '', RELAY)
    refused('invalid secret', bunker.connect, A, '', '', RELAY)
    assert not bunker.admitted(A) and bunker.pending() != []
    assert bunker.connect(A, bunker.secret, '', RELAY) == 'ack'
    assert bunker.admitted(A) and bunker.pending() == []


def test_without_an_approver_a_parked_client_can_still_be_approved(tmp_path):
    refused('pending approval', Admission(StateDir(tmp_path), approver=defer).connect,
            A, Admission(StateDir(tmp_path)).secret, '', RELAY)
    bunker = Admission(StateDir(tmp_path))
    bunker.approve(A)
    assert bunker.connect(A, 'wrong', '', RELAY) == 'ack'


@utf8_only
def test_the_client_of_a_damaged_line_waits_is_approved_and_is_revoked(tmp_path):
    adm = Admission(StateDir(tmp_path), secret=SECRET, approver=defer, now=lambda: STAMP)
    three_records(tmp_path / 'pending', f'{B} {TWO}'.encode())
    refused('pending approval', adm.connect, B, '', '', RELAY)
    assert fields(adm.approve(B)) == (B, STAMP, TWO)
    three_records(tmp_path / 'clients', f'{B} {TWO}'.encode())
    assert adm.revoke(B).removed


def test_approve_refuses_anything_not_waiting(tmp_path):
    adm = Admission(StateDir(tmp_path))
    refused('is not waiting for approval', adm.approve, A)
    adm.connect(B, adm.secret, '', RELAY)
    refused('is already admitted', adm.approve, B)
    assert not adm.admitted(A)


def test_a_client_pushed_out_of_pending_cannot_be_approved_unrestricted(tmp_path):
    bunker = Admission(StateDir(tmp_path), approver=defer)
    secret = bunker.secret
    first = f'{0:064x}'
    refused('pending approval', bunker.connect, first, secret, 'sign_event:1', RELAY)
    for i in range(1, PENDING_LIMIT + 1):
        refused('pending approval', bunker.connect, f'{i:064x}', secret, '', RELAY)
    assert first not in {r.pubkey for r in bunker.pending()}
    refused('is not waiting for approval', Admission(StateDir(tmp_path)).approve, first)
    assert not bunker.admitted(first)


@utf8_only
def test_a_damaged_line_is_pushed_out_of_pending_in_its_turn(tmp_path):
    keys = [f'{n:064x}' for n in range(PENDING_LIMIT)]
    (tmp_path / 'pending').write_text(''.join(
        f'{key} {TWO if key == keys[1] else STAMP}\n' for key in keys))
    adm = Admission(StateDir(tmp_path), secret=SECRET, approver=defer)
    refused('pending approval', adm.connect, A, SECRET, '', RELAY)
    assert [record.pubkey for record in adm.pending()] == [*keys[1:], A]


def test_a_busy_or_deferring_approver_keeps_the_client_pending():
    adm = memory(approver=lambda client, perms: None)
    refused('pending approval', adm.connect, A, SECRET, '', RELAY)
    refused('pending approval', adm.connect, A, '', '', RELAY)
    assert [r.pubkey for r in adm.pending()] == [A]


# one URL, one client

def test_rotation_lets_one_url_admit_one_client(tmp_path):
    adm = Admission(StateDir(tmp_path), rotate=True)
    secret = adm.secret
    assert adm.connect(A, secret, '', RELAY) == 'ack'
    refused('invalid secret', adm.connect, B, secret, '', RELAY)


def test_concurrent_connects_with_one_url_admit_one_client(tmp_path):
    adm = Admission(StateDir(tmp_path), rotate=True)
    secret = adm.secret
    barrier = threading.Barrier(8)
    results = []

    def connect(client):
        barrier.wait()
        try:
            results.append(adm.connect(client, secret, '', RELAY))
        except AdmissionError as e:
            results.append(str(e))

    threads = [threading.Thread(target=connect, args=(f'{i:064x}',)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ['ack'] + ['invalid secret'] * 7
    assert len(adm.clients()) == 1


# revoking

def test_revoke_removes_and_rotates(tmp_path):
    adm = Admission(StateDir(tmp_path))
    secret = adm.secret
    adm.connect(A, secret, '', RELAY)
    result = adm.revoke(A)
    assert result.removed and result.rotated and not result.in_config
    assert not adm.admitted(A) and adm.secret != secret
    refused('invalid secret', adm.connect, A, secret, '', RELAY)


def test_revoke_drops_a_pending_request_and_rotates(tmp_path):
    adm = Admission(StateDir(tmp_path), approver=defer)
    secret = adm.secret
    refused('pending approval', adm.connect, A, secret, '', RELAY)
    result = adm.revoke(A)
    assert result.dropped_pending and result.rotated and adm.pending() == []


def test_revoke_with_a_fixed_secret_says_it_cannot_rotate():
    adm = memory()
    adm.connect(A, SECRET, '', RELAY)
    result = adm.revoke(A)
    assert result.removed and not result.rotated and result.secret_fixed


def test_revoke_of_a_stranger_changes_nothing(tmp_path):
    adm = Admission(StateDir(tmp_path))
    secret = adm.secret
    result = adm.revoke(A)
    assert not (result.removed or result.dropped_pending or result.in_config or result.rotated)
    assert adm.secret == secret


# the bunker and the CLI share the state directory

def test_cli_changes_reach_the_bunker_at_once(tmp_path):
    bunker, cli = Admission(StateDir(tmp_path)), Admission(StateDir(tmp_path))
    for _ in range(20):
        bunker.connect(A, bunker.secret, '', RELAY)
        assert bunker.admitted(A)
        cli.revoke(A)
        assert not bunker.admitted(A)


def test_state_files_are_private(tmp_path):
    state = tmp_path / 'state'
    adm = Admission(StateDir(state), approver=defer)
    refused('pending approval', adm.connect, A, adm.secret, '', RELAY)
    adm.approve(A)
    assert mode(state) == 0o700
    for name in ('secret', 'clients', 'pending', 'admission.lock'):
        assert mode(state / name) == 0o600, name


def test_changes_wait_for_the_lock_file(tmp_path):
    adm = Admission(StateDir(tmp_path), approver=defer)
    refused('pending approval', adm.connect, A, adm.secret, '', RELAY)
    fd = os.open(tmp_path / 'admission.lock', os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    done = threading.Event()
    worker = threading.Thread(target=lambda: (adm.approve(A), done.set()))
    worker.start()
    try:
        assert not done.wait(0.3)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    assert done.wait(5)
    worker.join()
    assert adm.admitted(A)


def test_with_a_name_the_log_says_whose_client_it_is(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.admission')
    bunker = Admission(StateDir(tmp_path), approver=defer, label='agent')
    refused('pending approval', bunker.connect, A, bunker.secret, '', RELAY)
    other = Admission(StateDir(tmp_path), label='agent')
    refused('invalid secret', other.connect, B, 'x', '', RELAY)
    Admission(StateDir(tmp_path), label='agent').approve(A)
    no = Admission(StateDir(tmp_path), approver=lambda client, perms: False, label='agent')
    refused('connection refused', no.connect, B, no.secret, '', RELAY)
    yes = Admission(StateDir(tmp_path), approver=lambda client, perms: True, label='agent')
    yes.connect(B, yes.secret, '', RELAY)
    assert caplog.messages == [
        f'[agent] client {A} waits for approval: keycard-nostr-bunker clients approve {A} '
        '--identity agent',
        f'[agent] connect from {B} with a wrong secret',
        f'[agent] client {A} approved, requested: nothing listed',
        f'[agent] client {B} refused',
        f'[agent] client {B} admitted, requested: nothing listed']


# reads of the secret take the lock file

root_ignores_modes = pytest.mark.skipif(os.geteuid() == 0, reason='root reads and writes any mode')
NO_SECRET = pytest.mark.parametrize('content', [None, b'\n'], ids=['missing', 'blank'])
LOCK_NAMES = {name: getattr(fcntl, name) for name in ('LOCK_EX', 'LOCK_SH', 'LOCK_NB', 'LOCK_UN')}


def place(state, content):
    """Make the secret file hold content, by a rename as a rotation does; None removes it."""
    if content is None:
        (state / 'secret').unlink(missing_ok=True)
    else:
        (state / 'placed').write_bytes(content)
        os.replace(state / 'placed', state / 'secret')


def secret_files(state):
    """The bytes of secret and of secret.tmp, None for one that is not there."""
    return tuple(path.read_bytes() if path.exists() else None
                 for path in (state / 'secret', state / 'secret.tmp'))


@contextmanager
def held_elsewhere(state):
    """A second open of admission.lock, locked as another process holds it."""
    fd = os.open(state / 'admission.lock', os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def lock_is_free(state):
    fd = os.open(state / 'admission.lock', os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    finally:
        os.close(fd)
    return True


class Call:
    """call() in a daemon thread, so one that never returns fails its test and ends with the run."""

    def __init__(self, call):
        self._done, self._outcome = threading.Event(), []

        def run():
            try:
                self._outcome.append((call(), None))
            except BaseException as e:
                self._outcome.append((None, e))
            self._done.set()

        threading.Thread(target=run, daemon=True).start()

    def returned_within(self, seconds):
        return self._done.wait(seconds)

    def result(self):
        assert self._done.wait(5), 'the call did not return'
        value, raised = self._outcome[0]
        if raised is not None:
            raise raised
        return value


def wrapped_flock(monkeypatch, after=None):
    """Wrap the flock that admission.py calls; its calls come back as [operation, returned]."""
    calls = []

    def flock(fd, operation):
        call = [operation, False]
        calls.append(call)
        fcntl.flock(fd, operation)
        call[1] = True
        if after is not None:
            after(fd, operation)

    monkeypatch.setattr(admission, 'fcntl', SimpleNamespace(flock=flock, **LOCK_NAMES))
    return calls


def waits_without_a_time_limit(read, calls, state, files):
    """The read is in one blocking flock, and still is once the clocks say an hour more."""
    def waiting():
        assert not read.returned_within(0.3)
        assert calls == [[fcntl.LOCK_EX, False]]
        assert secret_files(state) == files

    waiting()
    with pytest.MonkeyPatch.context() as clocks:
        for clock in ('monotonic', 'time'):
            real = getattr(time, clock)
            clocks.setattr(time, clock, lambda real=real: real() + 3600)
        clocks.setattr(time, 'sleep', lambda seconds: None)
        waiting()


@pytest.mark.parametrize('content,read_before', [
    (None, False), (b'\n', False), (b'abc\n', False), (b'abc\n', True)],
    ids=['missing', 'blank', 'abc', 'abc, read before'])
def test_a_read_of_the_secret_waits_for_the_lock_file(tmp_path, monkeypatch, emitted, content,
                                                      read_before):
    rotations = []
    adm = Admission(StateDir(tmp_path), on_rotate=lambda: rotations.append(1))
    place(tmp_path, content)
    if read_before:
        assert adm.secret == 'abc'
    with held_elsewhere(tmp_path):
        # The holder is halfway through a rotation: the read must not look at the files yet.
        (tmp_path / 'secret.tmp').write_bytes(b'held\n')
        calls = wrapped_flock(monkeypatch)
        read = Call(lambda: adm.secret)
        waits_without_a_time_limit(read, calls, tmp_path, (content, b'held\n'))
        os.replace(tmp_path / 'secret.tmp', tmp_path / 'secret')
    assert read.result() == 'held'
    assert secret_files(tmp_path) == (b'held\n', None)
    assert rotations == [] and emitted() == QUIET


def test_a_read_of_a_fixed_secret_waits_for_the_lock_file(tmp_path, monkeypatch, emitted):
    rotations = []
    adm = Admission(StateDir(tmp_path), secret=SECRET, on_rotate=lambda: rotations.append(1))
    with held_elsewhere(tmp_path):
        calls = wrapped_flock(monkeypatch)
        read = Call(lambda: adm.secret)
        waits_without_a_time_limit(read, calls, tmp_path, (None, None))
    assert read.result() == SECRET
    assert secret_files(tmp_path) == (None, None)
    assert rotations == [] and emitted() == QUIET


@root_ignores_modes
@pytest.mark.parametrize('content', [None, b'\n', b'abc\n'], ids=['missing', 'blank', 'abc'])
def test_a_read_of_the_secret_raises_where_the_lock_file_cannot_be_opened(tmp_path, content):
    place(tmp_path, content)
    (tmp_path / 'admission.lock').touch(mode=0)
    with pytest.raises(PermissionError):
        Call(lambda: Admission(StateDir(tmp_path)).secret).result()
    assert secret_files(tmp_path) == (content, None)


class OsWithClose:
    """The os module as admission.py sees it, with each close() reported once it is done."""

    def __init__(self, after_close):
        self._after_close = after_close

    def __getattr__(self, name):
        return getattr(os, name)

    def close(self, fd):
        os.close(fd)
        self._after_close(fd)


@NO_SECRET
def test_a_read_that_makes_the_secret_keeps_the_lock_until_it_has_the_stamp(
        tmp_path, monkeypatch, emitted, content):
    place(tmp_path, content)
    rotations = []
    first, second = (Admission(StateDir(tmp_path), on_rotate=lambda: rotations.append(1))
                     for _ in range(2))
    written, at_release, locked = [], [], set()
    real_write = admission.write_private

    def released(fd):
        """The first time the read gives the lock up, another process replaces the secret."""
        if fd in locked and not at_release:
            at_release.append(list(written))
            with held_elsewhere(tmp_path):
                place(tmp_path, b'other\n')

    def after_flock(fd, operation):
        if operation & fcntl.LOCK_EX:
            locked.add(fd)
        if operation == fcntl.LOCK_UN:
            released(fd)

    def write_private(path, text):
        real_write(path, text)
        if path.name == 'secret':
            written.append(text)

    monkeypatch.setattr(admission, 'write_private', write_private)
    monkeypatch.setattr(admission, 'os', OsWithClose(released))
    wrapped_flock(monkeypatch, after_flock)
    made = Call(lambda: first.secret).result()
    assert NEW_SECRET.fullmatch(made)
    assert at_release == [[made + '\n']] and written == [made + '\n']
    assert (tmp_path / 'secret').read_bytes() == b'other\n'
    assert [first.secret, second.secret, first.secret] == ['other'] * 3
    assert rotations == [] and emitted() == QUIET


def at_once(calls):
    """Each call in a thread of its own, all let go together."""
    barrier = threading.Barrier(len(calls))

    def after_the_barrier(call):
        barrier.wait(5)
        return call()

    return [Call(lambda call=call: after_the_barrier(call)) for call in calls]


@NO_SECRET
@pytest.mark.parametrize('connects', [0, 2], ids=['reads', 'reads and connects'])
def test_reads_at_the_same_time_make_one_secret(tmp_path, content, connects):
    def refused_connect(adm):
        with pytest.raises(AdmissionError, match='^invalid secret$'):
            adm.connect(A, 'wrong', '', RELAY)

    two = [Admission(StateDir(tmp_path)), Admission(StateDir(tmp_path))]
    before = None
    for round_ in range(20):
        # Both remember a stamp of another size, which no new secret's file can repeat.
        place(tmp_path, f'round {round_}\n'.encode())
        assert [adm.secret for adm in two] == [f'round {round_}'] * 2
        place(tmp_path, content)
        calls = at_once([lambda adm=adm: adm.secret for adm in two * (4 - connects)]
                        + [lambda adm=adm: refused_connect(adm) for adm in two * connects])
        got = [call.result() for call in calls]
        made = new_secret_in(tmp_path / 'secret')
        assert made not in (None, before), round_
        assert got == [made] * (8 - 2 * connects) + [None] * (2 * connects), round_
        assert [adm.secret for adm in two] == [made, made], round_
        before = made


@pytest.mark.parametrize('flock', [True, False], ids=['flock', 'no flock'])
def test_a_read_of_the_secret_waits_for_a_connect_in_another_thread(tmp_path, monkeypatch, flock):
    (tmp_path / 'secret').write_bytes(b'abc\n')
    adm = Admission(StateDir(tmp_path))
    if not flock:
        monkeypatch.setattr(admission, 'fcntl', None)
    reads, returned = [], []
    real = admission._Secret.matches

    def matches(self, offered):
        if not reads:
            reads.append(Call(lambda: adm.secret))
            returned.append(reads[0].returned_within(0.3))
        return real(self, offered)

    monkeypatch.setattr(admission._Secret, 'matches', matches)
    assert Call(lambda: adm.connect(A, 'abc', '', RELAY)).result() == 'ack'
    assert returned == [False] and reads[0].result() == 'abc'


@NO_SECRET
def test_a_read_that_cannot_make_the_secret_leaves_the_lock_free(tmp_path, content):
    place(tmp_path, content)
    (tmp_path / 'secret.tmp').mkdir()
    with pytest.raises(OSError):
        Call(lambda: Admission(StateDir(tmp_path)).secret).result()
    assert lock_is_free(tmp_path)


def test_a_read_inside_a_revoke_returns_and_the_revoke_keeps_the_lock(tmp_path, monkeypatch):
    adm = Admission(StateDir(tmp_path))
    old = adm.secret
    assert adm.connect(A, old, '', RELAY) == 'ack'
    seen = []
    real = admission.write_private

    def write_private(path, text):
        if path.name == 'secret' and not seen:
            seen.append((adm.secret, lock_is_free(tmp_path)))
        real(path, text)

    monkeypatch.setattr(admission, 'write_private', write_private)
    assert Call(lambda: adm.revoke(A)).result().rotated
    assert seen == [(old, False)]
    assert new_secret_in(tmp_path / 'secret') not in (None, old)
