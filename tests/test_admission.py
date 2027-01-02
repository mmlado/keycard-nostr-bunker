"""Client admission, tested through its own interface; two instances on one
state directory stand in for the bunker and the CLI."""

import codecs
import errno
import fcntl
import locale
import logging
import os
import re
import resource
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, suppress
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


@pytest.mark.parametrize('kind', ['flock', 'no flock', 'lock file removed meanwhile'])
def test_a_read_of_the_secret_waits_for_a_connect_in_another_thread(tmp_path, monkeypatch, kind):
    (tmp_path / 'secret').write_bytes(b'abc\n')
    adm = Admission(StateDir(tmp_path))
    if kind == 'no flock':
        monkeypatch.setattr(admission, 'fcntl', None)
    reads, returned = [], []
    real = admission._Secret.matches

    def matches(self, offered):
        if not reads:
            if kind == 'lock file removed meanwhile':
                (tmp_path / 'admission.lock').unlink()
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


# a revoke that ends partway

D, E = ('d' * 64), ('e' * 64)
OLD = 'abc'
# The first record of a file sorts after its last, so a file written back sorted is noticed.
OTHERS = {'clients': (C, B), 'pending': (E, D)}
IN_FILES = {'clients': ('clients',), 'pending': ('pending',), 'both': ('clients', 'pending'),
            'neither': ()}
FOUND = {'clients': 'removed', 'pending': 'dropped_pending'}
PERMS = ' perms=nip44_encrypt,sign_event:1'
UNREADABLE = ['a directory', pytest.param('mode 000', marks=root_ignores_modes)]
RAISED = {'a directory': IsADirectoryError, 'mode 000': PermissionError}
EITHER_SECRET = pytest.mark.parametrize('fixed', ['', SECRET], ids=['generated', 'fixed'])
LISTED = pytest.mark.parametrize('listed', [False, True], ids=['new', 'has listed both files'])


def rows(*keys):
    """A record for each key: a time and a relay, and permissions for the first of a file."""
    return ''.join(f'{key} {1700000000 + n} {RELAY}{PERMS if key in (C, E) else ""}\n'
                   for n, key in enumerate(keys))


def lay_out(state, where):
    """secret, clients, pending and the lock file, with A in the files that `where` names."""
    files = {'secret': OLD + '\n',
             'clients': rows(C, A, B) if 'clients' in IN_FILES[where] else rows(C, B),
             'pending': rows(E, A, D) if 'pending' in IN_FILES[where] else rows(E, D)}
    for name, text in files.items():
        (state / name).write_text(text)
        (state / name).chmod(0o600)
    os.close(os.open(state / 'admission.lock', os.O_RDWR | os.O_CREAT, 0o600))
    return contents(state)


def contents(state):
    """The bytes of each file of the directory."""
    return {path.name: path.read_bytes() if path.is_file() else 'a directory'
            for path in sorted(state.iterdir())}


def holding(state):
    """The record files that hold a line of A."""
    return {name for name in ('clients', 'pending')
            if A in [line.split()[0] for line in (state / name).read_text().splitlines()]}


def without_a(content):
    """The bytes of a record file without the lines of A."""
    return b''.join(line for line in content.splitlines(keepends=True)
                    if line.split()[:1] != [A.encode()])


def only_a_went(state, before):
    """clients and pending hold the lines that they held, in their order, but for those of A."""
    for name in ('clients', 'pending'):
        assert (state / name).read_bytes() == without_a(before[name])


def cannot_read(state, name, kind):
    """Put something in the way of a read of the file; returns what takes it away again."""
    path = state / name
    if kind == 'mode 000':
        path.chmod(0)
        return lambda: path.chmod(0o600)
    path.rename(state / 'aside')
    path.mkdir()
    return lambda: (path.rmdir(), (state / 'aside').rename(path))


def revocation(result):
    """The values of a Revocation that are true."""
    return {name for name in ('removed', 'dropped_pending', 'in_config', 'rotated',
                              'secret_fixed') if getattr(result, name)}


def recorded_writes(monkeypatch, stop_after=None):
    """Wrap the write_private that admission.py calls: the names written, and a stop after one."""
    made, real = [], admission.write_private

    def write_private(path, text):
        real(path, text)
        made.append(path.name)
        if len(made) == stop_after:
            raise KeyboardInterrupt

    monkeypatch.setattr(admission, 'write_private', write_private)
    return made


@LISTED
@EITHER_SECRET
@pytest.mark.parametrize('kind', UNREADABLE)
@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('where', list(IN_FILES))
def test_a_revoke_that_cannot_read_a_record_file_changes_nothing(tmp_path, emitted, where, name,
                                                                 kind, fixed, listed):
    before = lay_out(tmp_path, where)
    adm = Admission(StateDir(tmp_path), secret=fixed)
    if listed:
        assert len(adm.clients()) + len(adm.pending()) == 4 + len(IN_FILES[where])
    take_away = cannot_read(tmp_path, name, kind)
    emitted()
    with pytest.raises(RAISED[kind]):
        adm.revoke(A)
    assert emitted() == QUIET
    take_away()
    assert contents(tmp_path) == before and lock_is_free(tmp_path)


@pytest.mark.parametrize('kind,code', [
    ('a link to itself', errno.ELOOP),
    pytest.param('empty, at mode 000', errno.EACCES, marks=root_ignores_modes)])
def test_a_revoke_changes_nothing_for_a_pending_that_only_looks_missing_or_empty(tmp_path, kind,
                                                                                 code):
    before = lay_out(tmp_path, 'clients')
    pending = tmp_path / 'pending'
    pending.unlink()
    if kind == 'a link to itself':
        pending.symlink_to(pending)
    else:
        pending.touch(mode=0)
    with pytest.raises(OSError) as raised:
        Admission(StateDir(tmp_path)).revoke(A)
    assert raised.value.errno == code and lock_is_free(tmp_path)
    pending.unlink()
    del before['pending']
    assert contents(tmp_path) == before


@EITHER_SECRET
@pytest.mark.parametrize('where', list(IN_FILES))
def test_a_revoke_writes_the_secret_before_it_takes_a_record_out(tmp_path, monkeypatch, where,
                                                                 fixed):
    lay_out(tmp_path, where)
    made = recorded_writes(monkeypatch)
    Admission(StateDir(tmp_path), secret=fixed).revoke(A)
    if fixed:
        # Not pinned: what a revoke does with the secret file while a secret is fixed.
        made = [name for name in made if name != 'secret']
    first = ['secret'] if IN_FILES[where] and not fixed else []
    assert made[:len(first)] == first
    assert sorted(made[len(first):]) == sorted(IN_FILES[where])


@pytest.mark.parametrize('where,stop_after', [
    ('clients', 1), ('clients', 2), ('pending', 1), ('pending', 2),
    ('both', 1), ('both', 2), ('both', 3)])
def test_a_revoke_stopped_after_a_write_has_rotated_and_a_second_one_finishes(
        tmp_path, monkeypatch, emitted, where, stop_after):
    before = lay_out(tmp_path, where)
    recorded_writes(monkeypatch, stop_after=stop_after)
    emitted()
    with pytest.raises(KeyboardInterrupt):
        Admission(StateDir(tmp_path)).revoke(A)
    assert emitted() == QUIET and lock_is_free(tmp_path)
    first = new_secret_in(tmp_path / 'secret')
    assert first is not None
    after = contents(tmp_path)
    if stop_after == 1:
        assert (after['clients'], after['pending']) == (before['clients'], before['pending'])
    left = holding(tmp_path)
    if stop_after > len(IN_FILES[where]):
        assert not left
    result = revocation(Admission(StateDir(tmp_path)).revoke(A))
    if left:
        assert result == {'rotated'} | {FOUND[name] for name in left}
        assert new_secret_in(tmp_path / 'secret') not in (None, first)
    else:
        assert result == set() and contents(tmp_path) == after
    only_a_went(tmp_path, before)
    assert sorted(contents(tmp_path)) == sorted(before)


@pytest.mark.parametrize('authorized', [[], [A]], ids=['not in the config', 'in the config too'])
@pytest.mark.parametrize('where', ['clients', 'pending', 'both'])
def test_a_revoke_that_cannot_write_the_secret_changes_nothing(tmp_path, emitted, where,
                                                               authorized):
    before = lay_out(tmp_path, where)
    (tmp_path / 'secret.tmp').mkdir()
    emitted()
    with pytest.raises(IsADirectoryError):
        Admission(StateDir(tmp_path), authorized=authorized).revoke(A)
    assert emitted() == QUIET
    (tmp_path / 'secret.tmp').rmdir()
    assert contents(tmp_path) == before and lock_is_free(tmp_path)


UNWRITABLE = pytest.mark.parametrize('where,name', [
    ('clients', 'clients'), ('pending', 'pending'), ('both', 'clients'), ('both', 'pending')])


@UNWRITABLE
def test_a_revoke_that_cannot_write_a_record_file_has_rotated_and_a_second_one_finishes(
        tmp_path, emitted, where, name):
    before = lay_out(tmp_path, where)
    (tmp_path / f'{name}.tmp').mkdir()
    emitted()
    with pytest.raises(IsADirectoryError):
        Admission(StateDir(tmp_path)).revoke(A)
    assert emitted() == QUIET
    (tmp_path / f'{name}.tmp').rmdir()
    first = new_secret_in(tmp_path / 'secret')
    assert first is not None
    assert (tmp_path / name).read_bytes() == before[name] and lock_is_free(tmp_path)
    left = holding(tmp_path)
    result = revocation(Admission(StateDir(tmp_path)).revoke(A))
    assert result == {'rotated'} | {FOUND[file] for file in left}
    assert new_secret_in(tmp_path / 'secret') not in (None, first)
    only_a_went(tmp_path, before)
    assert sorted(contents(tmp_path)) == sorted(before)


@UNWRITABLE
def test_with_a_fixed_secret_a_record_file_that_cannot_be_written_raises(tmp_path, emitted,
                                                                         where, name):
    before = lay_out(tmp_path, where)
    (tmp_path / f'{name}.tmp').mkdir()
    emitted()
    with pytest.raises(IsADirectoryError):
        Admission(StateDir(tmp_path), secret=SECRET).revoke(A)
    assert emitted() == QUIET and lock_is_free(tmp_path)
    assert (tmp_path / name).read_bytes() == before[name]
    (tmp_path / f'{name}.tmp').rmdir()
    left = holding(tmp_path)
    assert name in left
    result = revocation(Admission(StateDir(tmp_path), secret=SECRET).revoke(A))
    assert result == {'secret_fixed'} | {FOUND[file] for file in left}
    only_a_went(tmp_path, before)


@pytest.mark.parametrize('code', [errno.EACCES, errno.ENOSPC], ids=['EACCES', 'ENOSPC'])
@pytest.mark.parametrize('name', ['secret', 'clients', 'pending'])
def test_a_revoke_raises_whatever_a_write_raises(tmp_path, monkeypatch, emitted, name, code):
    before = lay_out(tmp_path, 'both')
    error, real = OSError(code, os.strerror(code)), admission.write_private

    def write_private(path, text):
        if path.name == name:
            raise error
        real(path, text)

    monkeypatch.setattr(admission, 'write_private', write_private)
    emitted()
    with pytest.raises(OSError) as raised:
        Admission(StateDir(tmp_path)).revoke(A)
    assert raised.value is error and emitted() == QUIET and lock_is_free(tmp_path)
    after = contents(tmp_path)
    if name == 'secret':
        assert after == before
    else:
        assert after[name] == before[name] and new_secret_in(tmp_path / 'secret') is not None


@pytest.mark.parametrize('name', ['clients', 'pending'])
def test_the_same_admission_finishes_a_revoke_that_could_not_write_a_record_file(tmp_path, name):
    lay_out(tmp_path, name)
    adm = Admission(StateDir(tmp_path))
    assert adm.known(A)
    (tmp_path / f'{name}.tmp').mkdir()
    with pytest.raises(IsADirectoryError):
        adm.revoke(A)
    (tmp_path / f'{name}.tmp').rmdir()
    first = new_secret_in(tmp_path / 'secret')
    assert first is not None and adm.known(A)
    assert revocation(adm.revoke(A)) == {FOUND[name], 'rotated'} and not adm.known(A)
    assert new_secret_in(tmp_path / 'secret') not in (None, first)


@EITHER_SECRET
@pytest.mark.parametrize('where', ['clients', 'pending', 'both'])
def test_a_revoke_takes_the_lock_once_and_holds_it_at_every_write(tmp_path, monkeypatch, where,
                                                                  fixed):
    lay_out(tmp_path, where)
    adm = Admission(StateDir(tmp_path), secret=fixed)
    calls = wrapped_flock(monkeypatch)
    seen, real = [], admission.write_private

    def write_private(path, text):
        seen.append((lock_is_free(tmp_path), [operation for operation, _ in calls]))
        real(path, text)

    monkeypatch.setattr(admission, 'write_private', write_private)
    adm.revoke(A)
    assert seen and not any(free for free, _ in seen)
    assert seen[-1][1] == [fcntl.LOCK_EX]


def waited(state, where, listed, change):
    """What a revoke returns that waited for the lock while its holder made the change."""
    lay_out(state, where)
    adm = Admission(StateDir(state))
    if listed:
        assert len(adm.clients()) + len(adm.pending()) == 4 + len(IN_FILES[where])
    with held_elsewhere(state):
        revoke = Call(lambda: adm.revoke(A))
        assert not revoke.returned_within(0.3)
        change()
    return revocation(revoke.result())


def renamed_onto(state, name, text):
    (state / 'placed').write_text(text)
    os.replace(state / 'placed', state / name)


def overwritten(state, name, text):
    """Write over the start of the file and set its times back: its stamp stays."""
    path = state / name
    before = path.stat()
    with open(path, 'r+') as f:
        f.write(text)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = path.stat()
    assert ((after.st_ino, after.st_mtime_ns, after.st_size)
            == (before.st_ino, before.st_mtime_ns, before.st_size))


CAME = pytest.mark.parametrize('name,result', [('clients', {'removed', 'rotated'}),
                                               ('pending', {'dropped_pending', 'rotated'})])


@LISTED
@CAME
def test_a_revoke_that_waited_for_the_lock_takes_out_a_record_that_came_meanwhile(
        tmp_path, name, result, listed):
    first, last = OTHERS[name]
    came = rows(first, A, last)
    assert waited(tmp_path, 'neither', listed,
                  lambda: renamed_onto(tmp_path, name, came)) == result
    assert new_secret_in(tmp_path / 'secret') is not None
    other = 'pending' if name == 'clients' else 'clients'
    assert (tmp_path / name).read_bytes() == without_a(came.encode())
    assert (tmp_path / other).read_text() == rows(*OTHERS[other])


@LISTED
@CAME
def test_a_revoke_that_waited_for_the_lock_takes_out_a_record_that_came_in_place_meanwhile(
        tmp_path, name, result, listed):
    first, _ = OTHERS[name]
    assert waited(tmp_path, 'neither', listed,
                  lambda: overwritten(tmp_path, name, rows(first, A))) == result
    assert new_secret_in(tmp_path / 'secret') is not None
    other = 'pending' if name == 'clients' else 'clients'
    assert (tmp_path / name).read_text() == rows(first)
    assert (tmp_path / other).read_text() == rows(*OTHERS[other])


@LISTED
@pytest.mark.parametrize('name', ['clients', 'pending'])
def test_a_revoke_that_waited_for_the_lock_rotates_nothing_for_a_record_that_went_meanwhile(
        tmp_path, name, listed):
    assert waited(tmp_path, name, listed,
                  lambda: renamed_onto(tmp_path, name, rows(*OTHERS[name]))) == set()
    assert (tmp_path / 'secret').read_text() == OLD + '\n'
    assert all((tmp_path / file).read_text() == rows(*OTHERS[file])
               for file in ('clients', 'pending'))


@pytest.mark.parametrize('where', ['clients', 'pending', 'both'])
def test_with_a_fixed_secret_the_revoke_that_takes_the_record_out_says_that_it_is_fixed(
        tmp_path, where):
    before = lay_out(tmp_path, where)
    take_away = cannot_read(tmp_path, 'pending', 'a directory')
    with pytest.raises(IsADirectoryError):
        Admission(StateDir(tmp_path), secret=SECRET).revoke(A)
    take_away()
    assert contents(tmp_path) == before and lock_is_free(tmp_path)
    result = revocation(Admission(StateDir(tmp_path), secret=SECRET).revoke(A))
    assert result == {'secret_fixed'} | {FOUND[name] for name in IN_FILES[where]}
    only_a_went(tmp_path, before)


@pytest.mark.parametrize('where,fixed,result', [
    ('clients', '', {'removed', 'rotated'}),
    ('pending', '', {'dropped_pending', 'rotated'}),
    ('both', '', {'removed', 'dropped_pending', 'rotated'}),
    ('neither', '', set()),
    ('clients', SECRET, {'removed', 'secret_fixed'}),
    ('pending', SECRET, {'dropped_pending', 'secret_fixed'}),
    ('both', SECRET, {'removed', 'dropped_pending', 'secret_fixed'}),
    ('neither', SECRET, set())])
def test_a_revoke_with_nothing_in_its_way(tmp_path, emitted, where, fixed, result):
    before = lay_out(tmp_path, where)
    rotations = []
    emitted()
    adm = Admission(StateDir(tmp_path), secret=fixed, rotate=not fixed,
                    on_rotate=lambda: rotations.append(1))
    assert revocation(adm.revoke(A)) == result
    assert emitted() == QUIET and rotations == []
    only_a_went(tmp_path, before)
    if 'rotated' in result:
        assert new_secret_in(tmp_path / 'secret') is not None
    if not result and not fixed:
        assert contents(tmp_path) == before
    # Not pinned: what a revoke does with the secret file while a secret is fixed.
    apart = {'secret'} if fixed else set()
    assert set(contents(tmp_path)) - apart == set(before) - apart and lock_is_free(tmp_path)


@CAME
def test_a_revoke_reads_anew_a_file_that_changed_under_the_stamp_it_had(tmp_path, name, result):
    lay_out(tmp_path, 'neither')
    adm = Admission(StateDir(tmp_path))
    assert len(adm.clients()) + len(adm.pending()) == 4
    first, _ = OTHERS[name]
    overwritten(tmp_path, name, rows(first, A))
    assert revocation(adm.revoke(A)) == result
    assert new_secret_in(tmp_path / 'secret') is not None
    assert (tmp_path / name).read_text() == rows(first)


@pytest.mark.parametrize('where,missing,result', [
    ('clients', ('pending',), {'removed', 'rotated'}),
    ('pending', ('clients',), {'dropped_pending', 'rotated'}),
    ('neither', ('clients',), set()), ('neither', ('pending',), set()),
    ('neither', ('clients', 'pending'), set())])
def test_a_revoke_reads_a_missing_record_file_as_empty_and_does_not_make_it(tmp_path, where,
                                                                            missing, result):
    lay_out(tmp_path, where)
    for name in missing:
        (tmp_path / name).unlink()
    before = contents(tmp_path)
    assert revocation(Admission(StateDir(tmp_path)).revoke(A)) == result
    after = contents(tmp_path)
    assert sorted(after) == sorted(before)
    if result:
        assert new_secret_in(tmp_path / 'secret') is not None
    else:
        assert after == before
    for name in {'clients', 'pending'} - set(missing):
        assert after[name] == without_a(before[name])


@pytest.mark.parametrize('name', ['clients', 'pending'])
def test_a_revoke_rotates_nothing_for_a_record_of_a_listed_file_that_is_gone(tmp_path, name):
    lay_out(tmp_path, name)
    adm = Admission(StateDir(tmp_path))
    assert len(adm.clients()) + len(adm.pending()) == 5
    (tmp_path / name).unlink()
    before = contents(tmp_path)
    assert revocation(adm.revoke(A)) == set() and contents(tmp_path) == before


SPOILED = [pytest.param(lambda path: path.chmod(0), marks=root_ignores_modes, id='mode 000'),
           pytest.param(lambda path: path.write_bytes(b'\xff\n'), id='a byte 0xff'),
           pytest.param(lambda path: path.unlink(), id='not there')]


@pytest.mark.parametrize('spoil', SPOILED)
@pytest.mark.parametrize('where', list(IN_FILES))
def test_a_secret_that_cannot_be_read_does_not_stop_a_revoke(tmp_path, emitted, where, spoil):
    before = lay_out(tmp_path, where)
    secret = tmp_path / 'secret'
    spoil(secret)

    def seen():
        """The inode and the mode of the file, and its bytes once it can be read."""
        if not secret.exists():
            return None
        status = secret.stat()
        secret.chmod(0o600)
        content = secret.read_bytes()
        secret.chmod(stat.S_IMODE(status.st_mode))
        return status.st_ino, status.st_mode, content

    was = seen()
    emitted()
    result = revocation(Admission(StateDir(tmp_path)).revoke(A))
    found = {FOUND[name] for name in IN_FILES[where]}
    assert result == found | ({'rotated'} if found else set())
    assert emitted() == QUIET and lock_is_free(tmp_path)
    if found:
        assert new_secret_in(secret) is not None
    else:
        assert seen() == was
    only_a_went(tmp_path, before)
    names = {path.name for path in tmp_path.iterdir()}
    assert names == set(before) - (set() if secret.exists() else {'secret'})


NAMED = {'in the place of its permissions': (RELAY, f' perms={A}'),
         'at the end of its relay': (f'{RELAY}/{A}', PERMS),
         'in the place of its relay': (A, PERMS)}


def naming(key, where):
    """The record of another key with A somewhere in it."""
    relay, perms = NAMED[where]
    return f'{key} 1700000000 {relay}{perms}\n'


@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('where', list(NAMED))
def test_a_pubkey_in_the_record_of_another_is_no_record_of_it(tmp_path, monkeypatch, name,
                                                              where):
    lay_out(tmp_path, 'neither')
    (tmp_path / name).write_text(naming(OTHERS[name][0], where))
    before = contents(tmp_path)
    made = recorded_writes(monkeypatch)
    assert revocation(Admission(StateDir(tmp_path)).revoke(A)) == set()
    assert made == [] and contents(tmp_path) == before


@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('word', [A.encode() + b'\xff', A.upper().encode()],
                         ids=['a byte 0xff more', 'upper case'])
def test_a_first_word_that_is_not_the_pubkey_is_no_record_of_it(tmp_path, monkeypatch, name,
                                                                word):
    lay_out(tmp_path, 'neither')
    (tmp_path / name).write_bytes(word + f' 1700000000 {RELAY}\n'.encode())
    before = contents(tmp_path)
    made = recorded_writes(monkeypatch)
    assert revocation(Admission(StateDir(tmp_path)).revoke(A)) == set()
    assert made == [] and contents(tmp_path) == before


def takes_only_a_out(state, name, text):
    """A revoke of A takes the lines of A, and nothing else, out of a file with that text."""
    lay_out(state, 'neither')
    (state / name).write_text(text)
    before = contents(state)
    assert revocation(Admission(StateDir(state)).revoke(A)) == {FOUND[name], 'rotated'}
    assert new_secret_in(state / 'secret') is not None
    only_a_went(state, before)


@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('where', list(NAMED))
def test_a_record_that_names_the_pubkey_stays_when_the_pubkey_goes(tmp_path, name, where):
    first, last = OTHERS[name]
    takes_only_a_out(tmp_path, name, naming(first, where) + f'{A} 1700000001 {RELAY}\n'
                     f'{last} 1700000002 {RELAY}\n')


SHAPES = [pytest.param(A, id='alone on its line'),
          pytest.param(f' {A} 1700000001 {RELAY}', id='after a blank'),
          pytest.param(f'{A}\t1700000001\t{RELAY}', id='with tabs'),
          pytest.param(f'{A} 1700000001 {RELAY} perms=nip44_encrypt', id='with permissions')]


@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('line', SHAPES)
def test_a_record_of_the_pubkey_counts_in_each_shape(tmp_path, name, line):
    first, last = OTHERS[name]
    takes_only_a_out(tmp_path, name, f'{rows(first)}{line}\n{last} 1700000002 {RELAY}\n')


@pytest.mark.parametrize('name', ['clients', 'pending'])
@pytest.mark.parametrize('between', ['\n \n', '\f'], ids=['a line of blanks', 'a form feed'])
def test_a_record_of_the_pubkey_counts_after_whatever_ends_a_line(tmp_path, name, between):
    lay_out(tmp_path, 'neither')
    first, last = OTHERS[name]
    laid = rows(first, A, last)
    (tmp_path / name).write_text(laid.replace('\n', between, 1))
    assert revocation(Admission(StateDir(tmp_path)).revoke(A)) == {FOUND[name], 'rotated'}
    assert new_secret_in(tmp_path / 'secret') is not None
    assert (tmp_path / name).read_bytes() == without_a(laid.encode())


@pytest.mark.parametrize('name', ['clients', 'pending'])
def test_two_lines_of_the_pubkey_in_one_file_both_go(tmp_path, name):
    first, last = OTHERS[name]
    takes_only_a_out(tmp_path, name, rows(first, A, last, A))


def test_a_revoke_takes_only_the_pubkey_out_of_a_pending_file_over_its_limit(tmp_path):
    others = [f'{n:064x}' for n in range(PENDING_LIMIT + 1)]
    takes_only_a_out(tmp_path, 'pending', rows(*others, A))


def test_a_revoke_of_a_client_from_the_config_alone_writes_nothing(tmp_path, monkeypatch):
    before = lay_out(tmp_path, 'neither')
    made = recorded_writes(monkeypatch)
    assert revocation(Admission(StateDir(tmp_path), authorized=[A]).revoke(A)) == {'in_config'}
    assert made == [] and contents(tmp_path) == before


# the lock file is open only while the lock is held

LOCKING = {
    'a read of the secret': (lambda adm: adm.secret, None),
    'a connect': (lambda adm: adm.connect(A, OLD, '', RELAY), None),
    'a connect with a wrong secret': (lambda adm: adm.connect(A, 'x', '', RELAY), AdmissionError),
    'a connect of a client': (lambda adm: adm.connect(B, 'x', '', RELAY), None),
    'an approval': (lambda adm: adm.approve(D), None),
    'an approval of no request': (lambda adm: adm.approve(A), AdmissionError),
    'a revoke': (lambda adm: adm.revoke(B), None),
    'a revoke of no client': (lambda adm: adm.revoke(A), None),
}
REPLACED = pytest.mark.parametrize('replace', [
    lambda state: (state / 'admission.lock').unlink(),
    lambda state: ((state / 'new').touch(0o600),
                   os.replace(state / 'new', state / 'admission.lock')),
    lambda state: (state.rename(state.with_name('old')),
                   shutil.copytree(state.with_name('old'), state)),
], ids=['removed', 'renamed over', 'in a copy of the directory'])


def open_on(path):
    """How many descriptors of this process are open on the file at path."""
    there, count = path.stat(), 0
    for fd in os.listdir('/dev/fd'):
        # The listing had a descriptor of its own, which is closed by now.
        with suppress(OSError):
            count += os.path.samestat(os.fstat(int(fd)), there)
    return count


@pytest.mark.parametrize('call,raised', LOCKING.values(), ids=list(LOCKING))
def test_a_call_leaves_the_lock_file_closed(tmp_path, call, raised):
    lay_out(tmp_path, 'neither')
    adm = Admission(StateDir(tmp_path))
    with pytest.raises(raised) if raised else suppress():
        call(adm)
    assert open_on(tmp_path / 'admission.lock') == 0


@pytest.mark.parametrize('answer', [True, False, None], ids=['yes', 'no', 'no decision'])
def test_the_lock_file_is_closed_while_the_approver_is_asked_and_after_its_answer(
        tmp_path, answer):
    lay_out(tmp_path, 'neither')
    lock, asked = tmp_path / 'admission.lock', []

    def approver(client, perms):
        asked.append(open_on(lock))
        return answer

    adm = Admission(StateDir(tmp_path), approver=approver)
    with suppress(AdmissionError):
        adm.connect(A, OLD, '', RELAY)
    assert asked == [0] and open_on(lock) == 0


@pytest.mark.parametrize('operation', ['LOCK_EX', 'LOCK_UN'])
@pytest.mark.parametrize('error', [OSError(errno.ENOLCK, 'no locks'), KeyboardInterrupt()],
                         ids=['ENOLCK', 'KeyboardInterrupt'])
def test_a_flock_that_raises_leaves_the_lock_file_closed_and_the_next_call_locks_it(
        tmp_path, monkeypatch, operation, error):
    lay_out(tmp_path, 'neither')
    adm = Admission(StateDir(tmp_path))

    def flock(fd, called):
        fcntl.flock(fd, called)
        if called == LOCK_NAMES[operation]:
            raise error

    monkeypatch.setattr(admission, 'fcntl', SimpleNamespace(flock=flock, **LOCK_NAMES))
    with pytest.raises(type(error)) as raised:
        adm.secret
    assert raised.value is error
    assert open_on(tmp_path / 'admission.lock') == 0 and lock_is_free(tmp_path)
    calls = wrapped_flock(monkeypatch)
    assert adm.secret == OLD
    assert calls[0] == [fcntl.LOCK_EX, True]


@pytest.mark.parametrize('name,call', [('secret', LOCKING['a revoke'][0]),
                                       ('clients', LOCKING['a connect'][0])],
                         ids=['a revoke', 'a connect'])
def test_a_write_that_fails_leaves_the_lock_file_closed_and_the_next_call_locks_it(
        tmp_path, monkeypatch, name, call):
    lay_out(tmp_path, 'neither')
    adm = Admission(StateDir(tmp_path))
    (tmp_path / f'{name}.tmp').mkdir()
    with pytest.raises(IsADirectoryError):
        call(adm)
    assert open_on(tmp_path / 'admission.lock') == 0 and lock_is_free(tmp_path)
    calls = wrapped_flock(monkeypatch)
    assert adm.secret == OLD
    assert calls[0] == [fcntl.LOCK_EX, True]


@REPLACED
def test_every_call_waits_for_the_lock_file_that_is_there_now(tmp_path, replace):
    state = tmp_path / 'state'
    state.mkdir()
    lay_out(state, 'neither')
    # The secret is fixed, so the revoke does not change what the connect needs.
    calls = [lambda adm: adm.secret, lambda adm: adm.connect(A, SECRET, '', RELAY),
             lambda adm: adm.approve(D), lambda adm: adm.revoke(B)]
    each = [(call, Admission(StateDir(state), secret=SECRET)) for call in calls]
    assert [adm.secret for _, adm in each] == [SECRET] * 4
    replace(state)
    with held_elsewhere(state):
        waiting = [Call(lambda call=call, adm=adm: call(adm)) for call, adm in each]
        assert not waiting[0].returned_within(0.3)
        assert not any(call.returned_within(0) for call in waiting)
    read, connected, approved, revoked = (call.result() for call in waiting)
    assert (read, connected, approved.pubkey, revoked.removed) == (SECRET, 'ack', D, True)
    assert {record.pubkey for record in each[0][1].clients()} == {C, A, D}


@REPLACED
def test_a_client_revoked_during_a_connect_stays_out_after_the_lock_file_was_replaced(
        tmp_path, monkeypatch, replace):
    state = tmp_path / 'state'
    state.mkdir()
    lay_out(state, 'neither')
    bunker, cli = Admission(StateDir(state)), Admission(StateDir(state))
    assert bunker.secret == OLD
    replace(state)
    writes, revokes = [], []
    real = admission.write_private

    def write_private(path, text):
        writes.append(path.name)
        if len(writes) == 1:
            assert open_on(state / 'admission.lock') == 1
            revokes.append(Call(lambda: cli.revoke(B)))
            assert not revokes[0].returned_within(0.3)
        real(path, text)

    monkeypatch.setattr(admission, 'write_private', write_private)
    assert bunker.connect(A, OLD, '', RELAY) == 'ack'
    assert revocation(revokes[0].result()) == {'removed', 'rotated'}
    assert [record.pubkey for record in bunker.clients()] == [C, A]


@pytest.mark.parametrize('kind', UNREADABLE)
def test_calls_raise_while_the_lock_file_cannot_be_opened(tmp_path, kind):
    before = lay_out(tmp_path, 'neither')
    adm = Admission(StateDir(tmp_path))
    assert adm.secret == OLD
    put_right = cannot_read(tmp_path, 'admission.lock', kind)
    for call, _ in LOCKING.values():
        with pytest.raises(RAISED[kind], match='admission.lock'):
            call(adm)
    assert adm.admitted(B) and adm.known(D) and len(adm.clients()) == len(adm.pending()) == 2
    put_right()
    assert contents(tmp_path) == before and adm.secret == OLD


def test_a_call_raises_while_no_descriptor_is_free(tmp_path):
    lay_out(tmp_path, 'neither')
    adm = Admission(StateDir(tmp_path))
    assert adm.secret == OLD
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (0, hard))
    try:
        with pytest.raises(OSError, match='admission.lock') as raised:
            adm.connect(B, 'x', '', RELAY)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    assert raised.value.errno == errno.EMFILE


def test_a_call_after_the_state_directory_was_removed_makes_it_again(tmp_path):
    state = tmp_path / 'state'
    adm = Admission(StateDir(state), secret=SECRET)
    for _ in range(2):
        assert adm.secret == SECRET
        assert mode(state) == 0o700 and mode(state / 'admission.lock') == 0o600
        shutil.rmtree(state)
