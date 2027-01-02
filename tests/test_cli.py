import errno
import logging
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from terminals import Keyboard, Screen, headless
from test_admission import (DAMAGED, FIRST, GOOD, LAST, QUIET, RAISED, RELAY, TWO, UNREADABLE, A,
                            B, C, Call, cannot_read, contents, held_elsewhere, lay_out,
                            lock_is_free, new_secret_in, only_a_went, root_ignores_modes,
                            secret_files, three_records, utf8_only)
from test_config import NOT_TOML, writable, writable_file, writable_link
from test_configure import answers
from test_state import files, refusal, unreadable_state

from keycard_nostr_bunker import cli, configure
from keycard_nostr_bunker.admission import Admission, AdmissionError, defer
from keycard_nostr_bunker.cli import build_parser, main
from keycard_nostr_bunker.configure import SetupCancelled
from keycard_nostr_bunker.identity import Identity, identities
from keycard_nostr_bunker.service import install as real_install
from keycard_nostr_bunker.state import StateDir
from keycard_nostr_bunker.signer import SoftwareSigner
from keycard_nostr_bunker.terminal import Terminal

PUBKEY = 'ab' * 32


def ask(tmp_path, pubkey=PUBKEY, perms='', secret=None, identity=None):
    """Park a client the way the bunker does when approval is on."""
    state = StateDir(tmp_path) if identity is None else StateDir(tmp_path).identity(identity)
    bunker = Admission(state, secret=secret or '', approver=defer)
    with pytest.raises(AdmissionError, match='pending approval'):
        bunker.connect(pubkey, secret or bunker.secret, perms, 'wss://relay.example')


def parse(argv):
    return build_parser().parse_args(argv)


def config(tmp_path, extra=''):
    path = tmp_path / 'config.toml'
    path.write_text(f'[signer]\nkey_file = "{tmp_path}/signer.key"\n{extra}')
    path.chmod(0o600)
    return ['-c', str(path)]


def test_default_is_run():
    args = parse([])
    assert args.command is None and not hasattr(args, 'config')


def test_global_options_before_or_after_subcommand():
    assert parse(['-c', 'x.toml', 'run', '--no-card']).config == 'x.toml'
    assert parse(['run', '-c', 'x.toml']).config == 'x.toml'
    assert parse(['-v', 'clients', 'list']).verbose is True
    assert parse(['clients', 'list', '-v']).verbose is True
    assert parse(['-c', 'x.toml', 'service', 'install']).config == 'x.toml'
    assert parse(['url', '-c', 'x.toml']).command == 'url'


def test_subcommands():
    args = parse(['clients', 'approve', PUBKEY])
    assert (args.command, args.action, args.pubkey) == ('clients', 'approve', PUBKEY)
    assert parse(['service', 'uninstall']).action == 'uninstall'
    assert parse(['readers']).command == 'readers'


@pytest.mark.parametrize('argv', [['clients'], ['service'], ['clients', 'approve'],
                                  ['clients', 'approve', 'abc'], ['bogus']])
def test_rejected(argv):
    with pytest.raises(SystemExit):
        parse(argv)


def test_clients_round_trip(tmp_path, capsys):
    c = config(tmp_path)
    assert main(['clients', 'list', *c]) == 0
    assert main(['clients', 'pending', *c]) == 0
    ask(tmp_path, perms='sign_event:1')
    assert main(['clients', 'pending', *c]) == 0
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    assert main(['clients', 'list', *c]) == 0
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[:2] == ['No admitted clients', 'No clients waiting for approval']
    assert out[2].startswith(f'{PUBKEY}  20') and out[2].endswith(
        'via wss://relay.example  requested: sign_event:1')
    assert out[3] == f'Approved {PUBKEY}, requested: sign_event:1'
    assert out[4].startswith(f'{PUBKEY}  20') and out[4].endswith('requested: sign_event:1')
    assert out[5] == f'Revoked {PUBKEY}'
    assert out[6] == 'Secret rotated; the running bunker uses the new one at once.'
    assert out[7] == f'{PUBKEY} was not an admitted client'


def test_approve_refuses_a_client_that_never_asked(tmp_path, capsys):
    c = config(tmp_path)
    assert main(['clients', 'approve', PUBKEY, *c]) == 1
    assert 'is not waiting for approval' in capsys.readouterr().out
    assert main(['clients', 'list', *c]) == 0
    assert capsys.readouterr().out.strip() == 'No admitted clients'


def listed(emitted):
    """The rows a listing printed, and whatever else came with them."""
    records, warnings, (out, err) = emitted()
    return out.splitlines(), (records, warnings, err)


def row_of(record):
    """The row of a record that asked for no permissions."""
    when = ('unknown time' if record.since is None
            else time.strftime('%Y-%m-%d %H:%M', time.localtime(record.since)))
    via = f'  via {record.via}' if record.via else ''
    return f'{record.pubkey}  {when}{via}  requested: nothing listed'


def take_one_out(state, emitted, name, middle):
    """List three records, revoke the first or approve the third of them, and list again."""
    listing, *command = (['list', 'revoke', A] if name == 'clients'
                         else ['pending', 'approve', C])
    state.mkdir(mode=0o700)
    c = config(state)
    three_records(state / name, middle)
    emitted()
    assert main(['clients', listing, *c]) == 0
    before, quiet = listed(emitted)
    assert (state / name).read_bytes() == FIRST + middle + b'\n' + LAST
    assert main(['clients', *command, *c]) == 0
    done = emitted()
    left = (state / name).read_bytes()
    assert main(['clients', listing, *c]) == 0
    after, still_quiet = listed(emitted)
    return before, left, after, (quiet, done, still_quiet)


@utf8_only
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_a_damaged_line_of_clients_is_listed_and_written_back(tmp_path, emitted, case):
    usual, _, _, usual_rest = take_one_out(tmp_path / 'good', emitted, 'clients', GOOD)
    before, left, after, rest = take_one_out(tmp_path / 'damaged', emitted, 'clients', case.raw)
    assert before == [usual[0], row_of(case), usual[2]]
    assert left == case.written.encode() + b'\n' + LAST
    assert after == before[1:]
    assert rest == usual_rest and usual_rest[1][2][0].startswith(f'Revoked {A}\n')


@utf8_only
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_a_damaged_line_of_pending_is_listed_and_written_back(tmp_path, emitted, case):
    usual, _, _, usual_rest = take_one_out(tmp_path / 'good', emitted, 'pending', GOOD)
    before, left, after, rest = take_one_out(tmp_path / 'damaged', emitted, 'pending', case.raw)
    assert before == [usual[0], row_of(case), usual[2]]
    assert left == FIRST + case.written.encode() + b'\n'
    assert after == before[:2]
    logged, _, (out, _) = usual_rest[1]
    assert rest == usual_rest and logged and out == f'Approved {C}, requested: nothing listed\n'


def second_row(state, emitted, name, middle):
    """The second row of a listing whose rest is the same as with the good line."""
    def listing(line):
        three_records(state / name, line)
        emitted()
        assert main(['clients', 'list' if name == 'clients' else 'pending', *config(state)]) == 0
        return listed(emitted)

    (first, _, third), quiet = listing(GOOD)
    rows, rest = listing(middle)
    assert (rows[0], rows[2:], rest) == (first, [third], quiet)
    return rows[1]


either_file = pytest.mark.parametrize('name', ['clients', 'pending'])


@utf8_only
@either_file
@pytest.mark.parametrize('case,row', [
    ('superscript two', f'{B}  unknown time  via {TWO}  requested: nothing listed'),
    ('the bytes 0xff 0xfe', r'\xff\xfe  unknown time  requested: nothing listed')])
def test_the_row_of_a_damaged_line(tmp_path, emitted, name, case, row):
    assert second_row(tmp_path, emitted, name, DAMAGED[case].raw) == row


@either_file
@pytest.mark.parametrize('since', [67768000000000000, 7 * 10 ** 16, 10 ** 18, 2 ** 63])
def test_a_time_that_cannot_be_shown_is_listed_as_unknown(tmp_path, emitted, name, since):
    row = second_row(tmp_path, emitted, name, f'{B} {since} {RELAY}'.encode())
    assert row == f'{B}  unknown time  via {RELAY}  requested: nothing listed'


@either_file
def test_a_time_that_cannot_be_shown_leaves_the_rest_of_its_row(tmp_path, emitted, name):
    row = second_row(tmp_path, emitted, name, f"{B} {'9' * 20} {RELAY} perms=ping".encode())
    assert row == f'{B}  unknown time  via {RELAY}  requested: ping'


@either_file
@pytest.mark.parametrize('since', [0, 10 ** 12, 6 * 10 ** 16])
def test_a_time_that_can_be_shown_is_listed_as_a_date(tmp_path, emitted, name, since):
    date = time.strftime('%Y-%m-%d %H:%M', time.localtime(since))
    row = second_row(tmp_path, emitted, name, f'{B} {since} {RELAY}'.encode())
    assert row == f'{B}  {date}  via {RELAY}  requested: nothing listed'


@pytest.fixture
def time_zone(monkeypatch):
    def use(zone):
        monkeypatch.setenv('TZ', zone)
        time.tzset()
    yield use
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize('zone,since,shown', [
    ('<+01>-1', 67767976233532799, 'unknown time'),
    ('<-01>+1', 67767976233532799, '2147483647-12-31 22:59'),
    ('<+10>-10<+11>,M10.1.0,M4.1.0/3', 67767976233495000, 'unknown time'),
    ('<+01>-1<+02>,M3.5.0,M10.5.0/3', 67767976233529199, '2147483647-12-31 23:59')])
def test_the_last_time_that_can_be_shown_goes_by_the_time_zone(
        tmp_path, emitted, time_zone, zone, since, shown):
    time_zone(zone)
    row = second_row(tmp_path, emitted, 'clients', f'{B} {since} {RELAY}'.encode())
    assert row == f'{B}  {shown}  via {RELAY}  requested: nothing listed'


@pytest.mark.parametrize('stream', ['stdin', 'stdout'])
def test_commands_that_ask_nothing_run_with_stdin_or_stdout_closed(tmp_path, monkeypatch, stream):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n')
    SoftwareSigner.generate().save(tmp_path / 'signer.key')
    monkeypatch.setattr(sys, stream, None)
    assert main(['url', *c]) == 0
    assert main(['clients', 'list', *c]) == 0


def test_revoke_rotates_the_generated_secret(tmp_path, capsys):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n')
    SoftwareSigner.generate().save(tmp_path / 'signer.key')
    assert main(['url', *c]) == 0
    first = capsys.readouterr().out.strip()
    assert first.startswith('bunker://') and '&secret=' in first
    ask(tmp_path)
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == f'Dropped the pending request from {PUBKEY}'
    assert out[-1].startswith('bunker://') and out[-1] != first
    assert (tmp_path / 'secret').read_text().strip() in out[-1]


def test_revoke_warns_when_the_secret_is_fixed(tmp_path, caplog):
    c = config(tmp_path, '[connection]\nsecret = "fixed"\n')
    ask(tmp_path, secret='fixed')
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert 'fixed in the config' in caplog.text


def test_url_needs_a_signer_key(tmp_path, caplog):
    assert main(['url', *config(tmp_path)]) == 1
    assert 'run the bunker once' in caplog.text


def test_url_replaces_a_blank_secret_file(tmp_path, emitted):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n')
    key = SoftwareSigner.generate()
    key.save(tmp_path / 'signer.key')
    (tmp_path / 'secret').write_bytes(b'\n')
    assert main(['url', *c]) == 0
    secret = new_secret_in(tmp_path / 'secret')
    assert secret
    url = f'bunker://{key.pubkey.hex()}?relay=wss://r&secret={secret}\n'
    assert emitted() == ([], [], (url, ''))


def read_all(fd):
    """What has reached a pty that is set not to block."""
    seen = b''
    while True:
        try:
            seen += os.read(fd, 4096)
        except BlockingIOError:
            return seen


def test_url_waits_for_the_lock_file_without_a_notice_at_a_terminal(tmp_path):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n')
    key = SoftwareSigner.generate()
    key.save(tmp_path / 'signer.key')
    terminal, other = os.openpty()
    os.set_blocking(terminal, False)
    child = None
    try:
        with held_elsewhere(tmp_path):
            child = subprocess.Popen(
                [sys.executable, '-m', 'keycard_nostr_bunker', 'url', *c],
                stdin=other, stdout=other, stderr=other, cwd=Path(cli.__file__).parents[1])
            with pytest.raises(subprocess.TimeoutExpired):
                child.wait(1.5)
            assert read_all(terminal) == b'' and secret_files(tmp_path) == (None, None)
        assert child.wait(10) == 0
        secret = new_secret_in(tmp_path / 'secret')
        assert secret
        url = f'bunker://{key.pubkey.hex()}?relay=wss://r&secret={secret}\r\n'
        assert read_all(terminal) == url.encode()
    finally:
        if child is not None:
            child.kill()
            child.wait()
        os.close(terminal)
        os.close(other)


@root_ignores_modes
def test_url_and_reads_of_the_secret_raise_where_the_lock_file_cannot_be_made(tmp_path, capfd):
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    c = config(state, '[relay]\nurls = ["wss://r"]\n')
    SoftwareSigner.generate().save(state / 'signer.key')
    (state / 'secret').write_bytes(b'abc\n')
    listing = sorted(os.listdir(state))
    assert 'admission.lock' not in listing
    state.chmod(0o500)
    try:
        for call in (lambda: Admission(StateDir(state)).secret,
                     lambda: Admission(StateDir(state), secret='s3cret').secret,
                     lambda: main(['url', *c])):
            with pytest.raises(PermissionError):
                Call(call).result()
        assert sorted(os.listdir(state)) == listing
    finally:
        state.chmod(0o700)
    assert capfd.readouterr() == ('', '') and (state / 'secret').read_bytes() == b'abc\n'


def test_explicit_missing_config_is_an_error(tmp_path, caplog):
    assert main(['clients', 'list', '-c', str(tmp_path / 'nope.toml')]) == 1
    assert 'does not exist' in caplog.text


@pytest.mark.parametrize('stdin,stdout', [(True, False), (False, True), (False, False)])
def test_run_with_a_missing_named_config_needs_setup_at_a_terminal(tmp_path, caplog, stdin,
                                                                   stdout):
    path = tmp_path / 'nope.toml'
    terminal = Terminal(Keyboard(tty=stdin), Screen(tty=stdout))
    assert main(['run', '-c', str(path)], terminal=terminal) == 1
    assert 'does not exist' in caplog.text and not path.exists()


def test_bad_config_reported(tmp_path, caplog):
    path = tmp_path / 'config.toml'
    path.write_text('[signing]\npolicy = "nope"\n')
    assert main(['clients', 'list', '-c', str(path)]) == 1
    assert 'signing.policy' in caplog.text


def test_clients_from_the_config(tmp_path, capsys):
    other = 'cd' * 32
    c = config(tmp_path, f'[connection]\nauthorized_clients = ["{other}"]\n')
    ask(tmp_path)
    main(['clients', 'approve', PUBKEY, *c])
    capsys.readouterr()
    assert main(['clients', 'list', *c]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert rows[0] == f'{other}  from the config' and rows[1].startswith(PUBKEY)
    assert main(['clients', 'approve', other, *c]) == 1
    assert 'already admitted by connection.authorized_clients' in capsys.readouterr().out
    assert main(['clients', 'revoke', other, *c]) == 1
    assert 'remove it there and restart the bunker' in capsys.readouterr().out


def record(msg, *args, exc_info=None):
    return logging.LogRecord('keycard_nostr_bunker', logging.INFO, __file__, 1, msg, args, exc_info)


def test_log_lines_escape_control_characters():
    formatter = cli.EscapingFormatter(cli.LOG_FORMAT)
    line = formatter.format(record('NIP-46 %s -> ok', 'ping\x1b[2J\n12:00:00 [INFO] fake'))
    assert '\x1b' not in line and '\n' not in line
    assert line.endswith('NIP-46 ping\\x1b[2J\\n12:00:00 [INFO] fake -> ok')


def test_tracebacks_keep_their_lines_but_not_escapes():
    try:
        raise ValueError('bad\x1b]52;c;x\x07\rfake')
    except ValueError:
        failed = record('failed', exc_info=sys.exc_info())
    text = cli.EscapingFormatter(cli.LOG_FORMAT).format(failed)
    assert text.count('\n') >= 3 and not set('\x1b\x07\r') & set(text)
    assert "ValueError: bad\\x1b]52;c;x\\x07\\rfake" in text


def test_a_long_log_line_is_cut_and_says_so():
    formatter = cli.EscapingFormatter(cli.LOG_FORMAT)
    line = formatter.format(record('NIP-46 %s -> ok', 'x' * 60000))
    assert len(line) == cli.LOG_LINE_LIMIT and line.endswith('xxx [cut]')


def test_a_line_that_escaping_makes_too_long_is_cut():
    formatter = cli.EscapingFormatter(cli.LOG_FORMAT)
    line = formatter.format(record('%s', '\x00' * (cli.LOG_LINE_LIMIT // 2)))
    assert len(line) == cli.LOG_LINE_LIMIT and line.endswith(' [cut]') and '\x00' not in line


def test_a_line_at_the_limit_is_kept_whole():
    formatter = cli.EscapingFormatter('%(message)s')
    text = 'x' * cli.LOG_LINE_LIMIT
    assert formatter.format(record('%s', text)) == text


def raised(message):
    try:
        raise ValueError(message)
    except ValueError:
        return record('failed', exc_info=sys.exc_info())


def test_each_traceback_line_is_cut_and_none_is_lost():
    formatter = cli.EscapingFormatter(cli.LOG_FORMAT)
    lines = formatter.format(raised('y' * 60000)).split('\n')
    assert max(map(len, lines)) <= cli.LOG_LINE_LIMIT
    assert len(lines) == len(formatter.format(raised('y')).split('\n'))
    assert lines[-1].startswith('ValueError: yyy') and lines[-1].endswith(' [cut]')


def test_each_stack_line_is_cut():
    stacked = record('failed')
    stacked.stack_info = 'Stack (most recent call last):\n' + 'w' * 60000
    lines = cli.EscapingFormatter(cli.LOG_FORMAT).format(stacked).split('\n')
    assert len(lines) == 3 and lines[1] == 'Stack (most recent call last):'
    assert len(lines[2]) == cli.LOG_LINE_LIMIT and lines[2].endswith('www [cut]')


@pytest.fixture
def no_config(tmp_path, monkeypatch):
    """The default config location, empty: a first run."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'home' / '.config'))
    started = []
    monkeypatch.setattr(cli, 'run_bunker',
                        lambda cfg, path, no_card, terminal: started.append(cfg) or 0)
    return tmp_path / 'home' / '.config' / 'keycard-nostr-bunker' / 'config.toml', started


@pytest.mark.parametrize('stdin,stdout', [(False, False), (True, False), (False, True)])
def test_first_run_without_a_terminal_writes_the_template(no_config, caplog, stdin, stdout):
    path, started = no_config
    assert main([], terminal=Terminal(Keyboard(tty=stdin), Screen(tty=stdout))) == 0
    assert 'wrote the default one' in caplog.text and path.exists()
    assert started[0].relay.urls == ['wss://nos.lol', 'wss://relay.primal.net']


def test_first_run_in_a_terminal_asks(no_config, monkeypatch):
    path, started = no_config
    monkeypatch.setattr(cli, 'setup', lambda p: p.parent.mkdir(parents=True) or
                        p.write_text('[connection]\napprove_clients = true\n'))
    assert main(['run'], terminal=Terminal(Keyboard(), Screen())) == 0
    assert started[0].connection.approve_clients


def test_cancelled_first_run_does_not_start(no_config, monkeypatch):
    path, started = no_config

    def cancel(p):
        raise SetupCancelled()

    monkeypatch.setattr(cli, 'setup', cancel)
    assert main(['run'], terminal=Terminal(Keyboard(), Screen())) == 1
    assert started == [] and not path.exists()


@pytest.mark.parametrize('dir_mode', [0o770, 0o707, 0o1777], ids=oct)
@pytest.mark.parametrize('tty', [False, True])
def test_a_first_run_writes_nothing_where_others_can_write(no_config, monkeypatch, caplog,
                                                           dir_mode, tty):
    path, started = no_config
    monkeypatch.setattr(cli, 'setup', lambda p: pytest.fail('asked'))
    path.parent.mkdir(parents=True)
    path.parent.chmod(dir_mode)
    assert main([], terminal=Terminal(Keyboard(tty=tty), Screen(tty=tty))) == 1
    assert caplog.messages == [f'{path}: {writable(path.parent)}']
    assert started == [] and list(path.parent.iterdir()) == []


@pytest.mark.parametrize('tty', [False, True])
def test_a_first_run_writes_nothing_into_an_xdg_directory_others_can_write_to(
        tmp_path, monkeypatch, caplog, tty):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    monkeypatch.setattr(cli, 'setup', lambda p: pytest.fail('asked'))
    shared = tmp_path / 'xdg' / 'keycard-nostr-bunker'
    shared.mkdir(parents=True)
    shared.chmod(0o770)
    assert main([], terminal=Terminal(Keyboard(tty=tty), Screen(tty=tty))) == 1
    assert caplog.messages == [f'{shared / "config.toml"}: {writable(shared)}']
    assert list(shared.iterdir()) == [] and not (tmp_path / 'home').exists()


def test_other_commands_need_a_config(no_config, caplog):
    path, started = no_config
    assert main(['url']) == 1
    assert 'run `keycard-nostr-bunker init`' in caplog.text and not path.exists()


@pytest.mark.parametrize('stdin,stdout', [(True, False), (False, True)])
def test_init_needs_a_terminal(no_config, caplog, stdin, stdout):
    assert main(['init'], terminal=Terminal(Keyboard(tty=stdin), Screen(tty=stdout))) == 1
    assert 'needs a terminal' in caplog.text


@pytest.fixture
def installs(monkeypatch, tmp_path):
    """Stands in for service.install; the unit directory and systemctl are blocked as well."""
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setattr(cli.service, '_systemctl', lambda *a: pytest.fail('reached systemctl'))
    calls = []
    monkeypatch.setattr(cli.service, 'install', lambda path: calls.append(path) or path)
    return calls


def test_service_install_without_a_pin_anywhere_is_refused(tmp_path, installs, caplog):
    c = config(tmp_path)
    assert main(['service', 'install', *c]) == 1
    stored = (tmp_path / 'config.toml').resolve().with_name('pin')
    assert caplog.messages[-1] == (
        f'A service has no terminal to ask for the PIN. Either write the PIN to {stored} '
        f'(mode 0600), or set keycard.pin in {c[1]} and chmod 600 that file')
    assert installs == []


def test_service_install_names_the_config_as_given(tmp_path, installs, caplog):
    config(tmp_path)
    link = tmp_path / 'elsewhere' / 'config.toml'
    link.parent.mkdir()
    link.symlink_to(tmp_path / 'config.toml')
    assert main(['service', 'install', '-c', str(link)]) == 1
    assert caplog.messages[-1].endswith(f'or set keycard.pin in {link} and chmod 600 that file')
    assert installs == []


def test_service_install_with_a_stored_pin_others_read_is_refused(tmp_path, installs, caplog):
    c = config(tmp_path, '[keycard]\npin = "123456"\n')
    stored = (tmp_path / 'config.toml').resolve().with_name('pin')
    stored.write_text('123456\n')
    stored.chmod(0o640)
    assert main(['service', 'install', *c]) == 1
    assert caplog.messages[-1] == f'{stored} is readable by other users; run: chmod 600 {stored}'
    assert installs == []


@pytest.mark.parametrize('argv', [['run'], ['url'], ['clients', 'list'], ['clients', 'pending'],
                                  ['clients', 'approve', PUBKEY], ['clients', 'revoke', PUBKEY],
                                  ['service', 'install']])
def test_commands_refuse_a_config_in_a_directory_others_can_write_to(tmp_path, monkeypatch,
                                                                     caplog, installs, argv):
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    mine, shared = tmp_path / 'mine', tmp_path / 'shared'
    mine.mkdir(mode=0o700)
    shared.mkdir()
    path = shared / 'config.toml'
    path.write_text(f'[signer]\nkey_file = "{mine}/signer.key"\n[relay]\nurls = ["wss://r"]\n'
                    '[keycard]\npin = "123456"\n')
    path.chmod(0o600)
    shared.chmod(0o770)
    assert main([*argv, '-c', str(path)]) == 1
    assert caplog.records[-1].levelname == 'ERROR'
    assert caplog.messages[-1] == f'{path}: {writable(shared)}'
    assert installs == [] and list(mine.iterdir()) == []


def test_run_refuses_a_config_in_a_working_directory_others_can_write_to(tmp_path, monkeypatch,
                                                                         caplog):
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    shared = tmp_path / 'shared'
    shared.mkdir()
    (shared / 'config.toml').write_text('[relay]\nurls = ["wss://r"]\n')
    (shared / 'config.toml').chmod(0o600)
    shared.chmod(0o1777)
    monkeypatch.chdir(shared)
    assert main(['run']) == 1
    assert caplog.messages[-1] == f'config.toml: {writable(Path.cwd())}'


@pytest.mark.parametrize('text', ['not-toml', 'valid'])
@pytest.mark.parametrize('dir_mode,file_mode', [(0o770, 0o600), (0o707, 0o600), (0o1777, 0o600),
                                                (0o700, 0o620), (0o700, 0o602)],
                         ids=['dir-0770', 'dir-0707', 'dir-1777', 'file-0620', 'file-0602'])
def test_run_refuses_a_config_others_can_write_to_unread(tmp_path, monkeypatch, caplog,
                                                         dir_mode, file_mode, text):
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    mine, shared = tmp_path / 'mine', tmp_path / 'shared'
    mine.mkdir(mode=0o700)
    shared.mkdir()
    path = shared / 'config.toml'
    valid = f'[signer]\nkey_file = "{mine}/signer.key"\n'
    path.write_text(NOT_TOML if text == 'not-toml' else valid)
    path.chmod(file_mode)
    shared.chmod(dir_mode)
    assert main(['run', '-c', str(path)]) == 1
    error = writable(shared) if dir_mode & 0o022 else writable_file(path.resolve())
    assert caplog.messages[-1] == f'{path}: {error}'


def test_run_refuses_a_linked_config_where_others_can_write_on_the_way(tmp_path, monkeypatch,
                                                                       caplog):
    started = []
    monkeypatch.setattr(cli, 'run_bunker', lambda cfg, *a: started.append(cfg) or 0)
    mine, also_mine, shared = (tmp_path / name for name in ('mine', 'also_mine', 'shared'))
    for directory in (mine, also_mine, shared):
        directory.mkdir(mode=0o700)
        (directory / 'config.toml').write_text(f'[signer]\nkey_file = "{mine}/signer.key"\n')
        (directory / 'config.toml').chmod(0o600)
    (mine / 'to_shared.toml').symlink_to(shared / 'config.toml')
    (mine / 'to_mine.toml').symlink_to(also_mine / 'config.toml')
    (shared / 'to_mine.toml').symlink_to(also_mine / 'config.toml')
    (mine / 'through_shared.toml').symlink_to(shared / 'to_mine.toml')
    shared.chmod(0o770)
    for link in (mine / 'to_shared.toml', shared / 'to_mine.toml'):
        assert main(['run', '-c', str(link)]) == 1
        assert caplog.messages[-1] == f'{link}: {writable(shared)}'
    link = mine / 'through_shared.toml'
    assert main(['run', '-c', str(link)]) == 1
    assert caplog.messages[-1] == f'{link}: {writable_link(shared)}'
    assert started == []
    assert main(['run', '-c', str(mine / 'to_mine.toml')]) == 0 and len(started) == 1


@pytest.mark.parametrize('dir_mode,file_mode', [(0o770, None), (0o770, 0o600), (0o700, 0o666)],
                         ids=['dir-0770', 'dir-0770-existing', 'file-0666'])
def test_init_refuses_a_config_others_can_change(tmp_path, caplog, dir_mode, file_mode):
    shared = tmp_path / 'shared'
    shared.mkdir()
    path = shared / 'config.toml'
    if file_mode:
        path.write_text('[relay]\nurls = ["wss://planted"]\n')
        path.chmod(file_mode)
    shared.chmod(dir_mode)
    assert main(['init', '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    error = writable(shared) if dir_mode & 0o022 else writable_file(path.resolve())
    assert caplog.messages[-1] == f'{path}: {error}'
    assert sorted(shared.iterdir()) == ([path] if file_mode else [])


def answered(monkeypatch, *replies, pins=()):
    """init and a first run in a terminal get these answers."""
    real = cli.setup
    monkeypatch.setattr(cli, 'setup',
                        lambda p: real(p, answers(*replies), answers(*pins), [].append))


@pytest.mark.parametrize('argv', [['run'], ['url'], ['clients', 'list'], ['clients', 'pending'],
                                  ['clients', 'approve', PUBKEY], ['clients', 'revoke', PUBKEY],
                                  ['service', 'install'], ['init']])
def test_commands_report_a_config_that_is_a_directory(tmp_path, monkeypatch, caplog, installs,
                                                      argv):
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    path = tmp_path / 'config.toml'
    path.mkdir(mode=0o700)
    assert main([*argv, '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: Is a directory')]
    assert installs == [] and list(path.iterdir()) == []


def test_run_reports_a_config_in_the_working_directory_that_is_a_directory(
        tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'config.toml').mkdir(mode=0o700)
    assert main(['run']) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', 'config.toml: Is a directory')]


@root_ignores_modes
@pytest.mark.parametrize('command', ['run', 'init'])
def test_a_config_that_cannot_be_read_is_reported(tmp_path, monkeypatch, caplog, command):
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    path = tmp_path / 'config.toml'
    path.write_text('[relay]\nurls = ["wss://r"]\n')
    path.chmod(0o200)
    assert main([command, '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: Permission denied')]


@pytest.mark.parametrize('where', [pytest.param('0500', marks=root_ignores_modes), 'below-a-file'])
@pytest.mark.parametrize('command', ['init', 'run'])
def test_init_and_a_first_run_report_a_config_they_cannot_write(tmp_path, monkeypatch, caplog,
                                                                where, command):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    answered(monkeypatch, '', '', '', '', '')
    if where == '0500':
        locked = tmp_path / 'locked'
        locked.mkdir(mode=0o500)
        path = locked / 'config.toml'
        reason = f'{locked / "config.toml.new.tmp"}: Permission denied'
    else:
        (tmp_path / 'file').write_text('')
        path = tmp_path / 'file' / 'sub' / 'config.toml'
        reason = f'{tmp_path / "file"}: File exists'
    before = sorted(tmp_path.rglob('*'))
    assert main([command, '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: {reason}')]
    assert sorted(tmp_path.rglob('*')) == before
    assert all(f.read_text() == '' for f in before if f.is_file())


@root_ignores_modes
def test_a_first_run_without_a_terminal_reports_a_config_directory_it_cannot_write(
        tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    locked = tmp_path / 'xdg' / 'keycard-nostr-bunker'
    locked.mkdir(parents=True)
    locked.chmod(0o500)
    assert main([], terminal=Terminal(Keyboard(tty=False), Screen(tty=False))) == 1
    path = locked / 'config.toml'
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: {path}.tmp: Permission denied')]
    assert list(locked.iterdir()) == []


@root_ignores_modes
def test_a_first_run_without_a_terminal_reports_a_config_directory_it_cannot_make(
        tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    (tmp_path / 'xdg').mkdir(mode=0o500)
    assert main([], terminal=Terminal(Keyboard(tty=False), Screen(tty=False))) == 1
    path = tmp_path / 'xdg' / 'keycard-nostr-bunker' / 'config.toml'
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: {path.parent}: Permission denied')]
    assert list((tmp_path / 'xdg').iterdir()) == []


@pytest.mark.parametrize('command', ['init', 'run'])
def test_a_full_disk_is_reported_as_the_config(tmp_path, monkeypatch, caplog, command):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    answered(monkeypatch, '', '', '', '', '')

    def full(path, text):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(configure, 'write_private', full)
    path = tmp_path / 'config.toml'
    assert main([command, '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: No space left on device')]


def test_init_names_a_stored_pin_that_is_a_directory(tmp_path, monkeypatch, caplog):
    answered(monkeypatch, '', '', '', '', 'n', pins=('123456', '123456'))
    path = tmp_path / 'config.toml'
    (tmp_path / 'pin').mkdir()
    assert main(['init', '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: {tmp_path / "pin"}: Is a directory')]


def test_a_backup_that_fails_keeps_the_old_config(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(configure.time, 'strftime', lambda fmt, *a: 'T')
    answered(monkeypatch, '', '', '', '', '')
    path = tmp_path / 'config.toml'
    old = '[relay]\nurls = ["wss://old.example"]\n'
    path.write_text(old)
    path.chmod(0o600)
    (tmp_path / 'config.toml.T.bak.tmp').mkdir()
    assert main(['init', '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: {tmp_path / "config.toml.T.bak.tmp"}: Is a directory')]
    assert path.read_text() == old


def test_init_reports_a_pin_it_cannot_store(tmp_path, monkeypatch, caplog):
    answered(monkeypatch, '', '', '', '', 'y', pins=('123456', '123456'))
    path = tmp_path / 'config.toml'
    (tmp_path / 'pin.tmp').mkdir()
    assert main(['init', '-c', str(path)], terminal=Terminal(Keyboard(), Screen())) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'{path}: {tmp_path / "pin.tmp"}: Is a directory')]
    assert not (tmp_path / 'pin').exists()


def test_a_state_directory_that_cannot_be_made_is_not_reported_as_the_config(tmp_path, caplog):
    (tmp_path / 'file').write_text('')
    path = tmp_path / 'config.toml'
    path.write_text(f'[signer]\nkey_file = "{tmp_path}/file/state/signer.key"\n'
                    '[relay]\nurls = ["ws://127.0.0.1:9"]\n')
    path.chmod(0o600)
    with pytest.raises(FileExistsError):
        main(['run', '--no-card', '-c', str(path)])
    assert not any(r.levelname == 'ERROR' and str(path) in r.getMessage()
                   for r in caplog.records)


@pytest.mark.parametrize('command', ['init', 'run'])
def test_an_error_from_the_terminal_keeps_its_traceback(tmp_path, monkeypatch, command):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))

    def broken(question):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    real = cli.setup
    monkeypatch.setattr(cli, 'setup', lambda p: real(p, broken, broken, [].append))
    with pytest.raises(OSError):
        main([command, '-c', str(tmp_path / 'config.toml')],
             terminal=Terminal(Keyboard(), Screen()))


def test_a_missing_template_is_not_reported_as_the_config(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: pytest.fail('started'))
    monkeypatch.setattr(configure, 'TEMPLATE', 'missing.toml')
    with pytest.raises(FileNotFoundError):
        main([], terminal=Terminal(Keyboard(tty=False), Screen(tty=False)))
    assert not any(r.levelname == 'ERROR' for r in caplog.records)


def test_an_empty_xdg_config_home_means_the_home_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', '')
    monkeypatch.setattr(cli, 'run_bunker', lambda *a: 0)
    assert main([], terminal=Terminal(Keyboard(tty=False), Screen(tty=False))) == 0
    assert (tmp_path / 'home' / '.config' / 'keycard-nostr-bunker' / 'config.toml').is_file()
    assert list(tmp_path.glob('keycard-nostr-bunker')) == []


def test_an_unexpected_error_reading_the_config_keeps_its_traceback(tmp_path, monkeypatch):
    def broken(path):
        raise RuntimeError('broken')

    monkeypatch.setattr(cli, 'load_config', broken)
    with pytest.raises(RuntimeError):
        main(config(tmp_path))


@pytest.mark.parametrize('command', [['run'], ['clients', 'list']])
def test_the_config_help_names_the_xdg_and_the_home_path(command, capsys, monkeypatch):
    # argparse wraps at COLUMNS and breaks lines at the hyphens in the path.
    monkeypatch.setenv('COLUMNS', '1000')
    with pytest.raises(SystemExit):
        main([*command, '--help'])
    text = ' '.join(capsys.readouterr().out.split())
    assert ('else $XDG_CONFIG_HOME/keycard-nostr-bunker/config.toml, or '
            '~/.config/keycard-nostr-bunker/config.toml when XDG_CONFIG_HOME is unset or empty'
            in text)


def test_service_install_with_a_pin_in_the_config(tmp_path, installs):
    c = config(tmp_path, '[keycard]\npin = "123456"\n')
    assert main(['service', 'install', *c]) == 0
    assert installs == [tmp_path / 'config.toml']


def test_service_install_with_a_private_stored_pin(tmp_path, installs):
    c = config(tmp_path)
    (tmp_path / 'pin').write_text('123456\n')
    (tmp_path / 'pin').chmod(0o600)
    assert main(['service', 'install', *c]) == 0
    assert installs == [tmp_path / 'config.toml']


def test_service_install_reports_a_path_the_unit_cannot_hold(tmp_path, installs, monkeypatch,
                                                             caplog):
    monkeypatch.setattr(cli.service, 'install', real_install)
    monkeypatch.setattr(cli.service, 'executable', lambda: Path('/opt/bin/keycard-nostr-bunker'))
    path = tmp_path / 'a\nb' / 'config.toml'
    path.parent.mkdir()
    path.write_text(f'[signer]\nkey_file = "{tmp_path}/signer.key"\n[keycard]\npin = "123456"\n')
    path.chmod(0o600)
    assert main(['service', 'install', '-c', str(path)]) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ('ERROR', f'Service install failed: the config path {str(path)!r} holds a line break, '
                  'which a systemd unit cannot hold')]
    assert not (tmp_path / 'xdg').exists()


@pytest.mark.parametrize('error', [
    FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), 'systemctl'),
    subprocess.CalledProcessError(1, ['systemctl', '--user', 'daemon-reload'])])
def test_service_install_reports_a_systemctl_that_is_missing_or_fails(tmp_path, installs,
                                                                      monkeypatch, caplog, error):
    def failing(path):
        raise error

    monkeypatch.setattr(cli.service, 'install', failing)
    assert main(['service', 'install', *config(tmp_path, '[keycard]\npin = "123456"\n')]) == 1
    assert [(r.levelname, r.getMessage(), r.exc_info) for r in caplog.records] == [
        ('ERROR', f'Service install failed: {error}', None)]


def test_an_unexpected_value_error_from_service_install_keeps_its_traceback(tmp_path, installs,
                                                                            monkeypatch):
    def broken(path):
        raise ValueError('broken')

    monkeypatch.setattr(cli.service, 'install', broken)
    with pytest.raises(ValueError, match='broken'):
        main(['service', 'install', *config(tmp_path, '[keycard]\npin = "123456"\n')])


def test_a_start_without_a_pin_source_stops_before_the_relays(tmp_path, monkeypatch, caplog):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n')
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)

    def unreachable(*args, **kwargs):
        pytest.fail('went past the PIN without one')

    monkeypatch.setattr(cli, 'CardSession', unreachable)
    monkeypatch.setattr(cli, 'run', unreachable)
    assert main(['run', *c], terminal=headless(hidden=unreachable)) == 1
    assert caplog.messages[-1] == ('Keycard: no PIN: set keycard.pin, KEYCARD_NOSTR_BUNKER_PIN, '
                                   'or a systemd credential named pin')


def test_a_start_with_a_pin_of_five_digits_stops_before_the_relays(tmp_path, monkeypatch,
                                                                   caplog, capsys):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n[keycard]\npin = "12345"\n')
    transport = SoftwareSigner.generate()
    transport.save(tmp_path / 'signer.key')
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)

    def unreachable(*args, **kwargs):
        pytest.fail('went past a PIN that is not six digits')

    monkeypatch.setattr(cli, 'CardSession', unreachable)
    monkeypatch.setattr(cli, 'run', unreachable)
    assert main(['run', *c], terminal=headless(hidden=unreachable)) == 1
    assert caplog.messages[-1] == ('Keycard: the PIN in keycard.pin is not six digits, 0 to 9; '
                                   'nothing was sent to the card')
    out = capsys.readouterr()
    shown = caplog.text + out.out + out.err
    # Paths and the random bunker key are not the PIN, whatever digits they hold.
    for other in (str(tmp_path.resolve()), str(tmp_path), transport.pubkey.hex()):
        shown = shown.replace(other, '')
    assert '12345' not in shown


def fake_session(monkeypatch, refused=None, present=True, held=False):
    """Put a card session in open_card's place; the result records what it was asked."""
    seen = SimpleNamespace(pins=[], calls=[], session=None, user=object())

    class Session:
        def __init__(self, cfg, pin):
            seen.pins.append(pin)
            seen.session = self
            self.refused, self.present, self.held_elsewhere = refused, present, held

        def add_identity(self, key_path, pubkey_file, name):
            seen.calls.append(('add_identity', key_path, pubkey_file, name))
            return seen.user

        def start(self):
            seen.calls.append(('start',))

    monkeypatch.setattr(cli, 'CardSession', Session)
    return seen


def test_open_card_takes_the_pin_from_the_config(tmp_path, monkeypatch):
    c = config(tmp_path, '[keycard]\npin = "123456"\n')
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)
    seen = fake_session(monkeypatch)
    path = cli.Path(c[1])
    cfg = cli.load_config(path)
    asked = Terminal(Keyboard(), Screen(), hidden=lambda text: pytest.fail('asked for the PIN'))
    cli.open_card(cfg, path, [Identity(cfg)], asked)
    tried = []
    seen.pins[0].unlock(b'\x01' * 32, 3, lambda pin: tried.append(pin) or True)
    assert tried == ['123456']


def test_open_card_asks_at_the_terminal_when_no_source_has_the_pin(tmp_path, monkeypatch):
    c = config(tmp_path)
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)
    seen = fake_session(monkeypatch)
    path = cli.Path(c[1])
    cfg = cli.load_config(path)
    typed = Terminal(Keyboard(), Screen(tty=False), hidden=lambda text: '654321')
    cli.open_card(cfg, path, [Identity(cfg)], typed)
    tried = []
    seen.pins[0].unlock(b'\x01' * 32, 3, lambda pin: tried.append(pin) or True)
    assert tried == ['654321']


def test_open_card_serves_the_configured_key_path_from_user_pubkey(tmp_path, monkeypatch):
    path = "m/44'/1237'/0'/0/0"
    c = config(tmp_path, f'[keycard]\npin = "123456"\nkey_path = "{path}"\n')
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)
    seen = fake_session(monkeypatch)
    cfg = cli.load_config(cli.Path(c[1]))
    session, users = cli.open_card(cfg, cli.Path(c[1]), [Identity(cfg)], headless())
    assert seen.calls == [('add_identity', path, tmp_path / 'user.pubkey', ''), ('start',)]
    assert session is seen.session and users == [seen.user]


@pytest.mark.parametrize('refused,present,held,logged', [
    ('wrong PIN', False, False, 'Keycard: refused: wrong PIN'),
    (None, False, False, 'Keycard: not present, waiting for it'),
    (None, False, True, None),
    (None, True, False, None),
], ids=['refused', 'not-present', 'held-elsewhere', 'present'])
def test_open_card_says_why_the_card_is_not_ready(tmp_path, monkeypatch, caplog,
                                                  refused, present, held, logged):
    c = config(tmp_path, '[keycard]\npin = "123456"\n')
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)
    fake_session(monkeypatch, refused, present, held)
    path = cli.Path(c[1])
    cfg = cli.load_config(path)
    cli.open_card(cfg, path, [Identity(cfg)], headless())
    assert [m for m in caplog.messages if m.startswith('Keycard:')] == ([logged] if logged else [])


AGENT = '[[identity]]\nname = "agent"\naccount = 1\n'
OTHER = 'cd' * 32

AGENT_COMMANDS = [['url', '--identity', 'agent'], ['clients', 'list'], ['clients', 'pending'],
                  ['clients', 'approve', PUBKEY], ['clients', 'revoke', PUBKEY],
                  ['clients', 'list', '--identity', 'agent']]


@pytest.mark.parametrize('dir_mode', [0o770, 0o707, 0o1777], ids=oct)
@pytest.mark.parametrize('where,argv', [
    *(('', argv) for argv in [['url'], *AGENT_COMMANDS]),
    *(('identities', argv) for argv in AGENT_COMMANDS),
    *(('identities/agent', argv) for argv in AGENT_COMMANDS),
])
def test_url_and_clients_refuse_a_state_directory_others_can_write_to(tmp_path, caplog, dir_mode,
                                                                      where, argv):
    state = tmp_path / 'state'
    before = unreadable_state(state)
    path = tmp_path / 'config.toml'
    path.write_text(f'[signer]\nkey_file = "{state}/signer.key"\n'
                    f'[relay]\nurls = ["wss://r"]\n{AGENT}')
    path.chmod(0o600)
    (state / where).chmod(dir_mode)
    assert main([*argv, '-c', str(path)]) == 1
    assert caplog.messages[-1] == refusal(state / where)
    assert files(state) == before


@pytest.mark.parametrize('where', ['identities', 'identities/agent'])
def test_url_and_clients_of_the_default_identity_ignore_the_directories_of_others(tmp_path,
                                                                                  capsys, where):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n' + AGENT)
    SoftwareSigner.generate().save(tmp_path / 'signer.key')
    (tmp_path / where).mkdir(parents=True)
    (tmp_path / where).chmod(0o770)
    assert main(['url', *c]) == 0
    assert capsys.readouterr().out.startswith('bunker://')
    assert main(['clients', 'list', '--identity', 'default', *c]) == 0
    assert capsys.readouterr().out == 'No admitted clients\n'


def test_identity_is_an_option_of_url_and_the_clients_commands():
    assert parse(['url', '--identity', 'agent']).identity == 'agent'
    assert parse(['clients', 'list', '--identity', 'agent']).identity == 'agent'
    assert parse(['clients', 'pending', '--identity', 'agent']).identity == 'agent'
    assert parse(['clients', 'approve', PUBKEY, '--identity', 'agent']).identity == 'agent'
    assert parse(['clients', 'revoke', PUBKEY, '--identity', 'agent']).identity == 'agent'
    assert not hasattr(parse(['url']), 'identity')
    with pytest.raises(SystemExit):
        parse(['run', '--identity', 'agent'])


def test_url_prints_the_url_of_the_identity_asked_for(tmp_path, capsys, caplog):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n' + AGENT)
    default, agent = SoftwareSigner.generate(), SoftwareSigner.generate()
    default.save(tmp_path / 'signer.key')
    agent.save(tmp_path / 'identities' / 'agent' / 'signer.key')
    for argv, key, secret in ((['url'], default, tmp_path / 'secret'),
                              (['url', '--identity', 'default'], default, tmp_path / 'secret'),
                              (['url', '--identity', 'agent'], agent,
                               tmp_path / 'identities' / 'agent' / 'secret')):
        assert main([*argv, *c]) == 0
        url = capsys.readouterr().out.strip()
        assert url == (f'bunker://{key.pubkey.hex()}?relay=wss://r'
                       f'&secret={secret.read_text().strip()}')
    assert (tmp_path / 'secret').read_text() != (tmp_path / 'identities/agent/secret').read_text()
    assert main(['url', '--identity', 'bot', *c]) == 1
    assert caplog.messages[-1] == 'no identity named bot; the config has default, agent'


def test_url_of_an_identity_that_never_ran(tmp_path, caplog):
    c = config(tmp_path, AGENT)
    SoftwareSigner.generate().save(tmp_path / 'signer.key')
    assert main(['url', '--identity', 'agent', *c]) == 1
    assert caplog.messages[-1] == (f'{tmp_path}/identities/agent/signer.key does not exist yet; '
                                   'run the bunker once first')
    assert not (tmp_path / 'identities').exists()


def test_with_several_identities_each_client_row_names_its_identity(tmp_path, capsys):
    c = config(tmp_path, f'[connection]\nauthorized_clients = ["{OTHER}"]\n' + AGENT)
    ask(tmp_path, identity='agent')
    assert main(['clients', 'pending', *c]) == 0
    [row] = capsys.readouterr().out.splitlines()
    assert row.startswith(f'agent    {PUBKEY}  20')
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    assert capsys.readouterr().out == f'[agent] Approved {PUBKEY}, requested: nothing listed\n'
    assert main(['clients', 'list', *c]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert rows[0] == f'default  {OTHER}  from the config'
    assert rows[1].startswith(f'agent    {PUBKEY}  20')
    assert main(['clients', 'list', '--identity', 'agent', *c]) == 0
    assert capsys.readouterr().out.splitlines() == rows[1:]
    assert main(['clients', 'pending', *c]) == 0
    assert capsys.readouterr().out == 'No clients waiting for approval\n'


def test_revoke_finds_the_identity_of_the_client(tmp_path, capsys):
    c = config(tmp_path, '[relay]\nurls = ["wss://r"]\n' + AGENT)
    key = SoftwareSigner.generate()
    key.save(tmp_path / 'identities' / 'agent' / 'signer.key')
    ask(tmp_path, identity='agent')
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    capsys.readouterr()
    secret = tmp_path / 'identities' / 'agent' / 'secret'
    old = secret.read_text()
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f'[agent] Revoked {PUBKEY}',
        '[agent] Secret rotated; the running bunker uses the new one at once.',
        f'bunker://{key.pubkey.hex()}?relay=wss://r&secret={secret.read_text().strip()}']
    assert secret.read_text() != old
    assert not (tmp_path / 'secret').exists()


def test_each_revoke_line_names_the_identity(tmp_path, capsys):
    c = config(tmp_path, f'[connection]\nauthorized_clients = ["{OTHER}"]\n' + AGENT)
    ask(tmp_path, identity='agent')
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert capsys.readouterr().out.splitlines()[0] == (
        f'[agent] Dropped the pending request from {PUBKEY}')
    assert main(['clients', 'revoke', OTHER, *c]) == 1
    assert capsys.readouterr().out.startswith(
        f'[default] {OTHER} is in connection.authorized_clients')


def test_the_clients_commands_make_the_identity_directories_private(tmp_path):
    c = config(tmp_path, AGENT)
    old = os.umask(0o022)
    try:
        assert main(['clients', 'revoke', PUBKEY, '--identity', 'agent', *c]) == 0
    finally:
        os.umask(old)
    agent = tmp_path / 'identities' / 'agent'
    assert stat.S_IMODE(agent.parent.stat().st_mode) == stat.S_IMODE(agent.stat().st_mode) == 0o700


def test_a_client_of_two_identities_needs_the_choice(tmp_path, capsys):
    c = config(tmp_path, AGENT)
    ask(tmp_path)
    ask(tmp_path, identity='agent')
    for action in ('approve', 'revoke'):
        assert main(['clients', action, PUBKEY, *c]) == 1
        assert capsys.readouterr().out == (f'{PUBKEY} is a client of identities default, agent; '
                                           'choose one with --identity\n')
    assert main(['clients', 'approve', PUBKEY, '--identity', 'agent', *c]) == 0
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    assert capsys.readouterr().out.splitlines()[-1].startswith(f'[default] Approved {PUBKEY}')
    assert main(['clients', 'revoke', PUBKEY, '--identity', 'default', *c]) == 0
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert capsys.readouterr().out.splitlines()[-2] == f'[agent] Revoked {PUBKEY}'


def test_revoke_names_the_fixed_secret_of_the_identity(tmp_path, caplog):
    c = config(tmp_path, AGENT + 'secret = "mine"\n')
    ask(tmp_path, secret='mine', identity='agent')
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert caplog.messages[-1] == ('[agent] identity.secret is fixed in the config; change it '
                                   'there, or the revoked client can connect again')
    assert not (tmp_path / 'identities' / 'agent' / 'secret').exists()


def test_a_client_of_no_identity_gets_the_default_identity_s_answer(tmp_path, capsys):
    c = config(tmp_path, AGENT)
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert main(['clients', 'approve', PUBKEY, *c]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0] == f'[default] {PUBKEY} was not an admitted client'
    assert out[1].startswith(f'[default] {PUBKEY} is not waiting for approval')


def test_clients_of_an_unknown_identity(tmp_path, caplog):
    c = config(tmp_path, AGENT)
    assert main(['clients', 'list', '--identity', 'bot', *c]) == 1
    assert caplog.messages[-1] == 'no identity named bot; the config has default, agent'


def test_open_card_serves_every_identity_from_one_session(tmp_path, monkeypatch):
    c = config(tmp_path, '[keycard]\npin = "123456"\n' + AGENT)
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)
    seen = fake_session(monkeypatch)
    cfg = cli.load_config(cli.Path(c[1]))
    session, users = cli.open_card(cfg, cli.Path(c[1]), identities(cfg), headless())
    assert seen.calls == [
        ('add_identity', "m/43'/60'/1581'/0'/0", tmp_path / 'user.pubkey', 'default'),
        ('add_identity', "m/44'/1237'/1'/0/0", tmp_path / 'identities/agent/user.pubkey', 'agent'),
        ('start',)]
    assert len(seen.pins) == 1 and users == [seen.user, seen.user]
    with pytest.raises(cli.CardError, match='wrong PIN'):
        seen.pins[0].unlock(b'\x01' * 32, 3, lambda pin: False)
    assert (tmp_path / 'pin.rejected').exists()
    assert not (tmp_path / 'identities' / 'agent' / 'pin.rejected').exists()


@pytest.mark.parametrize('extra,tag', [('', ''), (AGENT, '[default] ')])
def test_revoke_names_connection_secret_for_the_default_identity(tmp_path, caplog, extra, tag):
    c = config(tmp_path, '[connection]\nsecret = "fixed"\n' + extra)
    ask(tmp_path, secret='fixed')
    assert main(['clients', 'approve', PUBKEY, *c]) == 0
    assert main(['clients', 'revoke', PUBKEY, *c]) == 0
    assert caplog.messages[-1] == (f'{tag}connection.secret is fixed in the config; change it '
                                   'there, or the revoked client can connect again')


# a revoke that ends partway

ROTATED = 'Secret rotated; the running bunker uses the new one at once.'
IN_CONFIG = 'is in connection.authorized_clients; remove it there and restart the bunker'


def revoking(tmp_path, extra=''):
    """A state directory with a signer key: the directory, the key and the config option."""
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    key = SoftwareSigner.generate()
    key.save(state / 'signer.key')
    return state, key, config(state, '[relay]\nurls = ["wss://r"]\n' + extra)


def url_of(key, state):
    return f'bunker://{key.pubkey.hex()}?relay=wss://r&secret={new_secret_in(state / "secret")}'


@pytest.mark.parametrize('kind', UNREADABLE)
@pytest.mark.parametrize('extra,client_of,chosen,tag', [
    ('', 'default', [], ''),
    (AGENT, 'default', [], '[default] '),
    (AGENT, 'default', ['--identity', 'default'], '[default] '),
    (AGENT, 'agent', [], '[agent] '),
    (AGENT, 'agent', ['--identity', 'agent'], '[agent] ')],
    ids=['one identity', 'default of two', 'default of two, chosen', 'agent', 'agent, chosen'])
def test_a_revoke_that_cannot_read_pending_raises_and_a_second_run_revokes(
        tmp_path, emitted, kind, extra, client_of, chosen, tag):
    state, key, c = revoking(tmp_path, extra)
    homes = {'default': state}
    if extra:
        homes['agent'] = state / 'identities' / 'agent'
        homes['agent'].mkdir(mode=0o700, parents=True)
    for name, home in homes.items():
        lay_out(home, 'clients' if name == client_of else 'neither')
    home = homes[client_of]
    before = contents(home)
    take_away = cannot_read(home, 'pending', kind)
    emitted()
    with pytest.raises(RAISED[kind]):
        main(['clients', 'revoke', A, *chosen, *c])
    assert emitted() == QUIET
    take_away()
    assert contents(home) == before and lock_is_free(home)
    assert main(['clients', 'revoke', A, *chosen, *c]) == 0
    assert new_secret_in(home / 'secret') is not None
    lines = [f'{tag}Revoked {A}', tag + ROTATED]
    if client_of == 'default':
        lines.append(url_of(key, home))
    assert emitted() == ([], [], (''.join(line + '\n' for line in lines), ''))
    only_a_went(home, before)


def test_with_a_fixed_secret_the_run_that_takes_the_client_out_warns(tmp_path, emitted):
    state, _, c = revoking(tmp_path, '[connection]\nsecret = "s3cret"\n')
    before = lay_out(state, 'clients')
    take_away = cannot_read(state, 'pending', 'a directory')
    emitted()
    with pytest.raises(IsADirectoryError):
        main(['clients', 'revoke', A, *c])
    assert emitted() == QUIET
    take_away()
    assert contents(state) == before and lock_is_free(state)
    assert main(['clients', 'revoke', A, *c]) == 0
    records, warnings, (out, _) = emitted()
    assert out == f'Revoked {A}\n' and warnings == []
    assert records == [('keycard_nostr_bunker', 'WARNING',
                        'connection.secret is fixed in the config; change it there, or the '
                        'revoked client can connect again')]
    only_a_went(state, before)


@pytest.mark.parametrize('name,line', [('clients', 'Revoked'),
                                       ('pending', 'Dropped the pending request from')])
def test_a_revoke_that_cannot_write_a_record_file_has_rotated_and_a_second_run_finishes(
        tmp_path, emitted, name, line):
    state, key, c = revoking(tmp_path)
    before = lay_out(state, name)
    (state / f'{name}.tmp').mkdir()
    emitted()
    with pytest.raises(IsADirectoryError):
        main(['clients', 'revoke', A, *c])
    assert emitted() == QUIET
    (state / f'{name}.tmp').rmdir()
    first = new_secret_in(state / 'secret')
    assert first is not None
    assert (state / name).read_bytes() == before[name] and lock_is_free(state)
    assert main(['clients', 'revoke', A, *c]) == 0
    assert new_secret_in(state / 'secret') not in (None, first)
    assert emitted() == ([], [], (f'{line} {A}\n{ROTATED}\n{url_of(key, state)}\n', ''))
    only_a_went(state, before)


def test_a_revoke_of_a_client_from_the_config_alone_changes_nothing(tmp_path, emitted):
    state, _, c = revoking(tmp_path, f'[connection]\nauthorized_clients = ["{A}"]\n')
    before = lay_out(state, 'neither')
    emitted()
    assert main(['clients', 'revoke', A, *c]) == 1
    assert emitted() == ([], [], (f'{A} {IN_CONFIG}\n', ''))
    assert contents(state) == before


def test_a_revoke_of_a_client_from_the_config_with_a_record_takes_the_record_out(tmp_path,
                                                                                 emitted):
    state, key, c = revoking(tmp_path, f'[connection]\nauthorized_clients = ["{A}"]\n')
    before = lay_out(state, 'clients')
    emitted()
    assert main(['clients', 'revoke', A, *c]) == 1
    assert new_secret_in(state / 'secret') is not None
    out = f'Revoked {A}\n{A} {IN_CONFIG}\n{ROTATED}\n{url_of(key, state)}\n'
    assert emitted() == ([], [], (out, ''))
    only_a_went(state, before)
