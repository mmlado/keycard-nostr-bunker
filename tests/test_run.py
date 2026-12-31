"""The run loop with in-memory relays: approver choice and secret rotation."""

import asyncio
import errno
import functools
import io
import itertools
import logging
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from relays import FakeRelay, StandInRelay
from terminals import Keyboard, Screen, approving, headless, in_a_job
from test_admission import (DAMAGED, GOOD, Call, held_elsewhere, new_secret_in,
                            root_ignores_modes, three_records, utf8_only)
from test_state import files, refusal, unreadable_state

from keycard_nostr_bunker import cli, envelope
from keycard_nostr_bunker.cli import run
from keycard_nostr_bunker.config import Config, IdentityConfig, SigningConfig
from keycard_nostr_bunker.identity import Identity, identities
from keycard_nostr_bunker.relay import RelayConn
from keycard_nostr_bunker.replay import ReplayWindow
from keycard_nostr_bunker.signer import SignerUnavailable, SoftwareSigner
from keycard_nostr_bunker.terminal import Terminal

USER = SoftwareSigner((3).to_bytes(32, 'big'))
CLIENT = SoftwareSigner((2).to_bytes(32, 'big'))
WAITS = {'id': 'connect', 'result': '', 'error': 'pending approval'}


def config(tmp_path, **connection):
    cfg = Config()
    cfg.relay.urls = ['wss://a.example', 'wss://b.example']
    cfg.signer.key_file = str(tmp_path / 'signer.key')
    cfg.signing.policy = 'all'
    for key, value in connection.items():
        setattr(cfg.connection, key, value)
    return cfg


def open_admission(cfg):
    return Identity(cfg).admission()


def test_no_card_signs_with_its_own_key(tmp_path, monkeypatch, caplog):
    seen = {}

    async def fake_run(cfg, served, terminal):
        [(identity, user)] = served
        seen.update(transport=identity.bunker_key(), user=user, terminal=terminal)

    monkeypatch.setattr(cli, 'run', fake_run)
    terminal = headless()
    assert cli.run_bunker(config(tmp_path), tmp_path / 'config.toml', no_card=True,
                          terminal=terminal) == 0
    assert seen['user'].pubkey != seen['transport'].pubkey and seen['terminal'] is terminal
    assert 'No card: signing with a throwaway key made for this run' in caplog.messages


def fake_open_card(monkeypatch, user, raises=None):
    """Make open_card return a session whose identity is user; the result records the run."""
    seen = SimpleNamespace(served=[], stopped=0)

    class Session:
        def stop(self):
            seen.stopped += 1

    async def fake_run(cfg, served, terminal):
        assert not seen.stopped
        [(identity, user)] = served
        seen.served.append(user)
        if raises:
            raise raises

    monkeypatch.setattr(cli, 'open_card',
                        lambda cfg, path, every, terminal: (Session(), [user]))
    monkeypatch.setattr(cli, 'run', fake_run)
    return seen


def card_run(tmp_path):
    return cli.run_bunker(config(tmp_path), tmp_path / 'config.toml', no_card=False,
                          terminal=headless())


class Unknown:
    def __init__(self, error):
        self.error = error

    @property
    def pubkey(self):
        raise self.error


def test_a_card_run_serves_the_identity_and_stops_the_session(tmp_path, monkeypatch):
    seen = fake_open_card(monkeypatch, USER)
    assert card_run(tmp_path) == 0
    assert seen.served == [USER] and seen.stopped == 1


def test_a_card_run_starts_while_the_pubkey_is_unknown(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    user = Unknown(SignerUnavailable('Keycard not present'))
    seen = fake_open_card(monkeypatch, user)
    assert card_run(tmp_path) == 0
    assert seen.served == [user] and seen.stopped == 1
    assert 'User pubkey: unknown until the bunker opens the Keycard' in caplog.messages


def test_an_interrupted_card_run_stops_the_session(tmp_path, monkeypatch):
    seen = fake_open_card(monkeypatch, USER, raises=KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        card_run(tmp_path)
    assert seen.served == [USER] and seen.stopped == 1


def test_a_pubkey_that_fails_otherwise_stops_the_run_and_the_session(tmp_path, monkeypatch):
    seen = fake_open_card(monkeypatch, Unknown(RuntimeError('a bug')))
    with pytest.raises(RuntimeError, match='a bug'):
        card_run(tmp_path)
    assert seen.served == [] and seen.stopped == 1


def request(transport, method, params, client=CLIENT):
    return envelope.seal({'id': method, 'method': method, 'params': params}, client,
                         transport.pubkey.hex(), client.ecdh(transport.pubkey))


def answer(transport, published):
    [event] = published
    assert envelope.verify(event) == transport.pubkey.hex()
    return envelope.unseal(event, CLIENT.ecdh(transport.pubkey))


def serve(cfg, events, failing=(), terminal=None):
    """Run the bunker, hand each event to the first relay, and stop."""
    keys, relays = serve_identities(
        cfg, [lambda keys, make=make: make(keys['default']) for make in events], failing, terminal)
    return keys['default'], relays


def test_each_relay_is_asked_for_request_events_to_the_bunker_key_since_the_replay_window(
        tmp_path, monkeypatch):
    since = itertools.count(1000)
    monkeypatch.setattr(ReplayWindow, 'since', lambda self: next(since))
    monkeypatch.setattr(cli, 'RelayConn', functools.partial(RelayConn, reconnect_min=0.02))
    cfg = config(tmp_path)
    identity = Identity(cfg)
    transport = identity.make_bunker_key()

    async def main():
        async with StandInRelay() as relay:
            cfg.relay.urls = [relay.url]
            stop = asyncio.Event()
            task = asyncio.create_task(run(cfg, [(identity, USER)], headless(), stop=stop))
            try:
                first = await relay.next_message()
                await relay.close()
                second = await relay.next_message()
            finally:
                stop.set()
                await asyncio.wait_for(task, 5)
            return first, second

    first, second = asyncio.run(main())
    wanted = {'kinds': [24133], '#p': [transport.pubkey.hex()]}
    assert first == ['REQ', 'nip46', {**wanted, 'since': 1000}]
    assert second == ['REQ', 'nip46', {**wanted, 'since': 1001}]


def test_without_a_terminal_new_clients_wait(tmp_path):
    cfg = config(tmp_path, approve_clients=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])])
    assert answer(transport, b.published)['error'] == 'pending approval'
    assert [r.pubkey for r in open_admission(cfg).pending()] == [CLIENT.pubkey.hex()]


def test_with_approval_turned_off_a_waiting_client_needs_a_current_url(tmp_path, caplog):
    cfg = config(tmp_path, approve_clients=True, rotate_secret=True)
    secret = open_admission(cfg).secret
    connect = [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])]
    serve(cfg, connect)
    cfg.connection.approve_clients = False
    caplog.clear()
    transport, (a, b) = serve(cfg, connect)
    assert 'Clients waiting for approval: 1' in caplog.text
    assert answer(transport, b.published)['error'] == 'invalid secret'
    assert not open_admission(cfg).admitted(CLIENT.pubkey.hex())


@pytest.mark.parametrize('stdin,stdout,how', [
    (True, True, 'a prompt here'),
    (True, False, 'keycard-nostr-bunker clients approve <pubkey>'),
    (False, True, 'keycard-nostr-bunker clients approve <pubkey>'),
])
def test_the_log_says_how_new_clients_are_approved(tmp_path, caplog, stdin, stdout, how):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    serve(config(tmp_path, approve_clients=True), [],
          terminal=Terminal(Keyboard(tty=stdin), Screen(tty=stdout)))
    assert f'New clients need approval: {how}' in caplog.messages


def test_in_a_terminal_the_prompt_decides(tmp_path):
    terminal, screen = approving()
    cfg = config(tmp_path, approve_clients=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(
        cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret, 'sign_event:1'])],
        terminal=terminal)
    assert answer(transport, b.published)['result'] == 'ack'
    assert screen.getvalue().count(' asks to connect.\nIt requests: sign_event:1\n') == 1


def run_as_a_job(job, state, start):
    """A bunker started in the foreground or not; it is in the background when a client connects."""
    getattr(job, start)()
    log = io.StringIO()
    logging.basicConfig(stream=log, level=logging.INFO, format='%(message)s')
    cfg = config(Path(state), approve_clients=True)
    secret = open_admission(cfg).secret

    def connect_in_the_background(transport):
        job.background()
        return request(transport, 'connect', [transport.pubkey.hex(), secret])

    transport, (a, b) = serve(cfg, [connect_in_the_background], terminal=Terminal(job, job.out))
    print('END', file=job.out, flush=True)
    return {'log': log.getvalue().splitlines(), 'reply': answer(transport, b.published),
            'pending': [r.pubkey for r in open_admission(cfg).pending()],
            'shown': job.shown('END\n')}


@pytest.mark.parametrize('start,how', [
    ('foreground', 'a prompt here'),
    ('background', 'keycard-nostr-bunker clients approve <pubkey>'),
], ids=['moved there', 'started there'])
def test_a_client_that_connects_to_a_bunker_in_the_background_waits(tmp_path, start, how):
    client = CLIENT.pubkey.hex()
    seen = in_a_job(run_as_a_job, str(tmp_path), start)
    assert f'New clients need approval: {how}' in seen['log']
    assert [line for line in seen['log'] if client in line] == [
        f'client {client} waits for approval: keycard-nostr-bunker clients approve {client}']
    assert seen['reply'] == WAITS and seen['pending'] == [client]
    assert 'bunker://' in seen['shown'] and 'asks to connect' not in seen['shown']


def connect_after_the_hang_up(tmp_path, **connection):
    """The reply to a connect that comes once the terminal of a running bunker has hung up."""
    keyboard = Keyboard(pty=True)
    out = open(keyboard.fileno(), 'w', closefd=False)
    cfg = config(tmp_path, rotate_secret=True, **connection)
    secret = open_admission(cfg).secret

    def connect(transport):
        keyboard.hang_up()
        return request(transport, 'connect', [transport.pubkey.hex(), secret])

    transport, (a, b) = serve(cfg, [connect], terminal=Terminal(keyboard, out, timeout=5))
    with pytest.raises(OSError):
        out.close()
    return answer(transport, b.published), open_admission(cfg)


def test_a_client_that_connects_after_the_terminal_hung_up_waits(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    reply, admission = connect_after_the_hang_up(tmp_path, approve_clients=True)
    client = CLIENT.pubkey.hex()
    assert reply == WAITS
    assert [r.pubkey for r in admission.pending()] == [client] and not admission.admitted(client)
    assert (f'The approval prompt for client {client} failed: '
            f'[Errno {errno.EIO}] {os.strerror(errno.EIO)}' in caplog.messages)
    assert ('Secret rotated; run "keycard-nostr-bunker url" to show the bunker URL'
            in caplog.messages)


def test_without_approval_a_client_that_connects_after_the_terminal_hung_up_is_admitted(
        tmp_path, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    reply, admission = connect_after_the_hang_up(tmp_path)
    assert reply['result'] == 'ack' and admission.admitted(CLIENT.pubkey.hex())
    assert ('Secret rotated; run "keycard-nostr-bunker url" to show the bunker URL'
            in caplog.messages)


def test_without_stdin_new_clients_wait(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    monkeypatch.setattr(sys, 'stdin', None)
    cfg = config(tmp_path, approve_clients=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])],
                              terminal=Terminal(stdout=Screen()))
    assert ('New clients need approval: keycard-nostr-bunker clients approve <pubkey>'
            in caplog.messages)
    assert answer(transport, b.published) == WAITS
    assert [r.pubkey for r in open_admission(cfg).pending()] == [CLIENT.pubkey.hex()]


def test_without_stdout_the_log_says_how_to_show_the_url(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    monkeypatch.setattr(sys, 'stdout', None)
    serve(config(tmp_path), [], terminal=Terminal(Keyboard()))
    assert ('Bunker ready; run "keycard-nostr-bunker url" to show the bunker URL'
            in caplog.messages)


def test_the_relays_are_stopped_when_a_url_cannot_be_read(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    cfg = config(tmp_path)
    identity = Identity(cfg)
    identity.make_bunker_key()
    identity.state.admission_lock.mkdir()
    relays = []
    with pytest.raises(IsADirectoryError):
        asyncio.run(run(cfg, [(identity, USER)], headless(), FakeRelay.factory(relays),
                        asyncio.Event()))
    assert [(relay.started, relay.stopped) for relay in relays] == [(True, True)] * 2
    assert caplog.messages[-1] == 'Shutting down'


def started(tmp_path, emitted, name, middle, approve):
    """What a starting bunker emits with three records in `clients` or `pending`."""
    cfg = config(tmp_path, approve_clients=approve)
    three_records(tmp_path / name, middle)
    emitted()
    serve(cfg, [])
    return emitted()


approval = pytest.mark.parametrize('approve', [False, True], ids=['approval off', 'approval on'])


@utf8_only
@approval
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_the_bunker_starts_on_a_damaged_line_of_clients(tmp_path, emitted, case, approve):
    usual = started(tmp_path, emitted, 'clients', GOOD, approve)
    assert ('keycard_nostr_bunker', 'INFO', 'Admitted clients: 3') in usual[0]
    assert started(tmp_path, emitted, 'clients', case.raw, approve) == usual


@utf8_only
@approval
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_the_bunker_starts_on_a_damaged_line_of_pending(tmp_path, emitted, case, approve):
    usual = started(tmp_path, emitted, 'pending', GOOD, approve)
    warned = any(level == 'WARNING' and message.startswith('Clients waiting for approval: 3')
                 for _, level, message in usual[0])
    assert warned is not approve
    assert started(tmp_path, emitted, 'pending', case.raw, approve) == usual


without_a_secret = pytest.mark.parametrize('rest', [[], [None], ['']],
                                           ids=['missing', 'null', 'empty'])


def connect_in(state, rest, secret_file=None, **kwargs):
    """One connect served in a new state directory, with this `secret` file if any."""
    state.mkdir(mode=0o700)
    cfg = config(state)
    if secret_file is not None:
        (state / 'secret').write_bytes(secret_file)
    transport, relays = serve(
        cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), *rest])], **kwargs)
    return cfg, transport, relays


@pytest.mark.parametrize('content', [b'', b'\n'])
@without_a_secret
def test_a_blank_secret_file_admits_no_client_without_a_secret(tmp_path, emitted, content, rest):
    def refused_in(state, secret_file=None):
        cfg, transport, (a, b) = connect_in(state, rest, secret_file)
        assert answer(transport, b.published)['error'] == 'invalid secret'
        assert not open_admission(cfg).admitted(CLIENT.pubkey.hex())
        return emitted()

    as_missing = refused_in(tmp_path / 'missing')
    assert as_missing[0] and as_missing[1:] == ([], ('', ''))
    assert refused_in(tmp_path / 'blank', content) == as_missing
    assert new_secret_in(tmp_path / 'blank' / 'secret')


@without_a_secret
def test_a_terminal_shows_for_a_blank_secret_file_what_it_shows_for_a_missing_one(tmp_path, rest):
    def shown_in(state, secret_file=None):
        screen = Screen()
        _, transport, _ = connect_in(state, rest, secret_file,
                                     terminal=Terminal(Keyboard(tty=False), screen))
        key, secret = transport.pubkey.hex(), (state / 'secret').read_text().strip()
        return screen.getvalue().replace(key, '<key>').replace(secret, '<secret>')

    as_missing = shown_in(tmp_path / 'missing')
    assert 'secret=<secret>' in as_missing
    assert shown_in(tmp_path / 'blank', b'\n') == as_missing


def test_rotate_secret_rotates_and_announces(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    cfg = config(tmp_path, rotate_secret=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])])
    assert answer(transport, b.published)['result'] == 'ack'
    assert open_admission(cfg).secret != secret
    assert 'Secret rotated' in caplog.text


def test_a_rotation_shows_the_new_url_at_the_terminal(tmp_path):
    terminal, screen = approving()
    cfg = config(tmp_path, approve_clients=True, rotate_secret=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])],
                              terminal=terminal)
    assert answer(transport, b.published)['result'] == 'ack'
    shown, prompt = screen.getvalue().split('\nClient ')
    assert shown.endswith(f'&secret={open_admission(cfg).secret}\n\n')
    assert 'asks to connect.' in prompt


def with_agent(cfg):
    cfg.extra_identities = [IdentityConfig('agent', "m/44'/1237'/1'/0/0",
                                           SigningConfig('allowed_kinds', [1]))]
    return cfg


def serve_identities(cfg, events, failing=(), terminal=None, in_turn=False):
    """Run every identity of cfg, hand each event to the first relay, and stop.

    Without a terminal given, no one is at one. With in_turn, an event is handed
    over once the one before it was answered or dropped.
    """
    every = identities(cfg)
    keys = {identity.name: identity.make_bunker_key() for identity in every}
    relays = []

    async def main():
        stop = asyncio.Event()
        task = asyncio.create_task(run(cfg, [(identity, USER) for identity in every],
                                       relay_factory=FakeRelay.factory(relays, failing),
                                       stop=stop,
                                       terminal=headless() if terminal is None else terminal))
        while len(relays) < len(cfg.relay.urls):
            assert not task.done(), task.exception()
            await asyncio.sleep(0)
        for make in events:
            await relays[0].on_request(make(keys), relays[0].url)
            while in_turn and asyncio.all_tasks() - {task, asyncio.current_task()}:
                await asyncio.sleep(0.001)
        stop.set()
        await task

    asyncio.run(main())
    assert all(r.started and r.stopped for r in relays)
    return keys, relays


def connect(name, cfg, client=CLIENT):
    secret = {i.name: i for i in identities(cfg)}[name].admission().secret
    return lambda keys: request(keys[name], 'connect', [keys[name].pubkey.hex(), secret], client)


def test_no_card_gives_each_identity_its_own_throwaway_key(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    seen = []

    async def fake_run(cfg, served, terminal):
        seen.extend(served)

    monkeypatch.setattr(cli, 'run', fake_run)
    cfg = with_agent(config(tmp_path))
    assert cli.run_bunker(cfg, tmp_path / 'config.toml', no_card=True, terminal=headless()) == 0
    (default, user), (agent, agent_user) = seen
    assert (default.name, agent.name) == ('default', 'agent')
    keys = {user.pubkey, agent_user.pubkey, default.bunker_key().pubkey, agent.bunker_key().pubkey}
    assert len(keys) == 4
    for line in (f'[default] State: {tmp_path}', f'[agent] State: {tmp_path}/identities/agent',
                 f'[agent] Bunker pubkey: {agent.bunker_key().pubkey.hex()}',
                 'No card: signing with throwaway keys made for this run, one per identity',
                 f'[agent] User pubkey: {agent_user.pubkey.hex()}',
                 '[default] Signing policy: all', '[agent] Signing policy: allowed_kinds [1]'):
        assert line in caplog.messages, line


@pytest.mark.parametrize('dir_mode', [0o755, 0o750, 0o705], ids=oct)
@pytest.mark.parametrize('where', ['', 'identities/agent'])
def test_a_state_directory_others_can_enter_is_reported(tmp_path, monkeypatch, caplog, dir_mode,
                                                        where):
    async def fake_run(cfg, served, terminal):
        pass

    monkeypatch.setattr(cli, 'run', fake_run)
    shared = tmp_path / where
    shared.mkdir(parents=True, exist_ok=True)
    shared.chmod(dir_mode)
    assert cli.run_bunker(with_agent(config(tmp_path)), tmp_path / 'config.toml', no_card=True,
                          terminal=headless()) == 0
    assert (f'{shared} is open to other users; the files in it are private, but run: '
            f'chmod 700 {shared}') in caplog.messages


def never_run(cfg, served, terminal):
    pytest.fail('the bunker started')


@pytest.mark.parametrize('dir_mode', [0o770, 0o707, 0o1777], ids=oct)
@pytest.mark.parametrize('where,agent', [('', False), ('', True), ('identities', True),
                                         ('identities/agent', True)])
def test_run_refuses_a_state_directory_others_can_write_to(tmp_path, monkeypatch, caplog,
                                                           dir_mode, where, agent):
    monkeypatch.setattr(cli, 'run', never_run)
    state = tmp_path / 'state'
    before = unreadable_state(state)
    (state / where).chmod(dir_mode)
    cfg = with_agent(config(state)) if agent else config(state)
    assert cli.run_bunker(cfg, tmp_path / 'config.toml', no_card=True, terminal=headless()) == 1
    assert caplog.records[-1].levelname == 'ERROR'
    assert caplog.messages[-1] == refusal(state / where)
    assert files(state) == before


def test_run_refuses_a_writable_identities_directory_before_the_identity_has_one(
        tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(cli, 'run', never_run)
    state = tmp_path / 'state'
    (state / 'identities').mkdir(parents=True)
    (state / 'identities').chmod(0o770)
    assert cli.run_bunker(with_agent(config(state)), tmp_path / 'config.toml', no_card=True,
                          terminal=headless()) == 1
    assert caplog.messages[-1] == refusal(state / 'identities')
    assert list(state.rglob('*')) == [state / 'identities']


def test_the_waiting_clients_warning_names_the_identity_to_choose(tmp_path, caplog):
    cfg = with_agent(config(tmp_path, approve_clients=True))
    serve_identities(cfg, [connect('agent', cfg)])
    cfg.connection.approve_clients = False
    caplog.clear()
    serve_identities(cfg, [])
    assert ('[agent] Clients waiting for approval: 1; with approve_clients off they need a '
            'current URL, or keycard-nostr-bunker clients approve <pubkey> --identity agent'
            in caplog.messages)


def test_every_identity_shares_the_replay_window_of_the_default_one(tmp_path):
    cfg = with_agent(config(tmp_path))
    serve_identities(cfg, [connect('agent', cfg),
                           lambda keys: request(keys['agent'], 'ping', [])])
    assert (tmp_path / 'seen').exists()
    assert not (tmp_path / 'identities' / 'agent' / 'seen').exists()


def test_a_client_of_one_identity_cannot_crowd_out_a_request_to_another(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'ReplayWindow', functools.partial(ReplayWindow, limit=5))
    cfg = with_agent(config(tmp_path))
    flooder = SoftwareSigner.generate()
    ping = []

    def the_same_ping(keys):
        ping[:] = ping or [request(keys['default'], 'ping', [])]
        return ping[0]

    def flood(keys):
        return request(keys['agent'], 'ping', [], flooder)

    keys, relays = serve_identities(
        cfg, [connect('default', cfg), the_same_ping, connect('agent', cfg, flooder),
              *[flood] * 20, the_same_ping], in_turn=True)

    def results(client, name):
        return [envelope.unseal(event, client.ecdh(keys[name].pubkey))['result']
                for event in relays[0].published if event['tags'] == [['p', client.pubkey.hex()]]]

    assert results(flooder, 'agent') == ['ack'] + ['pong'] * 20
    assert results(CLIENT, 'default') == ['ack', 'pong']


def test_an_identity_with_its_own_fixed_secret_admits_with_it_and_keeps_it(tmp_path):
    cfg = config(tmp_path, rotate_secret=True)
    cfg.extra_identities = [IdentityConfig('agent', "m/44'/1237'/1'/0/0", cfg.signing, 'mine',
                                           False)]
    default, agent = identities(cfg)
    assert agent.admission().secret == 'mine' and default.admission().secret != 'mine'
    keys, (a, b) = serve_identities(cfg, [
        lambda keys: request(keys['agent'], 'connect', [keys['agent'].pubkey.hex(), 'mine'])])
    assert answer(keys['agent'], b.published)['result'] == 'ack'
    assert agent.admission().secret == 'mine'
    assert not (tmp_path / 'identities' / 'agent' / 'secret').exists()


def test_a_fixed_secret_is_the_default_identity_s_only(tmp_path):
    cfg = with_agent(config(tmp_path, secret='fixed', rotate_secret=False))

    def connect_with_the_fixed_secret(name):
        return lambda keys: request(keys[name], 'connect', [keys[name].pubkey.hex(), 'fixed'])

    keys, (a, b) = serve_identities(cfg, [connect_with_the_fixed_secret('default'),
                                          connect_with_the_fixed_secret('agent')])
    default, agent = (answer(keys[name], [reply])
                      for name, reply in zip(('default', 'agent'), b.published))
    assert default['result'] == 'ack' and agent['error'] == 'invalid secret'


def test_the_prompt_names_the_identity_when_there_are_several(tmp_path):
    terminal, screen = approving()
    cfg = with_agent(config(tmp_path, approve_clients=True))
    keys, (a, b) = serve_identities(cfg, [connect('default', cfg), connect('agent', cfg)],
                                    terminal=terminal)
    assert re.findall(r'asks to connect to identity (\w+)\.', screen.getvalue()) == [
        'default', 'agent']
    assert [answer(keys[name], [reply])['result']
            for name, reply in zip(('default', 'agent'), b.published)] == ['ack', 'ack']


def test_a_rotation_shows_the_url_of_its_identity(tmp_path):
    terminal, screen = approving()
    cfg = with_agent(config(tmp_path, approve_clients=True, rotate_secret=True))
    keys, _ = serve_identities(cfg, [connect('agent', cfg)], terminal=terminal)
    secret = (tmp_path / 'identities' / 'agent' / 'secret').read_text().strip()
    shown, _ = screen.getvalue().split('\nClient ')
    assert shown.endswith(
        f'\n[agent]\nbunker://{keys["agent"].pubkey.hex()}?relay=wss://a.example'
        f'&relay=wss://b.example&secret={secret}\n\n')


def test_at_start_each_url_on_a_terminal_is_headed_by_its_identity(tmp_path):
    screen = Screen()
    cfg = with_agent(config(tmp_path, rotate_secret=False))
    keys, _ = serve_identities(cfg, [], terminal=Terminal(Keyboard(tty=False), screen))
    secrets = {i.name: i.admission().secret for i in identities(cfg)}
    relays = 'relay=wss://a.example&relay=wss://b.example'
    assert screen.getvalue() == ''.join(
        f'\n[{name}]\nbunker://{keys[name].pubkey.hex()}?{relays}&secret={secrets[name]}\n\n'
        for name in ('default', 'agent'))


def test_off_a_terminal_no_url_is_printed_at_start(tmp_path, capsys):
    screen = Screen(tty=False)
    serve_identities(with_agent(config(tmp_path)), [],
                     terminal=Terminal(Keyboard(tty=False), screen))
    assert screen.getvalue() == '' and capsys.readouterr().out == ''


def test_a_starting_bunker_waits_for_the_lock_file(tmp_path):
    screen = Screen()
    with held_elsewhere(tmp_path):
        start = Call(lambda: serve(config(tmp_path), [],
                                   terminal=Terminal(Keyboard(tty=False), screen)))
        assert not start.returned_within(0.3) and screen.getvalue() == ''
    start.result()
    assert 'bunker://' in screen.getvalue()


@root_ignores_modes
def test_a_bunker_does_not_start_where_an_identity_s_lock_file_cannot_be_opened(tmp_path):
    cfg = with_agent(config(tmp_path))
    agent = identities(cfg)[1]
    agent.make_bunker_key()
    agent.state.admission_lock.touch(mode=0)
    with pytest.raises(PermissionError, match='identities/agent/admission.lock'):
        serve_identities(cfg, [])


def test_each_relay_is_asked_for_the_request_events_of_every_identity(tmp_path):
    cfg = with_agent(config(tmp_path))
    every = identities(cfg)

    async def main():
        async with StandInRelay() as relay:
            cfg.relay.urls = [relay.url]
            stop = asyncio.Event()
            task = asyncio.create_task(run(cfg, [(i, USER) for i in every], headless(), stop=stop))
            try:
                return await relay.next_message()
            finally:
                stop.set()
                await asyncio.wait_for(task, 5)

    message = asyncio.run(main())
    assert message[2]['#p'] == [i.bunker_key().pubkey.hex() for i in every]


def test_two_identities_with_one_bunker_key_do_not_start(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(cli, 'run', lambda cfg, served: pytest.fail('started'))
    cfg = with_agent(config(tmp_path))
    default, agent = identities(cfg)
    default.make_bunker_key().save(agent.state.signer_key)
    assert cli.run_bunker(cfg, tmp_path / 'config.toml', no_card=True,
                          terminal=headless()) == 1
    assert caplog.messages[-1] == (
        f'{default.state.signer_key} and {agent.state.signer_key} are the same bunker key, so '
        'one was copied; delete the copy with the secret, clients and pending next to it')


def test_each_identity_rotates_as_its_own_config_says(tmp_path):
    cfg = config(tmp_path, rotate_secret=False)
    cfg.extra_identities = [IdentityConfig('agent', "m/44'/1237'/1'/0/0", cfg.signing, '', True),
                            IdentityConfig('bot', "m/44'/1237'/2'/0/0", cfg.signing, '', False)]
    names = ('default', 'agent', 'bot')
    before = {i.name: i.admission().secret for i in identities(cfg)}
    keys, (a, b) = serve_identities(cfg, [connect(name, cfg) for name in names])
    assert [answer(keys[name], [reply])['result']
            for name, reply in zip(names, b.published)] == ['ack'] * 3
    after = {i.name: i.admission().secret for i in identities(cfg)}
    assert {name: after[name] != before[name] for name in names} == {
        'default': False, 'agent': True, 'bot': False}
