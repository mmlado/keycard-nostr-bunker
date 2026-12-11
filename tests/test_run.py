"""The run loop with in-memory relays: approver choice and secret rotation."""

import asyncio
import functools
import itertools
import logging
import os
import threading
from types import SimpleNamespace

import pytest
from relays import FakeRelay, StandInRelay

from keycard_nostr_bunker import cli, envelope
from keycard_nostr_bunker.cli import TerminalApprover, run
from keycard_nostr_bunker.config import Config, IdentityConfig, SigningConfig
from keycard_nostr_bunker.identity import Identity, identities
from keycard_nostr_bunker.perms import Permissions
from keycard_nostr_bunker.relay import RelayConn
from keycard_nostr_bunker.replay import ReplayWindow
from keycard_nostr_bunker.signer import SignerUnavailable, SoftwareSigner

USER = SoftwareSigner((3).to_bytes(32, 'big'))
CLIENT = SoftwareSigner((2).to_bytes(32, 'big'))


class Stdin:
    def __init__(self, tty):
        self.tty = tty

    def isatty(self):
        return self.tty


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

    async def fake_run(cfg, served):
        [(identity, user)] = served
        seen.update(transport=identity.bunker_key(), user=user)

    monkeypatch.setattr(cli, 'run', fake_run)
    assert cli.run_bunker(config(tmp_path), tmp_path / 'config.toml', no_card=True) == 0
    assert seen['user'].pubkey != seen['transport'].pubkey
    assert 'No card: signing with a throwaway key made for this run' in caplog.messages


def fake_open_card(monkeypatch, user, raises=None):
    """Make open_card return a session whose identity is user; the result records the run."""
    seen = SimpleNamespace(served=[], stopped=0)

    class Session:
        def stop(self):
            seen.stopped += 1

    async def fake_run(cfg, served):
        assert not seen.stopped
        [(identity, user)] = served
        seen.served.append(user)
        if raises:
            raise raises

    monkeypatch.setattr(cli, 'open_card', lambda cfg, path, every: (Session(), [user]))
    monkeypatch.setattr(cli, 'run', fake_run)
    return seen


def card_run(tmp_path):
    return cli.run_bunker(config(tmp_path), tmp_path / 'config.toml', no_card=False)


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


def request(transport, method, params):
    return envelope.seal({'id': method, 'method': method, 'params': params}, CLIENT,
                         transport.pubkey.hex(), CLIENT.ecdh(transport.pubkey))


def answer(transport, published):
    [event] = published
    assert envelope.verify(event) == transport.pubkey.hex()
    return envelope.unseal(event, CLIENT.ecdh(transport.pubkey))


def serve(cfg, events, failing=()):
    """Run the bunker, hand each event to the first relay, and stop."""
    keys, relays = serve_identities(
        cfg, [lambda keys, make=make: make(keys['default']) for make in events], failing)
    return keys['default'], relays


def test_each_relay_is_asked_for_request_events_to_the_bunker_key_since_the_replay_window(
        tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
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
            task = asyncio.create_task(run(cfg, [(identity, USER)], stop=stop))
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


def test_without_a_terminal_new_clients_wait(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    cfg = config(tmp_path, approve_clients=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])])
    assert answer(transport, b.published)['error'] == 'pending approval'
    assert [r.pubkey for r in open_admission(cfg).pending()] == [CLIENT.pubkey.hex()]


def test_with_approval_turned_off_a_waiting_client_needs_a_current_url(tmp_path, monkeypatch,
                                                                       caplog):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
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


@pytest.mark.parametrize('label,asks', [
    ('', 'asks to connect.'),
    ('agent', 'asks to connect to identity agent.'),
])
def test_the_prompt_takes_the_code_from_stdin(monkeypatch, capsys, label, asks):
    client = CLIENT.pubkey.hex()
    read, write = os.pipe()
    os.write(write, client[:4].encode() + b'\n')
    os.close(write)
    with os.fdopen(read) as stdin:
        monkeypatch.setattr(cli.sys, 'stdin', stdin)
        assert TerminalApprover(timeout=5)(client, Permissions(None), label=label)
    assert f'\nClient {client} {asks}\n' in capsys.readouterr().out


def test_in_a_terminal_the_prompt_decides(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=True))
    asked = []
    monkeypatch.setattr(TerminalApprover, '_ask', lambda self, client, perms, identity:
                        asked.append((perms.describe(), identity)) or True)
    cfg = config(tmp_path, approve_clients=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(
        cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret, 'sign_event:1'])])
    assert answer(transport, b.published)['result'] == 'ack'
    assert asked == [('sign_event:1', '')]


def test_rotate_secret_rotates_and_announces(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    cfg = config(tmp_path, rotate_secret=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])])
    assert answer(transport, b.published)['result'] == 'ack'
    assert open_admission(cfg).secret != secret
    assert 'Secret rotated' in caplog.text


def test_announcements_wait_for_an_open_prompt(monkeypatch, capsys):
    approver = TerminalApprover()
    opened, answered = threading.Event(), threading.Event()

    def ask(self, client, perms, identity):
        print('PROMPT', flush=True)
        opened.set()
        answered.wait(5)
        return True

    monkeypatch.setattr(TerminalApprover, '_ask', ask)
    worker = threading.Thread(target=approver, args=(CLIENT.pubkey.hex(), Permissions(None)))
    worker.start()
    assert opened.wait(5)
    approver.announce('URL')
    assert capsys.readouterr().out == 'PROMPT\n'
    answered.set()
    worker.join()
    assert capsys.readouterr().out == 'URL\n'
    approver.announce('NOW')
    assert capsys.readouterr().out == 'NOW\n'


def test_rotation_is_announced_through_the_prompt(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=True))
    monkeypatch.setattr(cli.sys.stdout, 'isatty', lambda: True)
    monkeypatch.setattr(TerminalApprover, '_ask', lambda self, client, perms, identity: True)
    said = []
    monkeypatch.setattr(TerminalApprover, 'announce', lambda self, text: said.append(text))
    cfg = config(tmp_path, approve_clients=True, rotate_secret=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])])
    assert answer(transport, b.published)['result'] == 'ack'
    [text] = said
    assert open_admission(cfg).secret in text and text.strip().startswith('bunker://')


def with_agent(cfg):
    cfg.extra_identities = [IdentityConfig('agent', "m/44'/1237'/1'/0/0",
                                           SigningConfig('allowed_kinds', [1]))]
    return cfg


def serve_identities(cfg, events, failing=()):
    """Run every identity of cfg, hand each event to the first relay, and stop."""
    every = identities(cfg)
    keys = {identity.name: identity.make_bunker_key() for identity in every}
    relays = []

    async def main():
        stop = asyncio.Event()
        task = asyncio.create_task(run(cfg, [(identity, USER) for identity in every],
                                       relay_factory=FakeRelay.factory(relays, failing),
                                       stop=stop))
        while len(relays) < len(cfg.relay.urls):
            assert not task.done(), task.exception()
            await asyncio.sleep(0)
        for make in events:
            await relays[0].on_request(make(keys), relays[0].url)
        stop.set()
        await task

    asyncio.run(main())
    assert all(r.started and r.stopped for r in relays)
    return keys, relays


def connect(name, cfg):
    secret = {i.name: i for i in identities(cfg)}[name].admission().secret
    return lambda keys: request(keys[name], 'connect', [keys[name].pubkey.hex(), secret])


def test_no_card_gives_each_identity_its_own_throwaway_key(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')
    seen = []

    async def fake_run(cfg, served):
        seen.extend(served)

    monkeypatch.setattr(cli, 'run', fake_run)
    cfg = with_agent(config(tmp_path))
    assert cli.run_bunker(cfg, tmp_path / 'config.toml', no_card=True) == 0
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


def test_an_identity_directory_open_to_others_is_reported(tmp_path, monkeypatch, caplog):
    async def fake_run(cfg, served):
        pass

    monkeypatch.setattr(cli, 'run', fake_run)
    agent = tmp_path / 'identities' / 'agent'
    agent.mkdir(parents=True)
    agent.chmod(0o755)
    assert cli.run_bunker(with_agent(config(tmp_path)), tmp_path / 'config.toml', no_card=True) == 0
    assert (f'{agent} is open to other users; the files in it are private, but run: '
            f'chmod 700 {agent}') in caplog.messages


def test_the_waiting_clients_warning_names_the_identity_to_choose(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    cfg = with_agent(config(tmp_path, approve_clients=True))
    serve_identities(cfg, [connect('agent', cfg)])
    cfg.connection.approve_clients = False
    caplog.clear()
    serve_identities(cfg, [])
    assert ('[agent] Clients waiting for approval: 1; with approve_clients off they need a '
            'current URL, or keycard-nostr-bunker clients approve <pubkey> --identity agent'
            in caplog.messages)


def test_every_identity_shares_the_replay_window_of_the_default_one(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    cfg = with_agent(config(tmp_path))
    serve_identities(cfg, [connect('agent', cfg),
                           lambda keys: request(keys['agent'], 'ping', [])])
    assert (tmp_path / 'seen').exists()
    assert not (tmp_path / 'identities' / 'agent' / 'seen').exists()


def test_an_identity_with_its_own_fixed_secret_admits_with_it_and_keeps_it(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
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


def test_a_fixed_secret_is_the_default_identity_s_only(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    cfg = with_agent(config(tmp_path, secret='fixed', rotate_secret=False))

    def connect_with_the_fixed_secret(name):
        return lambda keys: request(keys[name], 'connect', [keys[name].pubkey.hex(), 'fixed'])

    keys, (a, b) = serve_identities(cfg, [connect_with_the_fixed_secret('default'),
                                          connect_with_the_fixed_secret('agent')])
    default, agent = (answer(keys[name], [reply])
                      for name, reply in zip(('default', 'agent'), b.published))
    assert default['result'] == 'ack' and agent['error'] == 'invalid secret'


def test_the_prompt_names_the_identity_when_there_are_several(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=True))
    asked = []
    monkeypatch.setattr(TerminalApprover, '_ask', lambda self, client, perms, identity:
                        asked.append(identity) or True)
    cfg = with_agent(config(tmp_path, approve_clients=True))
    keys, (a, b) = serve_identities(cfg, [connect('default', cfg), connect('agent', cfg)])
    assert asked == ['default', 'agent']
    assert [answer(keys[name], [reply])['result']
            for name, reply in zip(('default', 'agent'), b.published)] == ['ack', 'ack']


def test_a_rotation_shows_the_url_of_its_identity(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=True))
    monkeypatch.setattr(cli.sys.stdout, 'isatty', lambda: True)
    monkeypatch.setattr(TerminalApprover, '_ask', lambda self, client, perms, identity: True)
    said = []
    monkeypatch.setattr(TerminalApprover, 'announce', lambda self, text: said.append(text))
    cfg = with_agent(config(tmp_path, approve_clients=True, rotate_secret=True))
    keys, _ = serve_identities(cfg, [connect('agent', cfg)])
    [text] = said
    secret = (tmp_path / 'identities' / 'agent' / 'secret').read_text().strip()
    assert text == (f'\n[agent]\nbunker://{keys["agent"].pubkey.hex()}?relay=wss://a.example'
                    f'&relay=wss://b.example&secret={secret}\n')


def test_at_start_each_url_on_a_terminal_is_headed_by_its_identity(
        tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    monkeypatch.setattr(cli.sys.stdout, 'isatty', lambda: True)
    cfg = with_agent(config(tmp_path, rotate_secret=False))
    keys, _ = serve_identities(cfg, [])
    secrets = {i.name: i.admission().secret for i in identities(cfg)}
    relays = 'relay=wss://a.example&relay=wss://b.example'
    assert capsys.readouterr().out == ''.join(
        f'\n[{name}]\nbunker://{keys[name].pubkey.hex()}?{relays}&secret={secrets[name]}\n\n'
        for name in ('default', 'agent'))


def test_off_a_terminal_no_url_is_printed_at_start(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    serve_identities(with_agent(config(tmp_path)), [])
    assert capsys.readouterr().out == ''


def test_each_relay_is_asked_for_the_request_events_of_every_identity(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
    cfg = with_agent(config(tmp_path))
    every = identities(cfg)

    async def main():
        async with StandInRelay() as relay:
            cfg.relay.urls = [relay.url]
            stop = asyncio.Event()
            task = asyncio.create_task(run(cfg, [(i, USER) for i in every], stop=stop))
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
    assert cli.run_bunker(cfg, tmp_path / 'config.toml', no_card=True) == 1
    assert caplog.messages[-1] == (
        f'{default.state.signer_key} and {agent.state.signer_key} are the same bunker key, so '
        'one was copied; delete the copy with the secret, clients and pending next to it')


def test_each_identity_rotates_as_its_own_config_says(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=False))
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
