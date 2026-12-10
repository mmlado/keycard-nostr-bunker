"""The run loop with in-memory relays: approver choice and secret rotation."""

import asyncio
import functools
import itertools
import logging
import threading
from types import SimpleNamespace

import pytest
from relays import FakeRelay, StandInRelay

from keycard_nostr_bunker import cli, envelope
from keycard_nostr_bunker.cli import TerminalApprover, run
from keycard_nostr_bunker.config import Config
from keycard_nostr_bunker.identity import Identity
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


def test_no_card_signs_with_its_own_key(tmp_path, monkeypatch):
    seen = {}

    async def fake_run(cfg, identity, user):
        seen.update(transport=identity.bunker_key(), user=user)

    monkeypatch.setattr(cli, 'run', fake_run)
    assert cli.run_bunker(config(tmp_path), tmp_path / 'config.toml', no_card=True) == 0
    assert seen['user'].pubkey != seen['transport'].pubkey


def fake_open_card(monkeypatch, user, raises=None):
    """Make open_card return a session whose identity is user; the result records the run."""
    seen = SimpleNamespace(served=[], stopped=0)

    class Session:
        def stop(self):
            seen.stopped += 1

    async def fake_run(cfg, identity, user):
        assert not seen.stopped
        seen.served.append(user)
        if raises:
            raise raises

    monkeypatch.setattr(cli, 'open_card', lambda cfg, path, identity: (Session(), user))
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
    identity = Identity(cfg)
    transport = identity.make_bunker_key()
    relays = []
    factory = FakeRelay.factory(relays, failing)

    async def main():
        stop = asyncio.Event()
        task = asyncio.create_task(run(cfg, identity, USER, relay_factory=factory, stop=stop))
        while len(relays) < len(cfg.relay.urls):
            await asyncio.sleep(0)
        for make in events:
            await relays[0].on_request(make(transport), relays[0].url)
        stop.set()
        await task

    asyncio.run(main())
    assert all(r.started and r.stopped for r in relays)
    return transport, relays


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
            task = asyncio.create_task(run(cfg, identity, USER, stop=stop))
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


def test_in_a_terminal_the_prompt_decides(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', Stdin(tty=True))
    asked = []
    monkeypatch.setattr(TerminalApprover, '_ask',
                        lambda self, client, perms: asked.append(perms.describe()) or True)
    cfg = config(tmp_path, approve_clients=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(
        cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret, 'sign_event:1'])])
    assert answer(transport, b.published)['result'] == 'ack'
    assert asked == ['sign_event:1']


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

    def ask(self, client, perms):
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
    monkeypatch.setattr(TerminalApprover, '_ask', lambda self, client, perms: True)
    said = []
    monkeypatch.setattr(TerminalApprover, 'announce', lambda self, text: said.append(text))
    cfg = config(tmp_path, approve_clients=True, rotate_secret=True)
    secret = open_admission(cfg).secret
    transport, (a, b) = serve(cfg, [lambda t: request(t, 'connect', [t.pubkey.hex(), secret])])
    assert answer(transport, b.published)['result'] == 'ack'
    [text] = said
    assert open_admission(cfg).secret in text and text.strip().startswith('bunker://')
