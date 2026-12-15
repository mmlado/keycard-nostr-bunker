"""Two identities served from one card, through the run loop, as clients see them."""

import asyncio
import contextlib
import io
import json
import logging
from urllib.parse import parse_qs, urlsplit

import pytest
from relays import FakeRelay
from terminals import headless
from test_card import KEY_UID, PATH, PATH2, READER, SECKEY, SECKEY2, FakeCard

from keycard_nostr_bunker import cli, envelope, nip04, schnorr
from keycard_nostr_bunker.card import CardSession
from keycard_nostr_bunker.config import load_config
from keycard_nostr_bunker.identity import identities
from keycard_nostr_bunker.signer import SoftwareSigner

ALICE = SoftwareSigner((21).to_bytes(32, 'big'))
BOB = SoftwareSigner((22).to_bytes(32, 'big'))
PEER = SoftwareSigner((23).to_bytes(32, 'big'))
USER = schnorr.pubkey(SECKEY)
AGENT = schnorr.pubkey(SECKEY2)

AGENT_ENTRY = '[[identity]]\nname = "agent"\naccount = 1\nallowed_kinds = [1]\n'


def write_config(tmp_path, identity=AGENT_ENTRY):
    path = tmp_path / 'config.toml'
    path.write_text(f'[relay]\nurls = ["wss://a.example"]\n'
                    f'[keycard]\npin = "123456"\n'
                    f'[signer]\nkey_file = "{tmp_path}/state/signer.key"\n'
                    f'[signing]\npolicy = "allowed_kinds"\nallowed_kinds = [1, 7]\n'
                    f'[connection]\nrotate_secret = false\n{identity}')
    path.chmod(0o600)
    return path


def url_of(path, *option):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(['url', '-c', str(path), *option]) == 0
    parts = urlsplit(out.getvalue().strip())
    return bytes.fromhex(parts.netloc), parse_qs(parts.query)['secret'][0]


class Served:
    """The bunker of a config, run with a fake card; clients talk to it through one relay."""

    def __init__(self, path, cards):
        self.path, self.cards = path, cards
        self.relays: list[FakeRelay] = []
        self._ids = 0

    async def ask(self, bunker_key, client, method, *params):
        self._ids += 1
        request = envelope.seal({'id': str(self._ids), 'method': method, 'params': list(params)},
                                client, bunker_key.hex(), client.ecdh(bunker_key))
        relay = self.relays[0]
        before = len(relay.published)
        await relay.on_request(request, relay.url)
        for _ in range(500):
            if len(relay.published) > before:
                break
            await asyncio.sleep(0.01)
        [reply] = relay.published[before:]
        assert envelope.verify(reply) == bunker_key.hex()
        body = envelope.unseal(reply, client.ecdh(bunker_key))
        assert body['id'] == str(self._ids)
        return body['result'] if body['error'] is None else 'error: ' + body['error']

    async def sign(self, bunker_key, client, kind):
        result = await self.ask(bunker_key, client, 'sign_event',
                                {'kind': kind, 'content': 'hi', 'tags': [],
                                 'created_at': 1700000000})
        return json.loads(result) if not result.startswith('error') else result


@pytest.fixture
def serve(tmp_path, monkeypatch):
    """Run the bunker of a config until the test's coroutine returns."""
    for name in ('KEYCARD_NOSTR_BUNKER_PIN', 'CREDENTIALS_DIRECTORY'):
        monkeypatch.delenv(name, raising=False)

    def run(path, script, keys=None, readers=(READER,)):
        cfg = load_config(path)
        cards: list[FakeCard] = []

        def factory(cas, reader):
            cards.append(FakeCard((4, 0), cas, reader, keys=keys or {PATH: SECKEY, PATH2: SECKEY2}))
            return cards[-1]

        monkeypatch.setattr(cli, 'CardSession', lambda keycard, pin: CardSession(
            keycard, pin, factory, lambda: list(readers), None))
        every = identities(cfg)
        for identity in every:
            identity.make_bunker_key()
        session, users = cli.open_card(cfg, path, every, headless())
        served = Served(path, cards)

        async def main():
            stop = asyncio.Event()
            task = asyncio.create_task(cli.run(cfg, list(zip(every, users)),
                                               relay_factory=FakeRelay.factory(served.relays),
                                               stop=stop, terminal=headless()))
            while not served.relays:
                await asyncio.sleep(0)
            try:
                return await script(served)
            finally:
                stop.set()
                await task

        try:
            return asyncio.run(main())
        finally:
            session.stop()

    return run


async def connected(served):
    """Alice connects to the default identity and Bob to the agent, each with its own URL."""
    user_key, user_secret = url_of(served.path)
    agent_key, agent_secret = url_of(served.path, '--identity', 'agent')
    assert user_key != agent_key
    assert await served.ask(user_key, ALICE, 'connect', user_key.hex(), user_secret) == 'ack'
    assert await served.ask(agent_key, BOB, 'connect', agent_key.hex(), agent_secret) == 'ack'
    return user_key, agent_key


def test_each_client_gets_the_key_and_signatures_of_its_own_identity(tmp_path, serve):
    async def script(served):
        user_key, agent_key = await connected(served)
        assert await served.ask(user_key, ALICE, 'get_public_key') == USER.hex()
        assert await served.ask(agent_key, BOB, 'get_public_key') == AGENT.hex()
        for bunker_key, client, pubkey in ((user_key, ALICE, USER), (agent_key, BOB, AGENT)):
            event = await served.sign(bunker_key, client, 1)
            assert event['pubkey'] == pubkey.hex()
            assert schnorr.verify(pubkey, bytes.fromhex(event['id']), bytes.fromhex(event['sig']))
        assert [c for c in served.cards[0].calls if c[0] == 'verify_pin'] == [
            ('verify_pin', '123456')]
        assert len(served.cards) == 1

    serve(write_config(tmp_path), script)


def test_a_client_of_one_identity_gets_nothing_from_the_other(tmp_path, serve):
    async def script(served):
        user_key, agent_key = await connected(served)
        signs = len([c for c in served.cards[0].calls if c[0] == 'sign'])
        sealed = nip04.encrypt('hi', PEER.ecdh(AGENT))
        for method, params in (('get_public_key', ()), ('ping', ()),
                               ('nip04_encrypt', (PEER.pubkey.hex(), 'hi')),
                               ('nip44_encrypt', (PEER.pubkey.hex(), 'hi')),
                               ('nip04_decrypt', (PEER.pubkey.hex(), sealed)),
                               ('nip44_decrypt', (PEER.pubkey.hex(), 'AgAA'))):
            assert await served.ask(agent_key, ALICE, method, *params) == 'error: unauthorized'
            assert await served.ask(user_key, BOB, method, *params) == 'error: unauthorized'
        assert await served.sign(agent_key, ALICE, 1) == 'error: unauthorized'
        assert await served.sign(user_key, BOB, 1) == 'error: unauthorized'
        assert len([c for c in served.cards[0].calls if c[0] == 'sign']) == signs
        assert not [c for c in served.cards[0].calls if c[0] == 'ecdh']

    serve(write_config(tmp_path), script)


def test_the_same_peer_gets_another_shared_secret_from_each_identity(tmp_path, serve):
    async def script(served):
        user_key, agent_key = await connected(served)
        peer = PEER.pubkey.hex()
        first = await served.ask(user_key, ALICE, 'nip04_encrypt', peer, 'hi')
        # The default identity's result is cached for this peer now; the agent must not get it.
        second = await served.ask(agent_key, BOB, 'nip04_encrypt', peer, 'hi')
        third = await served.ask(agent_key, BOB, 'nip04_encrypt', peer, 'hi')
        assert nip04.decrypt(first, PEER.ecdh(USER)) == 'hi'
        assert nip04.decrypt(second, PEER.ecdh(AGENT)) == 'hi'
        assert nip04.decrypt(third, PEER.ecdh(AGENT)) == 'hi'
        assert PEER.ecdh(USER) != PEER.ecdh(AGENT)
        assert len([c for c in served.cards[0].calls if c[0] == 'ecdh']) == 2

    serve(write_config(tmp_path), script)


def test_an_identity_with_its_own_policy_refuses_a_kind_the_other_signs(tmp_path, serve):
    async def script(served):
        user_key, agent_key = await connected(served)
        assert (await served.sign(user_key, ALICE, 7))['kind'] == 7
        assert await served.sign(agent_key, BOB, 7) == \
            'error: kind 7 is not in allowed_kinds'
        assert (await served.sign(agent_key, BOB, 1))['kind'] == 1

    serve(write_config(tmp_path), script)


def test_identities_that_take_the_kinds_of_signing_name_that_setting(tmp_path, serve):
    entry = '[[identity]]\nname = "agent"\naccount = 1\npolicy = "allowed_kinds"\n'

    async def script(served):
        user_key, agent_key = await connected(served)
        for key, peer in ((user_key, ALICE), (agent_key, BOB)):
            assert await served.sign(key, peer, 3) == \
                'error: kind 3 is not in signing.allowed_kinds'
        assert (await served.sign(agent_key, BOB, 7))['kind'] == 7

    serve(write_config(tmp_path, entry), script)


@pytest.mark.parametrize('wrong', ['default', 'agent'])
def test_a_card_whose_key_at_either_path_is_not_the_remembered_one_is_refused(
        tmp_path, serve, caplog, wrong):
    path = write_config(tmp_path)
    cfg = load_config(path)
    remembered = {i.name: i.state.user_pubkey for i in identities(cfg)}
    other = schnorr.pubkey((9).to_bytes(32, 'big'))
    for name, pubkey in (('default', USER), ('agent', AGENT)):
        remembered[name].parent.mkdir(parents=True, exist_ok=True)
        remembered[name].write_text(f'{(other if name == wrong else pubkey).hex()}\n'
                                    f'{KEY_UID.hex()}\n')

    async def script(served):
        user_key, agent_key = await connected(served)
        refused = 'error: Keycard refused: the key on the card is not the known user key'
        assert await served.sign(user_key, ALICE, 1) == refused
        assert await served.sign(agent_key, BOB, 1) == refused

    serve(path, script)
    assert f'the account or key path of identity {wrong} ' in caplog.text
    assert f'delete {remembered[wrong]}' in caplog.text
    assert remembered[wrong].read_text() == f'{other.hex()}\n{KEY_UID.hex()}\n'


def test_a_card_that_both_identities_do_not_know_names_both_files(tmp_path, serve, caplog):
    path = write_config(tmp_path)
    files = [i.state.user_pubkey for i in identities(load_config(path))]
    for file, pubkey in zip(files, (USER, AGENT)):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f'{pubkey.hex()}\n{"02" * 32}\n')

    async def script(served):
        await connected(served)
        assert not [c for c in served.cards[0].calls if c[0] == 'verify_pin']

    serve(path, script)
    assert f'after loading a new key, delete {files[0]}, {files[1]}' in caplog.text


def test_the_log_says_which_identity_each_line_is_about(tmp_path, serve, caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker')

    async def script(served):
        user_key, agent_key = await connected(served)
        await served.ask(agent_key, BOB, 'ping')

    serve(write_config(tmp_path), script)
    for line in ('[default] Admitted clients: 0', '[agent] Admitted clients: 0',
                 '[agent] Bunker ready; run "keycard-nostr-bunker url --identity agent" to show '
                 'the bunker URL',
                 '[default] Bunker ready; run "keycard-nostr-bunker url --identity default" to '
                 'show the bunker URL',
                 f'[agent] client {BOB.pubkey.hex()} admitted, requested: nothing listed',
                 '[agent] NIP-46 connect -> ok', '[agent] NIP-46 ping -> ok'):
        assert line in caplog.messages, line


@pytest.mark.parametrize('identity', ['', AGENT_ENTRY], ids=['alone', 'with-an-agent'])
def test_the_state_of_an_earlier_version_serves_the_same_npub_to_the_same_clients(
        tmp_path, serve, identity):
    """What the bunker wrote before identities existed: one state directory, one user key."""
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    bunker_key = SoftwareSigner((31).to_bytes(32, 'big'))
    (state / 'signer.key').write_text(bunker_key.seckey.hex() + '\n')
    (state / 'clients').write_text(f'{ALICE.pubkey.hex()} 1700000000 wss://a.example\n')
    (state / 'user.pubkey').write_text(f'{USER.hex()}\n{KEY_UID.hex()}\n')
    (state / 'secret').write_text('kept\n')
    path = write_config(tmp_path, identity)

    async def script(served):
        key, secret = url_of(path)
        assert (key, secret) == (bunker_key.pubkey, 'kept')
        assert await served.ask(key, ALICE, 'get_public_key') == USER.hex()
        assert await served.sign(key, ALICE, 1) == 'error: Keycard not present'

    serve(path, script, readers=())
