import json
import logging
import os
import re
import time

import pytest

from keycard_nostr_bunker import envelope, nip01, nip04, nip44, schnorr
from keycard_nostr_bunker.admission import Admission, defer
from keycard_nostr_bunker.config import SigningConfig
from keycard_nostr_bunker.envelope import KIND
from keycard_nostr_bunker.nip46 import Bunker, Router
from keycard_nostr_bunker.replay import WINDOW, ReplayWindow
from keycard_nostr_bunker.signer import SignerUnavailable, SoftwareSigner
from keycard_nostr_bunker.state import StateDir
from test_admission import DAMAGED, TWO, utf8_only
from test_replay import BEYOND_FLOAT

TRANSPORT = SoftwareSigner((1).to_bytes(32, 'big'))
USER = SoftwareSigner((3).to_bytes(32, 'big'))
CLIENT = SoftwareSigner((2).to_bytes(32, 'big'))
THIRD_PARTY = SoftwareSigner((5).to_bytes(32, 'big'))
SECRET = 's3cret'
ALL = SigningConfig('all', [])

_counter = 0


def shared_with_bunker(client=CLIENT):
    return client.ecdh(TRANSPORT.pubkey)


def raw_event(plaintext, client=CLIENT, created_at=None):
    """A request whose body is any text: for messages the envelope would never build."""
    content = nip44.encrypt(plaintext, nip44.conversation_key(shared_with_bunker(client)))
    return nip01.finalize_event(
        {'kind': KIND, 'tags': [['p', TRANSPORT.pubkey.hex()]], 'content': content,
         'created_at': created_at or int(time.time())},
        client.pubkey.hex(), client.sign)


def request(method, params, legacy=False, client=CLIENT, created_at=None):
    global _counter
    _counter += 1
    return envelope.seal({'id': f'req-{_counter}', 'method': method, 'params': params}, client,
                         TRANSPORT.pubkey.hex(), shared_with_bunker(client), legacy, created_at)


def decrypt_reply(reply, legacy=False, client=CLIENT):
    assert envelope.verify(reply) == TRANSPORT.pubkey.hex()
    assert reply['tags'] == [['p', client.pubkey.hex()]]
    assert envelope.is_legacy(reply) is legacy
    return envelope.unseal(reply, shared_with_bunker(client))


def bunker(policy='all', kinds=(), authorized=True, user=USER, replay=None, **admission):
    """A bunker whose client is admitted through the config unless authorized is False."""
    admission.setdefault('secret', SECRET)
    if authorized:
        admission.setdefault('authorized', [CLIENT.pubkey.hex()])
    return Bunker(TRANSPORT, user, SigningConfig(policy, list(kinds)), Admission(None, **admission),
                  replay)


def call(method, params, b=None, legacy=False):
    b = b or bunker()
    return decrypt_reply(b.handle(request(method, params, legacy), 'wss://test'), legacy)


def test_connect_with_the_secret_admits_the_client():
    b = bunker(authorized=False)
    assert call('ping', [], b)['error'] == 'unauthorized'
    r = call('connect', [TRANSPORT.pubkey.hex(), SECRET], b)
    assert r['result'] == 'ack' and r['error'] is None
    assert b.admission.admitted(CLIENT.pubkey.hex())
    assert call('ping', [], b)['result'] == 'pong'


def test_connect_with_a_wrong_or_missing_secret_is_refused():
    b = bunker(authorized=False)
    assert call('connect', [TRANSPORT.pubkey.hex(), 'wrong'], b)['error'] == 'invalid secret'
    assert call('connect', [TRANSPORT.pubkey.hex()], b)['error'] == 'invalid secret'
    assert call('connect', [TRANSPORT.pubkey.hex(), None], b)['error'] == 'invalid secret'


def test_admitted_client_reconnects_without_the_secret():
    assert call('connect', [TRANSPORT.pubkey.hex()])['result'] == 'ack'


def test_connect_waiting_for_approval():
    b = bunker(authorized=False, approver=defer)
    assert call('connect', [TRANSPORT.pubkey.hex(), SECRET], b)['error'] == 'pending approval'
    assert call('ping', [], b)['error'] == 'unauthorized'


def sign(b, kind):
    return call('sign_event', [{'kind': kind, 'content': '', 'created_at': 1700000000}], b)


def test_requested_permissions_do_not_limit_the_client():
    b = bunker(authorized=False)
    call('connect', [TRANSPORT.pubkey.hex(), SECRET, 'sign_event:22242,nip44_encrypt'], b)
    assert sign(b, 1)['error'] is None
    peer = THIRD_PARTY.pubkey.hex()
    sealed = call('nip44_encrypt', [peer, 'note'], b)['result']
    assert call('nip44_decrypt', [peer, sealed], b)['result'] == 'note'
    sealed = call('nip04_encrypt', [peer, 'old'], b)['result']
    assert call('nip04_decrypt', [peer, sealed], b)['result'] == 'old'


def test_signing_policy_decides_for_every_client():
    b = bunker('allowed_kinds', [1, 7], authorized=False)
    call('connect', [TRANSPORT.pubkey.hex(), SECRET, 'sign_event:3'], b)
    assert sign(b, 7)['error'] is None
    assert sign(b, 3)['error'] == 'kind 3 is not in signing.allowed_kinds'


@pytest.mark.parametrize('setting', ['allowed_kinds', 'signing.allowed_kinds'])
def test_a_refused_kind_names_the_setting_its_kinds_come_from(setting):
    b = Bunker(TRANSPORT, USER, SigningConfig('allowed_kinds', [1]),
               Admission(None, secret=SECRET, authorized=[CLIENT.pubkey.hex()]),
               kinds_setting=setting)
    assert sign(b, 3)['error'] == f'kind 3 is not in {setting}'


def test_get_public_key():
    assert call('get_public_key', [])['result'] == USER.pubkey.hex()


def test_ping():
    assert call('ping', [])['result'] == 'pong'


@pytest.mark.parametrize('stringified', [False, True])
def test_sign_event(stringified):
    unsigned = {'kind': 1, 'content': 'hello', 'tags': [['t', 'x']], 'created_at': 1700000000}
    param = json.dumps(unsigned) if stringified else unsigned
    r = call('sign_event', [param])
    assert r['error'] is None
    signed = json.loads(r['result'])
    assert signed['pubkey'] == USER.pubkey.hex()
    assert signed['content'] == 'hello' and signed['tags'] == [['t', 'x']]
    assert schnorr.verify(USER.pubkey, bytes.fromhex(signed['id']), bytes.fromhex(signed['sig']))


def test_policy_allows_listed_kind():
    b = bunker('allowed_kinds', [0, 1])
    r = call('sign_event', [{'kind': 1, 'content': '', 'created_at': 1700000000}], b)
    assert r['error'] is None


def test_policy_rejects_other_kind():
    b = bunker('allowed_kinds', [0, 1])
    r = call('sign_event', [{'kind': 4, 'content': '', 'created_at': 1700000000}], b)
    assert r['result'] == '' and r['error'] == 'kind 4 is not in signing.allowed_kinds'


def test_log_names_the_signed_kind(caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.nip46')
    b = bunker('allowed_kinds', [1])
    call('sign_event', [{'kind': 1, 'content': '', 'created_at': 1700000000}], b)
    call('sign_event', [json.dumps({'kind': 22242, 'content': '', 'created_at': 1700000000})], b)
    call('sign_event', ['not json'], b)
    assert [m for m in caplog.messages if '->' in m] == [
        'NIP-46 sign_event kind 1 -> ok',
        'NIP-46 sign_event kind 22242 -> kind 22242 is not in signing.allowed_kinds',
        'NIP-46 sign_event -> sign_event failed: Expecting value: line 1 column 1 (char 0)']


BAD_KIND = 'kind must be an integer from 0 to 65535'
NO_KIND = object()
NOT_KINDS = [-1, 65536, int('9' * 4300), 1e308, 1.0, 1.9, True, False, 0.5,
             '1', ' 7 ', '+7', '\u0667', 'x' * 300,
             float('inf'), float('-inf'), float('nan'), None, [1], {}, NO_KIND]


def unsigned_with(kind):
    unsigned = {'content': '', 'created_at': 1700000000}
    if kind is not NO_KIND:
        unsigned['kind'] = kind
    return unsigned


@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.parametrize('policy,kinds', [('all', []), ('allowed_kinds', [0, 1])])
def test_a_kind_that_is_not_an_integer_from_0_to_65535_is_refused(caplog, policy, kinds, legacy):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.nip46')
    user = SignCounter()
    b = bunker(policy, kinds, user=user)
    for kind in NOT_KINDS:
        r = call('sign_event', [unsigned_with(kind)], b, legacy)
        assert (r['result'], r['error']) == ('', BAD_KIND)
    assert user.signed == 0
    assert caplog.messages == [f'NIP-46 sign_event -> {BAD_KIND}'] * len(NOT_KINDS)
    assert not [r for r in caplog.records if r.exc_info]


@pytest.mark.parametrize('legacy', [False, True])
def test_a_listed_kind_outside_0_to_65535_is_refused(legacy):
    user = SignCounter()
    b = bunker('allowed_kinds', [70000], user=user)
    r = call('sign_event', [unsigned_with(70000)], b, legacy)
    assert (r['result'], r['error'], user.signed) == ('', BAD_KIND, 0)


@pytest.mark.parametrize('kind', [0, 65535])
def test_the_kinds_0_and_65535_are_signed(kind):
    r = call('sign_event', [unsigned_with(kind)])
    assert r['error'] is None and json.loads(r['result'])['kind'] == kind


def test_nip44_encrypt_decrypt():
    peer = THIRD_PARTY.pubkey.hex()
    ciphertext = call('nip44_encrypt', [peer, 'secret note'])['result']
    key = nip44.conversation_key(THIRD_PARTY.ecdh(USER.pubkey))
    assert nip44.decrypt(ciphertext, key) == 'secret note'
    incoming = nip44.encrypt('reply', key)
    assert call('nip44_decrypt', [peer, incoming])['result'] == 'reply'


def test_nip04_encrypt_decrypt():
    peer = THIRD_PARTY.pubkey.hex()
    ciphertext = call('nip04_encrypt', [peer, 'old style'])['result']
    shared = THIRD_PARTY.ecdh(USER.pubkey)
    assert nip04.decrypt(ciphertext, shared) == 'old style'
    assert call('nip04_decrypt', [peer, nip04.encrypt('back', shared)])['result'] == 'back'


def test_invalid_peer_pubkey():
    assert call('nip44_encrypt', ['zz', 'x'])['error'] == 'invalid peer pubkey'
    assert call('nip04_encrypt', [5, 'x'])['error'] == 'invalid peer pubkey'


def test_missing_param():
    assert 'missing parameter' in call('nip44_encrypt', [THIRD_PARTY.pubkey.hex()])['error']


def test_params_not_a_list_is_treated_as_empty():
    body = json.dumps({'id': 'r', 'method': 'ping', 'params': 'x'})
    r = decrypt_reply(bunker().handle(raw_event(body)))
    assert r['result'] == 'pong'


def test_unknown_method():
    assert 'unsupported method' in call('delete_account', [])['error']


@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.parametrize('authorized', [True, False])
def test_a_long_method_is_cut_in_the_log_and_in_the_error(caplog, authorized, legacy):
    caplog.set_level(logging.DEBUG, logger='keycard_nostr_bunker.nip46')
    reply = bunker(authorized=authorized).handle(request('m' * 60000, [], legacy), 'wss://test')
    assert len(json.dumps(reply)) < 2048
    shown = 'm' * 32 + '...'
    error = f'unsupported method: {shown}' if authorized else 'unauthorized'
    assert decrypt_reply(reply, legacy)['error'] == error
    assert f'NIP-46 {shown} -> {error}' in caplog.messages
    assert max(map(len, caplog.messages)) < 200


def test_a_long_method_is_cut_in_the_warning_on_a_reply_too_big_to_encrypt(caplog):
    caplog.set_level(logging.WARNING, logger='keycard_nostr_bunker.nip46')
    # 1E15 comes back as 1000000000000000.0, so the reply outgrows the request.
    ids = ','.join(['1E15'] * 6000)
    body = f'{{"id": [{ids}], "method": "{"m" * 30000}", "params": []}}'
    assert bunker().handle(raw_event(body)) is None
    [warning] = [m for m in caplog.messages if 'cannot encrypt' in m]
    assert warning.startswith(f'NIP-46 {"m" * 32}...: cannot encrypt the reply')
    assert len(warning) < 200


def test_an_unknown_method_of_up_to_32_characters_is_logged_and_answered_whole(caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.nip46')
    method = 'x' * 32
    assert call(method, [])['error'] == f'unsupported method: {method}'
    assert caplog.messages == [f'NIP-46 {method} -> unsupported method: {method}']


def test_legacy_nip04_transport():
    assert call('ping', [], legacy=True)['result'] == 'pong'


def test_duplicate_event_ignored():
    b = bunker()
    event = request('ping', [])
    assert b.handle(event) is not None
    assert b.handle(event) is None


def test_seen_events_survive_a_restart(tmp_path):
    path = tmp_path / 'seen'
    event = request('ping', [])
    first = bunker(replay=ReplayWindow(path))
    assert first.handle(event) is not None
    second = bunker(replay=ReplayWindow(path))
    assert second.handle(event) is None
    assert second.handle(request('ping', [])) is not None


def test_undecryptable_event_ignored():
    event = envelope.seal({}, CLIENT, TRANSPORT.pubkey.hex(), bytes(32))
    assert bunker().handle(event) is None


def test_other_kind_ignored():
    event = request('ping', [])
    event['kind'] = 1
    assert bunker().handle(event) is None


def test_non_object_body_ignored():
    b = bunker()
    assert b.handle(raw_event('[]')) is None
    assert call('ping', [], b)['result'] == 'pong'


def test_a_reply_over_the_size_limit_becomes_an_error():
    # Base64 of a ciphertext is a third longer than the text, so this reply outgrows its request.
    r = call('nip44_encrypt', [THIRD_PARTY.pubkey.hex(), 'x' * 50000])
    assert r['result'] == ''
    assert r['error'] == 'nip44_encrypt failed: reply exceeds the NIP-44 size limit'


CJK = '漢'
EMOJI = '\U0001f600'
TOO_BIG = 'sign_event failed: reply exceeds the NIP-44 size limit'


class SignCounter(SoftwareSigner):
    """The user key, counting the digests it signs."""

    def __init__(self):
        super().__init__((3).to_bytes(32, 'big'))
        self.signed = 0

    def sign(self, digest):
        self.signed += 1
        return super().sign(digest)


def utf8_request(body):
    """A request as clients send it, built without the bunker's own envelope."""
    text = json.dumps(body, ensure_ascii=False)
    return raw_event(re.sub('[\ud800-\udfff]', lambda m: f'\\u{ord(m.group()):04x}', text))


def sign_request(content):
    return {'id': 'big', 'method': 'sign_event',
            'params': [{'kind': 1, 'content': content, 'created_at': 1700000000}]}


def reply_text(reply):
    return nip44.decrypt(reply['content'], nip44.conversation_key(shared_with_bunker()))


@pytest.mark.parametrize('content', [CJK * 20000, EMOJI * 15000], ids=['cjk', 'emoji'])
def test_sign_event_carries_non_ascii_content_as_utf8(content):
    r = decrypt_reply(bunker().handle(utf8_request(sign_request(content))))
    assert r['error'] is None
    signed = json.loads(r['result'])
    assert signed['content'] == content
    assert nip01.event_id(signed['pubkey'], signed['created_at'], signed['kind'], signed['tags'],
                          signed['content']).hex() == signed['id']
    assert schnorr.verify(USER.pubkey, bytes.fromhex(signed['id']), bytes.fromhex(signed['sig']))


@pytest.mark.parametrize('method', ['nip44_decrypt', 'nip04_decrypt'])
def test_a_decrypted_text_of_13000_cjk_characters_is_returned(method):
    text = CJK * 13000
    shared = THIRD_PARTY.ecdh(USER.pubkey)
    ciphertext = (nip44.encrypt(text, nip44.conversation_key(shared)) if method == 'nip44_decrypt'
                  else nip04.encrypt(text, shared))
    r = call(method, [THIRD_PARTY.pubkey.hex(), ciphertext])
    assert r['error'] is None and r['result'] == text


def reply_size(content, request_id):
    """Bytes of the reply to a sign_event of content, counted without envelope.dumps."""
    event = nip01.finalize_event({'kind': 1, 'content': content, 'created_at': 1700000000},
                                 USER.pubkey.hex(), USER.sign)
    result = json.dumps(event, separators=(',', ':'), ensure_ascii=False)
    body = json.dumps({'id': request_id, 'result': result, 'error': None}, ensure_ascii=False)
    surrogates = sum(1 for ch in request_id if '\ud800' <= ch <= '\udfff')
    # A lone surrogate goes out as a 6-byte escape, where surrogatepass counts 3.
    return len(body.encode('utf-8', 'surrogatepass')) + 3 * surrogates


@pytest.mark.parametrize('unit,request_id', [
    ('a', 'big'), (CJK, 'big'), (EMOJI, 'big'), ('"', 'big'), ('a', '\ud800' * 100)],
    ids=['ascii', 'cjk', 'emoji', 'quote', 'surrogate-id'])
def test_sign_event_is_refused_before_signing_when_its_reply_cannot_fit(unit, request_id):
    def size(content):
        return reply_size(content, request_id)

    units = (65535 - size('')) // (size(unit) - size(''))
    largest = unit * units + 'a' * (65535 - size(unit * units))
    assert size(largest) == 65535
    user = SignCounter()
    for content, error in ((largest, None), (largest + 'a', TOO_BIG), (largest + unit, TOO_BIG)):
        request = dict(sign_request(content), id=request_id)
        r = decrypt_reply(bunker(user=user).handle(utf8_request(request)))
        assert r['id'] == request_id and r['error'] == error
    assert user.signed == 1


def test_nip04_transport_has_no_size_limit():
    user = SignCounter()
    content = CJK * 30000
    r = call('sign_event', [{'kind': 1, 'content': content, 'created_at': 1700000000}],
             bunker(user=user), legacy=True)
    assert r['error'] is None and json.loads(r['result'])['content'] == content
    assert user.signed == 1


def test_a_lone_surrogate_in_the_id_is_answered(caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.nip46')
    reply = bunker().handle(raw_event('{"id": "\\ud800", "method": "ping", "params": []}'))
    assert json.loads(reply_text(reply)) == {'id': '\ud800', 'result': 'pong', 'error': None}
    assert not [m for m in caplog.messages if 'size limit' in m or 'cannot encrypt' in m]


def test_a_lone_surrogate_in_the_method_is_answered():
    reply = bunker().handle(raw_event('{"id": "r", "method": "x\\udc00", "params": []}'))
    assert json.loads(reply_text(reply)) == {
        'id': 'r', 'result': '', 'error': 'unsupported method: x\udc00'}


def test_a_reply_writes_text_as_utf8_and_only_a_lone_surrogate_escaped():
    body = json.dumps(sign_request(CJK + EMOJI), ensure_ascii=False)
    text = reply_text(bunker().handle(raw_event(body.replace('"big"', '"\\ud800"'))))
    assert CJK in text and EMOJI in text and '"\\ud800"' in text


def test_an_event_that_fails_verification_is_dropped():
    b = bunker()
    good = request('ping', [])
    assert b.handle(dict(good, sig='00' * 64)) is None
    assert b.handle(good) is not None


def test_stale_or_future_events_are_rejected():
    b = bunker()
    now = int(time.time())
    assert b.handle(request('ping', [], created_at=now - WINDOW - 5)) is None
    assert b.handle(request('ping', [], created_at=now + WINDOW + 5)) is None
    assert b.handle(request('ping', [], created_at=now - WINDOW + 5)) is not None


@pytest.mark.parametrize('authorized', [True, False], ids=['admitted', 'never seen'])
def test_a_created_at_beyond_a_float_is_rejected_with_one_warning(caplog, authorized):
    caplog.set_level(logging.DEBUG)
    b = bunker(authorized=authorized)
    for created_at in BEYOND_FLOAT:
        assert b.handle(request('ping', [], created_at=created_at)) is None
    assert [r.levelno for r in caplog.records] == [logging.WARNING] * len(BEYOND_FLOAT)
    for record in caplog.records:
        assert 'NIP-46 rejected event: created_at' in record.getMessage() and not record.exc_info


def test_an_error_from_the_seen_file_is_not_taken_for_a_bad_event(tmp_path):
    (tmp_path / 'file').write_text('')
    b = bunker(replay=ReplayWindow(tmp_path / 'file' / 'seen'))
    with pytest.raises(OSError):
        b.handle(request('ping', []))


def test_transport_cache_only_for_admitted_clients():
    b = bunker(authorized=False)
    call('ping', [], b)
    assert b._transport_shared == {}
    call('connect', [TRANSPORT.pubkey.hex(), SECRET], b)
    call('ping', [], b)
    assert list(b._transport_shared) == [CLIENT.pubkey.hex()]


class CountingSigner(SoftwareSigner):
    calls = 0

    def ecdh(self, peer):
        CountingSigner.calls += 1
        return super().ecdh(peer)


def test_user_ecdh_is_not_cached_by_the_bunker():
    user = CountingSigner((3).to_bytes(32, 'big'))
    b = bunker(user=user)
    for _ in range(2):
        call('nip44_encrypt', [THIRD_PARTY.pubkey.hex(), 'x'], b)
    assert CountingSigner.calls == 2


class AbsentSigner:
    pubkey = USER.pubkey

    def sign(self, digest):
        raise SignerUnavailable('Keycard not present')

    def ecdh(self, peer):
        raise SignerUnavailable('Keycard not present')


def test_signer_unavailable_is_reported_to_client():
    b = bunker(user=AbsentSigner())
    assert call('get_public_key', [], b)['result'] == USER.pubkey.hex()
    r = call('sign_event', [{'kind': 1, 'content': '', 'created_at': 1700000000}], b)
    assert r == {'id': r['id'], 'result': '', 'error': 'Keycard not present'}
    r = call('nip44_encrypt', [THIRD_PARTY.pubkey.hex(), 'x'], b)
    assert r['error'] == 'Keycard not present'


def test_strangers_do_not_reach_the_seen_file_or_crowd_out_known_clients(tmp_path):
    path = tmp_path / 'seen'
    b = bunker(replay=ReplayWindow(path, limit=5))
    known = request('ping', [])
    assert b.handle(known) is not None
    for _ in range(20):
        stranger = SoftwareSigner.generate()
        reply = b.handle(request('ping', [], client=stranger))
        assert decrypt_reply(reply, client=stranger)['error'] == 'unauthorized'
    assert b.handle(known) is None
    assert path.read_text() == f"{known['id']} {known['created_at']} {CLIENT.pubkey.hex()}\n"


@pytest.mark.parametrize('approver', [None, defer], ids=['admitted', 'waiting for approval'])
def test_a_known_client_cannot_crowd_out_another_client_s_requests(tmp_path, approver):
    path = tmp_path / 'seen'
    b = bunker(replay=ReplayWindow(path, limit=5), approver=approver)
    served = request('ping', [])
    assert b.handle(served) is not None
    flooder = SoftwareSigner.generate()
    b.handle(request('connect', [TRANSPORT.pubkey.hex(), SECRET], client=flooder))
    assert b.admission.known(flooder.pubkey.hex())
    assert b.admission.admitted(flooder.pubkey.hex()) is (approver is None)
    for _ in range(20):
        assert b.handle(request('ping', [], client=flooder)) is not None
    assert b.handle(served) is None
    assert bunker(replay=ReplayWindow(path, limit=5)).handle(served) is None


def test_a_request_sent_while_waiting_for_approval_is_not_served_after_a_restart(tmp_path):
    path = tmp_path / 'seen'
    b = bunker(authorized=False, approver=defer, replay=ReplayWindow(path))
    connect = request('connect', [TRANSPORT.pubkey.hex(), SECRET])
    assert decrypt_reply(b.handle(connect))['error'] == 'pending approval'
    waiting = request('ping', [])
    assert decrypt_reply(b.handle(waiting))['error'] == 'unauthorized'
    assert path.read_text() == f"{waiting['id']} {waiting['created_at']} {CLIENT.pubkey.hex()}\n"
    assert bunker(replay=ReplayWindow(path)).handle(waiting) is None


def test_a_strangers_replayed_connect_is_dropped():
    b = bunker(authorized=False, approver=defer)
    stranger_connect = request('connect', [TRANSPORT.pubkey.hex(), SECRET])
    assert decrypt_reply(b.handle(stranger_connect))['error'] == 'pending approval'
    assert b.handle(stranger_connect) is None


AGENT_KEY = SoftwareSigner((9).to_bytes(32, 'big'))
AGENT = SoftwareSigner((11).to_bytes(32, 'big'))


def request_to(transport, method, params, tags=None, client=CLIENT):
    body = json.dumps({'id': method, 'method': method, 'params': params})
    content = nip44.encrypt(body, nip44.conversation_key(client.ecdh(transport.pubkey)))
    tags = [['p', transport.pubkey.hex()]] if tags is None else tags
    return nip01.finalize_event({'kind': KIND, 'tags': tags, 'content': content,
                                 'created_at': int(time.time())},
                                client.pubkey.hex(), client.sign)


def reply_from(transport, reply, client=CLIENT):
    assert envelope.verify(reply) == transport.pubkey.hex()
    return envelope.unseal(reply, client.ecdh(transport.pubkey))


def two_bunkers(name=''):
    """The default identity and an agent, each with a bunker key, sharing one replay window."""
    replay = ReplayWindow()
    authorized = {'secret': SECRET, 'authorized': [CLIENT.pubkey.hex()]}
    default = Bunker(TRANSPORT, USER, ALL, Admission(None, **authorized), replay, name)
    agent = Bunker(AGENT_KEY, AGENT, ALL, Admission(None, **authorized), replay,
                   'agent' if name else '')
    return Router([default, agent])


def test_each_request_goes_to_the_identity_its_p_tag_names():
    router = two_bunkers()
    assert router.bunker_keys == [TRANSPORT.pubkey.hex(), AGENT_KEY.pubkey.hex()]
    for transport, user in ((TRANSPORT, USER), (AGENT_KEY, AGENT)):
        reply = router.handle(request_to(transport, 'get_public_key', []), 'wss://test')
        assert reply_from(transport, reply)['result'] == user.pubkey.hex()


def test_the_first_p_tag_naming_a_bunker_key_decides():
    router = two_bunkers()
    stranger = SoftwareSigner((13).to_bytes(32, 'big')).pubkey.hex()
    tags = [['e', TRANSPORT.pubkey.hex()], ['p', stranger], ['p', AGENT_KEY.pubkey.hex()],
            ['p', TRANSPORT.pubkey.hex()]]
    reply = router.handle(request_to(AGENT_KEY, 'get_public_key', [], tags), 'wss://test')
    assert reply_from(AGENT_KEY, reply)['result'] == AGENT.pubkey.hex()


@pytest.mark.parametrize('tags', [
    [], [['p']], [['p', 'ab' * 32]], [['p', ['x']]], [['e', TRANSPORT.pubkey.hex()]],
    [['P', TRANSPORT.pubkey.hex()]], [['p', TRANSPORT.pubkey.hex().upper()]], 'p', [None],
])
def test_an_event_naming_no_bunker_key_gets_no_reply(tags, caplog):
    caplog.set_level(logging.DEBUG, logger='keycard_nostr_bunker.nip46')
    event = request_to(TRANSPORT, 'get_public_key', [], tags)
    assert two_bunkers().handle(event, 'wss://test') is None
    assert caplog.messages == ['NIP-46 event names no bunker key of ours']


def test_an_event_without_tags_gets_no_reply():
    event = request_to(TRANSPORT, 'get_public_key', [])
    del event['tags']
    assert two_bunkers().handle(event, 'wss://test') is None


def test_with_a_name_each_log_line_says_whose_it_is(caplog):
    caplog.set_level(logging.INFO, logger='keycard_nostr_bunker.nip46')
    router = two_bunkers(name='default')
    router.handle(request_to(TRANSPORT, 'get_public_key', []), 'wss://test')
    router.handle(request_to(AGENT_KEY, 'ping', []), 'wss://test')
    stranger = SoftwareSigner((13).to_bytes(32, 'big'))
    router.handle(request_to(AGENT_KEY, 'ping', [], client=stranger), 'wss://test')
    assert caplog.messages == ['[default] NIP-46 get_public_key -> ok',
                               '[agent] NIP-46 ping -> ok',
                               f'[agent] NIP-46 ping from unauthorized {stranger.pubkey.hex()}',
                               '[agent] NIP-46 ping -> unauthorized']


def test_with_a_name_each_warning_says_whose_it_is(caplog):
    class Broken(SoftwareSigner):
        def sign(self, digest):
            raise RuntimeError('boom')

    admission = Admission(None, secret=SECRET, authorized=[CLIENT.pubkey.hex()])
    router = Router([Bunker(AGENT_KEY, Broken((11).to_bytes(32, 'big')), ALL, admission,
                            ReplayWindow(), label='agent')])
    forged = request_to(AGENT_KEY, 'ping', [])
    forged['content'] = forged['content'][:-4] + 'AAAA'
    garbled = nip01.finalize_event({'kind': KIND, 'tags': [['p', AGENT_KEY.pubkey.hex()]],
                                    'content': 'not nip44', 'created_at': int(time.time())},
                                   CLIENT.pubkey.hex(), CLIENT.sign)
    unsigned = {'kind': 1, 'content': '', 'tags': [], 'created_at': 1700000000}
    for event in (forged, garbled, request_to(AGENT_KEY, 'sign_event', [json.dumps(unsigned)])):
        router.handle(event, 'wss://test')
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert [m.split(':')[0] for m in warned] == [
        '[agent] NIP-46 rejected event', f'[agent] NIP-46 bad request from {CLIENT.pubkey.hex()}',
        '[agent] NIP-46 sign_event failed']


def test_two_bunkers_with_one_bunker_key_are_refused():
    replay = ReplayWindow()
    admission = Admission(None, secret=SECRET)
    with pytest.raises(ValueError, match='same bunker key'):
        Router([Bunker(TRANSPORT, USER, ALL, admission, replay),
                Bunker(TRANSPORT, AGENT, ALL, admission, replay)])


def admitted_through_connect(tmp_path):
    """A bunker on a state directory, with CLIENT in its `clients` file."""
    admission = Admission(StateDir(tmp_path))
    b = Bunker(TRANSPORT, USER, ALL, admission, None)
    assert call('connect', [TRANSPORT.pubkey.hex(), admission.secret], b)['result'] == 'ack'
    return b


def ping(b, client=CLIENT):
    reply = b.handle(request('ping', [], client=client), 'wss://test')
    assert reply is not None
    return decrypt_reply(reply, client=client)


def replace(path, content):
    # Renamed into place: a new inode makes the bunker read the file again in the same tick.
    new = path.with_name('edited')
    new.write_bytes(content)
    os.replace(new, path)


@utf8_only
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_a_damaged_line_put_into_clients_changes_nothing_for_a_served_client(
        tmp_path, emitted, case):
    b = admitted_through_connect(tmp_path)
    emitted()
    assert ping(b)['result'] == 'pong'
    usual = emitted()
    clients = StateDir(tmp_path).clients
    replace(clients, clients.read_bytes() + case.raw + b'\n')
    assert ping(b)['result'] == 'pong'
    assert emitted() == usual and usual[0]


@utf8_only
def test_a_client_is_served_when_its_own_line_holds_digits_that_int_refuses(tmp_path):
    b = admitted_through_connect(tmp_path)
    replace(StateDir(tmp_path).clients, f'{CLIENT.pubkey.hex()} {TWO}\n'.encode())
    assert ping(b)['result'] == 'pong'


@utf8_only
@pytest.mark.parametrize('case', DAMAGED.values(), ids=list(DAMAGED))
def test_a_damaged_line_put_into_pending_leaves_a_stranger_unauthorized(tmp_path, case):
    b = admitted_through_connect(tmp_path)
    replace(StateDir(tmp_path).pending, case.raw + b'\n')
    assert ping(b, THIRD_PARTY)['error'] == 'unauthorized'
