import asyncio
import inspect
import itertools
import logging
import os
import threading
import time
from contextlib import asynccontextmanager

import pytest
from relays import FakeRelay, StandInRelay

from keycard_nostr_bunker import relay as relay_module
from keycard_nostr_bunker.cli import LOG_FORMAT, LOG_LINE_LIMIT, EscapingFormatter
from keycard_nostr_bunker.relay import RelayConn, RelayPool

LOGGER = 'keycard_nostr_bunker.relay'
PUBKEY = 'ab' * 32
SINCE = 1700000000
REQ = ['REQ', 'nip46', {'kinds': [24133], '#p': [PUBKEY], 'since': SINCE}]
FAST = {'reconnect_min': 0.02, 'reconnect_max': 0.08,
        'resubscribe_min': 0.02, 'resubscribe_max': 0.08}
# Long enough for anything due after the shortest delays to have happened.
A_FEW_DELAYS = 0.15
CLOSED = ['CLOSED', 'nip46', 'rate-limited: slow down']


@pytest.fixture(autouse=True)
def debug_log(caplog):
    caplog.set_level(logging.DEBUG, logger=LOGGER)


async def ignore(event, url):
    pass


@asynccontextmanager
async def running(relay, on_request=ignore, since=lambda: SINCE, **delays):
    conn = RelayConn(relay.url, [PUBKEY], since, on_request, **{**FAST, **delays})
    conn.start()
    try:
        yield conn
    finally:
        await asyncio.wait_for(conn.stop(), 5)


def logged(caplog, text):
    return [r for r in caplog.records if r.name == LOGGER and text in r.getMessage()]


def lines(caplog, text):
    return [(r.levelname, r.getMessage()) for r in logged(caplog, text)]


def delays(caplog, text):
    """The delays the lines with text announce, unrounded."""
    return [r.args[-1] for r in logged(caplog, text)]


def events(*ids, sub='nip46'):
    return [['EVENT', sub, {'id': i}] for i in ids]


def recording():
    got = []

    async def on_request(event, url):
        got.append((event['id'], url))

    return got, on_request


def test_it_connects_and_sends_one_subscription():
    async def main():
        async with StandInRelay() as relay, running(relay):
            assert await relay.next_message() == REQ
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.connections == [[REQ]]

    asyncio.run(main())


def test_each_subscription_asks_since_again():
    async def main():
        async with StandInRelay() as relay, running(relay, since=itertools.count(100).__next__):
            assert (await relay.next_message())[2]['since'] == 100
            await relay.send(CLOSED)
            assert (await relay.next_message())[2]['since'] == 101
            await relay.close()
            assert (await relay.next_message())[2]['since'] == 102

    asyncio.run(main())


def test_a_request_event_reaches_on_request_with_the_relays_url_under_any_subscription():
    got, on_request = recording()

    async def main():
        async with StandInRelay() as relay, running(relay, on_request):
            await relay.next_message()
            for message in events('1') + events('2', sub='other'):
                await relay.send(message)
            await relay.wait_for(lambda: len(got) == 2)
            assert got == [('1', relay.url), ('2', relay.url)]

    asyncio.run(main())


def test_an_event_without_one_object_as_third_of_three_elements_is_not_a_request():
    got, on_request = recording()

    async def main():
        async with StandInRelay() as relay, running(relay, on_request):
            await relay.next_message()
            for message in (['EVENT', 'nip46', 'not an object'], ['EVENT', 'nip46'],
                            ['EVENT', 'nip46', {'id': 'four'}, 'elements'], *events('last')):
                await relay.send(message)
            await relay.wait_for(lambda: got)
            assert got == [('last', relay.url)]

    asyncio.run(main())


def test_the_next_message_waits_until_on_request_returns():
    got = []

    async def main():
        release = asyncio.Event()

        async def on_request(event, url):
            got.append(event['id'])
            if event['id'] == '1':
                await release.wait()

        async with StandInRelay() as relay, running(relay, on_request):
            await relay.next_message()
            for message in events('1', '2'):
                await relay.send(message)
            await relay.wait_for(lambda: got)
            await asyncio.sleep(A_FEW_DELAYS)
            assert got == ['1']
            release.set()
            await relay.wait_for(lambda: got == ['1', '2'])

    asyncio.run(main())


def test_a_failing_on_request_is_logged_and_the_connection_goes_on(caplog):
    got = []

    async def on_request(event, url):
        got.append(event['id'])
        if event['id'] == '1':
            raise RuntimeError('boom')

    async def main():
        async with StandInRelay() as relay, running(relay, on_request):
            await relay.next_message()
            for message in events('1', '2'):
                await relay.send(message)
            await relay.wait_for(lambda: got == ['1', '2'])
            assert len(relay.connections) == 1
            return relay.url

    url = asyncio.run(main())
    [record] = logged(caplog, 'message handler failed')
    assert record.levelname == 'ERROR' and record.exc_info
    assert record.getMessage() == f'{url}: message handler failed'


def test_publish_sends_the_reply_event():
    async def main():
        async with StandInRelay() as relay, running(relay) as conn:
            await relay.next_message()
            assert await conn.publish({'id': 'reply'}) is True
            assert await relay.next_message() == ['EVENT', {'id': 'reply'}]

    asyncio.run(main())


def test_publish_before_the_connection_is_up_is_refused(caplog):
    async def main():
        async with StandInRelay() as relay:
            await relay.go_down()
            async with running(relay) as conn:
                assert await conn.publish({'id': 'reply'}) is False
                relay.come_back()
                await relay.next_message()
                assert await conn.publish({'id': 'reply'}) is True
                assert await relay.next_message() == ['EVENT', {'id': 'reply'}]
            return relay.url

    url = asyncio.run(main())
    assert lines(caplog, 'dropping') == [('WARNING', f'{url}: not connected, dropping message')]


def test_publish_after_the_relay_is_gone_is_refused(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay) as conn:
            await relay.next_message()
            await relay.go_down()
            await relay.wait_for(lambda: logged(caplog, 'reconnecting in'))
            assert await conn.publish({'id': 'reply'}) is False
            assert relay.connections == [[REQ]]
            return relay.url

    url = asyncio.run(main())
    assert lines(caplog, 'dropping') == [('WARNING', f'{url}: not connected, dropping message')]


def test_a_publish_that_the_relay_cuts_off_is_refused(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay) as conn:
            await relay.next_message()
            # More than a socket takes at once, and compression does not shrink it.
            reply = {'content': os.urandom(16 << 20).hex()}
            relay.abort()
            return relay.url, await conn.publish(reply)

    url, published = asyncio.run(main())
    assert published is False
    [(level, line)] = lines(caplog, 'send failed')
    assert level == 'WARNING' and line.startswith(f'{url}: send failed: ')


def test_publish_on_a_connection_the_relay_closed_is_refused(caplog):
    published = []

    async def main():
        taken, closed = asyncio.Event(), asyncio.Event()
        conns = []

        async def on_request(event, url):
            taken.set()
            await closed.wait()
            published.append(await conns[0].publish({'id': 'reply'}))

        async with StandInRelay() as relay, running(relay, on_request, reconnect_min=1.0) as conn:
            conns.append(conn)
            await relay.next_message()
            await relay.send(events('1')[0])
            await asyncio.wait_for(taken.wait(), 5)
            await relay.close()
            closed.set()
            await relay.wait_for(lambda: published)
            return relay.url

    url = asyncio.run(main())
    assert published == [False]
    assert lines(caplog, 'dropping') == [('WARNING', f'{url}: not connected, dropping message')]
    assert lines(caplog, 'send failed') == []


def test_a_closed_subscription_is_requested_again_on_the_same_connection(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay):
            assert await relay.next_message() == REQ
            start = time.monotonic()
            await relay.send(CLOSED)
            assert await relay.next_message() == REQ
            assert time.monotonic() - start >= FAST['resubscribe_min']
            assert relay.connections == [[REQ, REQ]]
            return relay.url

    url = asyncio.run(main())
    assert lines(caplog, 'closed the subscription') == [
        ('WARNING', f'{url} closed the subscription: rate-limited: slow down; '
                    'subscribing again in 0s')]
    assert lines(caplog, 'Ignored') == []


def test_the_resubscribe_delay_doubles_up_to_the_max_and_eose_starts_it_over(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()

            async def closed_and_back():
                start = time.monotonic()
                await relay.send(CLOSED)
                assert await relay.next_message() == REQ
                return time.monotonic() - start

            waited = [await closed_and_back() for _ in range(2)]
            await relay.send(['EOSE', 'other'])
            waited += [await closed_and_back() for _ in range(2)]
            await relay.send(['EOSE', 'nip46'])
            waited += [await closed_and_back() for _ in range(2)]
            await relay.send(['EOSE', 'nip46', 'more'])
            waited.append(await closed_and_back())
            return waited

    waited = asyncio.run(main())
    low, high = FAST['resubscribe_min'], FAST['resubscribe_max']
    announced = delays(caplog, 'subscribing again')
    assert announced == pytest.approx([low, 2 * low, 4 * low, high, low, 2 * low, low])
    assert all(w >= d for w, d in zip(waited, announced))


def test_a_closed_while_a_resubscribe_is_pending_still_doubles_the_delay(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=10.0,
                                                    resubscribe_max=40.0):
            await relay.next_message()
            for message in (CLOSED, CLOSED, CLOSED, CLOSED, ['EOSE', 'nip46'], CLOSED):
                await relay.send(message)
            await relay.wait_for(lambda: len(delays(caplog, 'subscribing again')) == 5)
            assert relay.received == [REQ]

    asyncio.run(main())
    assert delays(caplog, 'subscribing again') == [10.0, 20.0, 40.0, 40.0, 10.0]


@pytest.mark.parametrize('closed, reason', [(['CLOSED', 'nip46'], ''),
                                            (['CLOSED', 'nip46', 42], '42')])
def test_a_closed_without_a_text_reason_is_requested_again(caplog, closed, reason):
    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()
            await relay.send(closed)
            assert await relay.next_message() == REQ
            return relay.url

    url = asyncio.run(main())
    assert lines(caplog, 'closed the subscription') == [
        ('WARNING', f'{url} closed the subscription: {reason}; subscribing again in 0s')]


def test_a_closed_of_another_subscription_is_followed_by_no_subscription(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()
            await relay.send(['CLOSED', 'other', 'x'])
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.received == [REQ]

    asyncio.run(main())
    assert lines(caplog, 'closed the subscription') == []
    assert lines(caplog, 'Ignored') == [('DEBUG', 'Ignored relay message: CLOSED')]


def test_auth_required_waits_the_longest_delay():
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_max=0.4):
            await relay.next_message()
            start = time.monotonic()
            await relay.send(['CLOSED', 'nip46', 'auth-required: sign in'])
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.received == [REQ]
            assert await relay.next_message() == REQ
            assert time.monotonic() - start >= 0.4

    asyncio.run(main())


def test_auth_required_is_logged_and_a_second_closed_adds_no_subscription(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_max=10.0):
            await relay.next_message()
            await relay.send(['CLOSED', 'nip46', 'auth-required: sign in'])
            await relay.send(['CLOSED', 'nip46', 'error: again'])
            await relay.wait_for(lambda: len(logged(caplog, 'closed the subscription')) == 2)
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.received == [REQ]
            return relay.url

    url = asyncio.run(main())
    assert lines(caplog, 'closed the subscription') == [
        ('WARNING', f'{url} closed the subscription: auth-required: sign in; '
                    'NIP-42 AUTH is not supported, trying again in 10s'),
        ('WARNING', f'{url} closed the subscription: error: again; subscribing again in 0s')]
    assert delays(caplog, 'subscribing again') == [FAST['resubscribe_min']]


def test_a_second_closed_does_not_put_off_a_pending_resubscribe():
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_max=10.0):
            await relay.next_message()
            await relay.send(CLOSED)
            await relay.send(['CLOSED', 'nip46', 'auth-required: sign in'])
            assert await relay.next_message() == REQ

    asyncio.run(main())


def test_a_resubscribe_due_after_the_connection_was_replaced_sends_nothing():
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=0.2):
            await relay.next_message()
            await relay.send(['CLOSED', 'nip46', 'error: restarting'])
            await relay.close()
            await relay.wait_for(lambda: len(relay.received) == 2)
            await asyncio.sleep(0.4)
            assert relay.connections == [[REQ], [REQ]]

    asyncio.run(main())


def test_a_resubscribe_due_while_waiting_to_reconnect_sends_and_logs_nothing(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=0.05,
                                                    reconnect_min=0.3):
            await relay.next_message()
            await relay.send(['CLOSED', 'nip46', 'error: restarting'])
            await relay.close()
            await relay.wait_for(lambda: len(relay.received) == 2)
            assert relay.connections == [[REQ], [REQ]]

    asyncio.run(main())
    assert lines(caplog, 'dropping') == []


@pytest.mark.parametrize('end', ['closed', 'cut', 'nested too deep'])
def test_a_pending_resubscribe_ends_with_its_connection(caplog, end):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=10.0,
                                                    reconnect_min=10.0):
            await relay.next_message()
            before = asyncio.all_tasks()
            await relay.send(CLOSED)
            await relay.wait_for(lambda: logged(caplog, 'closed the subscription'))
            [resubscribe] = asyncio.all_tasks() - before
            if end == 'cut':
                relay.abort()
            elif end == 'closed':
                await relay.close()
            else:
                # Ends the connection with an error of the bunker's own, a RecursionError.
                await relay.send('[' * 1000000)
            await relay.wait_for(resubscribe.done)

    asyncio.run(main())


async def closed_on_two_connections(relay, closed=CLOSED):
    """Have the relay close the subscription on two connections in a row; the time of the second."""
    await relay.next_message()
    await relay.send(closed)
    await relay.close()
    assert await relay.next_message() == REQ
    start = time.monotonic()
    await relay.send(closed)
    return start


def test_a_subscription_closed_on_two_connections_is_requested_again_after_twice_the_delay(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=0.2,
                                                    resubscribe_max=1.0):
            start = await closed_on_two_connections(relay)
            assert await relay.next_message() == REQ
            assert time.monotonic() - start >= 0.4
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.connections == [[REQ], [REQ, REQ]]

    asyncio.run(main())
    assert delays(caplog, 'subscribing again') == [0.2, 0.4]


def test_a_resubscribe_on_the_next_connection_comes_no_later_than_announced(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=0.2,
                                                    resubscribe_max=1.0) as conn:
            await closed_on_two_connections(relay)
            await relay.wait_for(lambda: len(logged(caplog, 'closed the subscription')) == 2)
            # Between the announced 0.4 and twice that; the order holds on a machine that stalls.
            await asyncio.sleep(0.6)
            await conn.publish({'id': 'later'})
            await relay.wait_for(lambda: len(relay.connections[1]) == 3)
            assert relay.connections == [[REQ], [REQ, REQ, ['EVENT', {'id': 'later'}]]]

    asyncio.run(main())


def test_a_third_connection_has_one_resubscribe_of_its_own(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_min=0.05,
                                                    resubscribe_max=0.5):
            await closed_on_two_connections(relay)
            await relay.close()
            assert await relay.next_message() == REQ
            start = time.monotonic()
            for message in (CLOSED, CLOSED, CLOSED, ['EOSE', 'nip46'], CLOSED):
                await relay.send(message)
            assert await relay.next_message() == REQ
            assert time.monotonic() - start >= 0.2
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.connections == [[REQ], [REQ], [REQ, REQ]]

    asyncio.run(main())
    assert delays(caplog, 'subscribing again') == [0.05, 0.1, 0.2, 0.4, 0.5, 0.05]


def test_auth_required_on_the_next_connection_too_waits_the_longest_delay_again(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay, resubscribe_max=0.4):
            start = await closed_on_two_connections(
                relay, ['CLOSED', 'nip46', 'auth-required: sign in'])
            assert await relay.next_message() == REQ
            assert time.monotonic() - start >= 0.4
            assert relay.connections == [[REQ], [REQ, REQ]]

    asyncio.run(main())
    assert delays(caplog, 'trying again') == [0.4, 0.4]


def test_a_connection_the_relay_ends_is_made_again_after_the_reconnect_delay(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()
            start = time.monotonic()
            await relay.close(1000)
            assert await relay.next_message() == REQ
            assert time.monotonic() - start >= FAST['reconnect_min']
            assert relay.connections == [[REQ], [REQ]]
            return relay.url

    url = asyncio.run(main())
    assert lines(caplog, 'reconnecting in') == [('INFO', f'{url}: reconnecting in 0s')]
    assert lines(caplog, 'Connected') == [('INFO', f'Connected to relay: {url}')] * 2


def test_a_connection_cut_without_a_closing_handshake_is_made_again(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()
            relay.abort()
            assert await relay.next_message() == REQ
            assert len(relay.connections) == 2
            return relay.url

    url = asyncio.run(main())
    [warning] = [r for r in logged(caplog, '') if r.levelname == 'WARNING']
    assert warning.getMessage().startswith(f'{url}: ')


def test_failed_connections_are_retried_with_a_delay_that_doubles_up_to_the_max(caplog):
    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()
            await relay.go_down()
            await relay.wait_for(lambda: len(logged(caplog, 'reconnecting in')) >= 5)
            relay.come_back()
            assert await relay.next_message() == REQ
            await relay.close()
            assert await relay.next_message() == REQ

    asyncio.run(main())
    low, high = FAST['reconnect_min'], FAST['reconnect_max']
    announced = delays(caplog, 'reconnecting in')
    assert announced[:5] == pytest.approx([low, 2 * low, 4 * low, high, high])
    # The last is after a connection that worked.
    assert announced[5:] == pytest.approx([high] * (len(announced) - 6) + [low])
    records = logged(caplog, 'reconnecting in')[:5]
    assert all(b.created - a.created >= a.args[-1] for a, b in itertools.pairwise(records))


def test_a_relay_that_is_down_at_the_start_is_reached_once_it_is_up(caplog):
    async def main():
        async with StandInRelay() as relay:
            await relay.go_down()
            async with running(relay):
                await relay.wait_for(lambda: len(logged(caplog, 'reconnecting in')) >= 2)
                assert relay.connections == []
                relay.come_back()
                assert await relay.next_message() == REQ

    asyncio.run(main())
    low = FAST['reconnect_min']
    assert delays(caplog, 'reconnecting in')[:2] == pytest.approx([low, 2 * low])


def test_text_that_is_no_relay_message_is_survived(caplog):
    got, on_request = recording()

    async def main():
        async with StandInRelay() as relay, running(relay, on_request):
            await relay.next_message()
            for message in ('not json', '{}', '[]', *events('last')):
                await relay.send(message)
            await relay.wait_for(lambda: got)
            assert got == [('last', relay.url)] and relay.connections == [[REQ]]
            return relay.url

    url = asyncio.run(main())
    connected, (level, text) = lines(caplog, '')
    assert connected == ('INFO', f'Connected to relay: {url}')
    assert level == 'WARNING' and text.startswith(f'{url}: bad message: ')


def test_what_the_relay_says_is_logged(caplog):
    got, on_request = recording()

    async def main():
        async with StandInRelay() as relay, running(relay, on_request):
            await relay.next_message()
            for message in (['OK', '9876543210', True, ''],
                            ['OK', 'abcdef0123', False, 'blocked: rate limited'],
                            ['NOTICE', 'hello'], ['NOTICE', 'a', 'b'], ['EOSE', 'nip46'],
                            ['EOSE', 'nip46', 'more'], ['WHAT'], *events('last')):
                await relay.send(message)
            await relay.wait_for(lambda: got)
            assert relay.received == [REQ]
            return relay.url

    url = asyncio.run(main())
    said = [(r.levelname, r.getMessage()) for r in caplog.records if r.name == LOGGER]
    assert said == [
        ('INFO', f'Connected to relay: {url}'),
        ('DEBUG', 'Event 98765432 accepted '),
        ('WARNING', f'{url} rejected reply abcdef01: blocked: rate limited'),
        ('INFO', f'Relay notice from {url}: hello'),
        ('DEBUG', 'Ignored relay message: NOTICE'),
        ('DEBUG', f'EOSE from {url}'),
        ('DEBUG', 'Ignored relay message: EOSE'),
        ('DEBUG', 'Ignored relay message: WHAT')]


def test_long_text_from_a_relay_is_cut_in_the_log(caplog):
    text = 'z' * 500000

    async def main():
        async with StandInRelay() as relay, running(relay):
            await relay.next_message()
            for message in (['OK', 'abcdef0123', False, text], ['NOTICE', text],
                            ['CLOSED', 'nip46', text]):
                await relay.send(message)
            await relay.wait_for(lambda: logged(caplog, 'closed the subscription'))
            return relay.url

    url = asyncio.run(main())
    formatter = EscapingFormatter(LOG_FORMAT)
    said = [formatter.format(r) for r in logged(caplog, 'zzz')]
    starts = [f'[WARNING] {url} rejected reply abcdef01: zzz',
              f'[INFO] Relay notice from {url}: zzz',
              f'[WARNING] {url} closed the subscription: zzz']
    assert [line[line.index('['):][:len(start)] for line, start in zip(said, starts)] == starts
    assert len(said) == 3
    assert all(len(line) == LOG_LINE_LIMIT and line.endswith('zzz [cut]') for line in said)


async def nothing_left_running(relay):
    await relay.wait_for(lambda: asyncio.all_tasks() == {asyncio.current_task()})


def test_stop_ends_a_connection_that_is_up():
    async def main():
        async with StandInRelay() as relay:
            async with running(relay) as conn:
                await relay.next_message()
            await relay.wait_for(lambda: relay.close_codes == [1011])
            await nothing_left_running(relay)
            assert await conn.publish({'id': 'reply'}) is False
            await asyncio.sleep(A_FEW_DELAYS)
            assert relay.connections == [[REQ]]

    asyncio.run(main())


def test_stop_leaves_no_relay_task_behind():
    async def main():
        async with StandInRelay() as relay:
            async with running(relay):
                await relay.next_message()
            assert [t for t in asyncio.all_tasks() if t.get_name() == f'relay:{relay.url}'] == []

    asyncio.run(main())


def test_stop_ends_a_connection_that_waits_to_reconnect(caplog):
    async def main():
        async with StandInRelay() as relay:
            async with running(relay, reconnect_min=0.2):
                await relay.next_message()
                await relay.close()
                await relay.wait_for(lambda: logged(caplog, 'reconnecting in'))
            await nothing_left_running(relay)
            await asyncio.sleep(0.4)
            assert relay.connections == [[REQ]]

    asyncio.run(main())


def test_stop_leaves_no_resubscribe_waiting(caplog):
    async def main():
        async with StandInRelay() as relay:
            async with running(relay, resubscribe_min=10.0):
                await relay.next_message()
                await relay.send(CLOSED)
                await relay.wait_for(lambda: logged(caplog, 'closed the subscription'))
            await nothing_left_running(relay)

    asyncio.run(main())


def test_stop_after_a_closed_on_two_connections_leaves_no_resubscribe_waiting(caplog):
    async def main():
        async with StandInRelay() as relay:
            async with running(relay, resubscribe_min=10.0, resubscribe_max=40.0):
                await closed_on_two_connections(relay)
                await relay.wait_for(lambda: len(logged(caplog, 'closed the subscription')) == 2)
            await nothing_left_running(relay)

    asyncio.run(main())


def test_a_closed_read_during_stop_leaves_no_resubscribe_waiting():
    async def main():
        held, release = asyncio.Event(), asyncio.Event()

        async def on_request(event, url):
            held.set()
            await release.wait()

        async with StandInRelay() as relay:
            async with running(relay, on_request, resubscribe_min=10.0,
                               resubscribe_max=40.0) as conn:
                await relay.next_message()
                for message in (CLOSED, *events('1'), CLOSED):
                    await relay.send(message)
                await asyncio.wait_for(held.wait(), 5)
                await asyncio.sleep(A_FEW_DELAYS)
                stopping = asyncio.create_task(conn.stop())
                # stop() begins, so the second CLOSED is read while it ends the first resubscribe.
                await asyncio.sleep(0)
                release.set()
                await stopping
                await nothing_left_running(relay)

    asyncio.run(main())


def test_the_delays_default_to_the_module_constants():
    parameters = inspect.signature(RelayConn).parameters
    assert {name: parameters[name].default for name in FAST} == {
        'reconnect_min': relay_module.RECONNECT_MIN, 'reconnect_max': relay_module.RECONNECT_MAX,
        'resubscribe_min': relay_module.RESUBSCRIBE_MIN,
        'resubscribe_max': relay_module.RESUBSCRIBE_MAX}


def pool_with(serve, failing=()):
    relays = []
    pool = RelayPool(['wss://a', 'wss://b', 'wss://c'], serve, FakeRelay.factory(relays, failing))
    return pool, relays


def deliver(pool, relay, event):
    async def main():
        await relay.on_request(event, relay.url)
        await pool.stop()

    asyncio.run(main())


def request(client, event_id='e'):
    return {'id': event_id, 'pubkey': client}


def test_a_reply_goes_to_every_relay_even_if_one_fails():
    served = []

    def serve(event, source):
        served.append((event, source))
        return {'id': 'reply'}

    pool, (a, b, c) = pool_with(serve, failing={'wss://b'})
    deliver(pool, a, {'id': 'request'})
    assert served == [({'id': 'request'}, 'wss://a')]
    assert a.published == c.published == [{'id': 'reply'}]


def test_no_reply_sends_nothing():
    pool, relays = pool_with(lambda event, source: None)
    deliver(pool, relays[0], {'id': 'request'})
    assert all(r.published == [] for r in relays)


def test_a_failing_request_is_logged_and_contained(caplog):
    def serve(event, source):
        raise RuntimeError('broken')

    pool, relays = pool_with(serve)
    deliver(pool, relays[0], {'id': 'request'})
    assert all(r.published == [] for r in relays)
    assert 'request handling failed' in caplog.text


def test_a_slow_request_holds_up_only_its_client():
    release = threading.Event()
    served = []

    def serve(event, source):
        if event['pubkey'] == 'slow':
            release.wait(5)
        served.append(event['pubkey'])
        return {'id': 'reply-' + event['pubkey']}

    pool, (a, b, c) = pool_with(serve)

    async def main():
        await a.on_request(request('slow'), a.url)
        await a.on_request(request('quick'), a.url)
        for _ in range(200):
            if served:
                break
            await asyncio.sleep(0.01)
        assert served == ['quick']
        release.set()
        await pool.stop()

    asyncio.run(main())
    assert served == ['quick', 'slow']
    assert a.published == [{'id': 'reply-quick'}, {'id': 'reply-slow'}]


def test_one_clients_requests_are_served_one_at_a_time_in_order():
    lock = threading.Lock()
    running, most, order = [0], [0], []

    def serve(event, source):
        with lock:
            running[0] += 1
            most[0] = max(most[0], running[0])
        time.sleep(0.02)
        with lock:
            order.append(event['id'])
            running[0] -= 1
        return None

    pool, (a, b, c) = pool_with(serve)

    async def main():
        for i in range(5):
            await a.on_request(request('same', str(i)), a.url)
        await pool.stop()

    asyncio.run(main())
    assert order == ['0', '1', '2', '3', '4'] and most[0] == 1


def test_a_flood_waits_at_the_cap(monkeypatch):
    monkeypatch.setattr(relay_module, 'MAX_IN_FLIGHT', 2)
    release = threading.Event()
    pool, (a, b, c) = pool_with(lambda event, source: release.wait(5) and None)

    async def main():
        await a.on_request(request('one'), a.url)
        await a.on_request(request('two'), a.url)
        third = asyncio.create_task(a.on_request(request('three'), a.url))
        await asyncio.sleep(0.05)
        assert not third.done()
        release.set()
        await asyncio.wait_for(third, 5)
        await pool.stop()

    asyncio.run(main())


def test_stop_gives_up_on_a_hung_request(monkeypatch):
    monkeypatch.setattr(relay_module, 'STOP_GRACE', 0.05)
    release = threading.Event()
    pool, relays = pool_with(lambda event, source: release.wait(5) and None)

    async def main():
        await relays[0].on_request(request('stuck'), relays[0].url)
        await asyncio.wait_for(pool.stop(), 2)
        release.set()

    try:
        asyncio.run(main())
    finally:
        release.set()
    assert all(r.stopped for r in relays)


def test_stop_answers_a_request_already_taken_before_closing_the_relays():
    release = threading.Event()

    def serve(event, source):
        release.wait(5)
        return {'id': 'reply'}

    pool, relays = pool_with(serve)

    async def main():
        await relays[0].on_request(request('client'), relays[0].url)
        stopping = asyncio.create_task(pool.stop())
        await asyncio.sleep(0.05)
        release.set()
        await asyncio.wait_for(stopping, 5)

    try:
        asyncio.run(main())
    finally:
        release.set()
    assert all(r.published == [{'id': 'reply'}] for r in relays)


def test_start_and_stop_reach_every_relay():
    pool, relays = pool_with(lambda event, source: None)
    pool.start()
    asyncio.run(pool.stop())
    assert all(r.started and r.stopped for r in relays)
