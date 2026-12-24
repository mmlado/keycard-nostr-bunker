import math
import random
import stat
from time import time as wall_clock

import pytest

from keycard_nostr_bunker import replay
from keycard_nostr_bunker.replay import (COMPACT_SLACK, RETENTION, STRANGER_LIMIT, WINDOW,
                                         ReplayWindow)

NOW = 1_000_000
A = 'a' * 64
B = 'b' * 64
C = 'c' * 64
# An integer from 2**1024 - 2**970 on does not convert to a float.
FLOAT_END = 2 ** 1024 - 2 ** 970
BEYOND_FLOAT = [FLOAT_END, -FLOAT_END, 2 ** 1024, -(2 ** 1024), 10 ** 400, -10 ** 400, 10 ** 4299]


def clock(start=NOW):
    time = [start]
    return time, (lambda: time[0])


def lines(path):
    return path.read_text().splitlines() if path.exists() else []


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_fresh_on_both_sides_of_now():
    window = ReplayWindow(now=lambda: NOW)
    assert window.admit('past', NOW - WINDOW, A, known=True)
    assert window.admit('future', NOW + WINDOW, A, known=True)
    for created_at in (NOW - WINDOW - 1, NOW + WINDOW + 1):
        with pytest.raises(ValueError, match='window'):
            window.admit('stale', created_at, A, known=True)


def test_the_clock_s_fraction_of_a_second_counts():
    window = ReplayWindow(now=lambda: 5_000_000_000.5)
    assert window.admit('past', 4_999_999_941, A, known=True)
    assert window.admit('future', 5_000_000_060, A, known=True)
    for created_at in (4_999_999_940, 5_000_000_061):
        with pytest.raises(ValueError, match='window'):
            window.admit('stale', created_at, A, known=True)


def test_the_default_clock_counts_the_fraction_of_a_second():
    last_whole_second = math.ceil(wall_clock()) - 1
    # 60 s old to a clock in whole seconds, older to one that counts the fraction.
    with pytest.raises(ValueError, match='window'):
        ReplayWindow().admit('stale', last_whole_second - WINDOW, A, known=True)


def test_a_created_at_beyond_a_float_is_not_fresh():
    window = ReplayWindow(now=lambda: float(NOW))
    for created_at in BEYOND_FLOAT:
        with pytest.raises(ValueError, match='window'):
            window.admit('stale', created_at, A, known=True)


def test_an_event_is_served_once():
    window = ReplayWindow(now=lambda: NOW)
    assert window.admit('a', NOW, A, known=True) and not window.admit('a', NOW, A, known=True)
    assert window.admit('s', NOW, A, known=False) and not window.admit('s', NOW, A, known=False)
    assert not window.admit('s', NOW, A, known=True)


def test_since():
    assert ReplayWindow(now=lambda: NOW).since() == NOW - WINDOW


def test_known_ids_survive_a_restart_and_strangers_stay_in_memory(tmp_path):
    path = tmp_path / 'seen'
    window = ReplayWindow(path, now=lambda: NOW)
    window.admit('known', NOW, A, known=True)
    window.admit('stranger', NOW, B, known=False)
    assert lines(path) == [f'known {NOW} {A}']
    restarted = ReplayWindow(path, now=lambda: NOW + 1)
    assert not restarted.admit('known', NOW, A, known=True)
    assert restarted.admit('stranger', NOW, B, known=False)


def test_ids_are_kept_while_their_request_can_still_be_fresh(tmp_path):
    path = tmp_path / 'seen'
    time, now = clock()
    ReplayWindow(path, now=now).admit('future', NOW + WINDOW, A, known=True)
    time[0] = NOW + 2 * WINDOW
    assert not ReplayWindow(path, now=now).admit('future', NOW + WINDOW, A, known=True)


def test_a_flood_of_strangers_cannot_evict_known_ids(tmp_path):
    window = ReplayWindow(tmp_path / 'seen', now=lambda: NOW, limit=5)
    window.admit('known', NOW, A, known=True)
    for i in range(5000):
        window.admit(f's{i}', NOW, f'stranger{i}', known=False)
    assert not window.admit('known', NOW, A, known=True)


def test_a_flood_from_a_known_client_cannot_evict_another_client_s_ids(tmp_path):
    path = tmp_path / 'seen'
    window = ReplayWindow(path, now=lambda: NOW, limit=5)
    window.admit('served', NOW, A, known=True)
    for i in range(5000):
        window.admit(f'flood{i}', NOW, B, known=True)
    assert not window.admit('served', NOW, A, known=True)
    assert not ReplayWindow(path, now=lambda: NOW, limit=5).admit('served', NOW, A, known=True)


def test_a_client_past_the_limit_loses_only_its_own_oldest_id():
    window = ReplayWindow(now=lambda: NOW, limit=5)
    window.admit('other', NOW, B, known=True)
    for i in range(6):
        window.admit(f'id{i}', NOW, A, known=True)
    assert not window.admit('id1', NOW, A, known=True)
    assert not window.admit('other', NOW, B, known=True)
    assert window.admit('id0', NOW, A, known=True)


def test_a_client_whose_ids_have_expired_takes_no_room():
    time, now = clock()
    window = ReplayWindow(now=now)
    window.admit('old', NOW, A, known=True)
    time[0] += RETENTION + 1
    window.admit('new', time[0], B, known=True)
    assert list(window._known._by_owner) == [B]


def test_strangers_share_one_set_whatever_their_keys():
    window = ReplayWindow(now=lambda: NOW)
    for i in range(STRANGER_LIMIT + 1):
        window.admit(f'id{i}', NOW, f'stranger{i}', known=False)
    assert not window.admit('id1', NOW, 'stranger1', known=False)
    assert window.admit('id0', NOW, 'stranger0', known=False)


def test_the_file_tracks_the_live_ids(tmp_path):
    path = tmp_path / 'seen'
    time, now = clock()
    window = ReplayWindow(path, now=now)
    for i in range(3000):
        time[0] += 1
        window.admit(f'id{i}', time[0], (A, B)[i % 2], known=True)
        assert len(lines(path)) <= 2 * (RETENTION + 1) + COMPACT_SLACK


def test_a_restart_keeps_the_newest_ids_of_each_client(tmp_path):
    path = tmp_path / 'seen'
    path.write_text(f'other {NOW} {B}\n' + ''.join(f'id{i} {NOW} {A}\n' for i in range(50)))
    window = ReplayWindow(path, now=lambda: NOW, limit=5)
    assert lines(path) == [f'other {NOW} {B}'] + [f'id{i} {NOW} {A}' for i in range(45, 50)]
    assert not window.admit('id49', NOW, A, known=True)
    assert not window.admit('other', NOW, B, known=True)
    assert window.admit('id0', NOW, A, known=True)


def test_ids_on_lines_without_a_client_are_still_refused_and_count_for_no_client(tmp_path):
    path = tmp_path / 'seen'
    before = [f'named {NOW} {B}'] + [f'old{i} {NOW}' for i in range(5)]
    path.write_text(''.join(f'{line}\n' for line in before))
    window = ReplayWindow(path, now=lambda: NOW, limit=5)
    for i in range(20):
        window.admit(f'new{i}', NOW, A, known=True)
    assert lines(path)[:6] == before
    for line in before:
        assert not window.admit(line.split()[0], NOW, B, known=True)
    assert not ReplayWindow(path, now=lambda: NOW, limit=5).admit('old0', NOW, A, known=True)


def test_a_line_that_is_not_an_id_and_a_time_is_dropped(tmp_path):
    path = tmp_path / 'seen'
    path.write_text(f'\nlone\nid soon\nid \u00b2\nid {NOW} {A} more\ngood {NOW} {A}\n')
    window = ReplayWindow(path, now=lambda: NOW)
    assert lines(path) == [f'good {NOW} {A}']
    assert window.admit('id', NOW, A, known=True)


DAMAGED = {
    'a blank and no time after the id': b'id ',
    'a time with a sign': f'id +{NOW} {A}'.encode(),
    'a time of 4301 digits': b'id ' + b'9' * 4301,
    'a time of 4301 digits before a pubkey': b'id ' + b'9' * 4301 + f' {A}'.encode(),
    'a byte that is not ASCII in the id': f'id\xff {NOW} {A}'.encode('latin-1'),
    'a byte that is not ASCII in the time': f'id {NOW}\xff {A}'.encode('latin-1'),
    'a byte that is not ASCII in the pubkey': f'id {NOW} {A[1:]}\xff'.encode('latin-1'),
    'an id in UTF-8': f'id\u00e9 {NOW} {A}'.encode(),
    'a word for the pubkey': f'id {NOW} word'.encode(),
    'a pubkey of 63 characters': f'id {NOW} {A[1:]}'.encode(),
    'a pubkey of 65 characters': f'id {NOW} {A}a'.encode(),
    'a pubkey in capitals': f'id {NOW} {A.upper()}'.encode(),
    'a pubkey with a g': f'id {NOW} {A[1:]}g'.encode(),
}


@pytest.mark.parametrize('damaged', DAMAGED.values(), ids=DAMAGED)
def test_a_damaged_line_is_dropped_and_the_lines_around_it_are_kept(tmp_path, damaged):
    path = tmp_path / 'seen'
    path.write_bytes(f'before {NOW} {A}\n'.encode() + damaged + f'\nafter {NOW} {B}\n'.encode())
    window = ReplayWindow(path, now=lambda: NOW)
    assert lines(path) == [f'before {NOW} {A}', f'after {NOW} {B}']
    assert window.admit('id', NOW, A, known=True)


def test_blanks_around_the_fields_of_a_line_do_not_matter(tmp_path):
    path = tmp_path / 'seen'
    path.write_text(f' \tnamed  {NOW}\t{A} \r\n  old\t{NOW} \n')
    ReplayWindow(path, now=lambda: NOW)
    assert lines(path) == [f'named {NOW} {A}', f'old {NOW}']


def test_a_time_of_19_digits_is_the_longest_that_is_read(tmp_path):
    path = tmp_path / 'seen'
    path.write_text(f"kept {'9' * 19} {A}\ndropped {'9' * 20} {A}\n")
    ReplayWindow(path, now=lambda: NOW)
    assert lines(path) == [f"kept {'9' * 19} {A}"]


def test_an_id_on_two_lines_is_counted_once(tmp_path):
    path = tmp_path / 'seen'
    path.write_text(f'twice {NOW} {A}\n' * 2)
    window = ReplayWindow(path, now=lambda: NOW, limit=1)
    assert lines(path) == [f'twice {NOW} {A}']
    assert window.admit('next', NOW, A, known=True)
    assert window.admit('twice', NOW, A, known=True)
    assert not window.admit('twice', NOW, A, known=True)


def test_expired_ids_leave_the_file_on_restart(tmp_path):
    path = tmp_path / 'seen'
    ReplayWindow(path, now=lambda: NOW).admit('old', NOW, A, known=True)
    ReplayWindow(path, now=lambda: NOW + RETENTION + 1)
    assert lines(path) == []


def test_an_id_that_expired_before_a_restart_counts_for_nobody_after_it(tmp_path):
    path = tmp_path / 'seen'
    time, now = clock()
    ReplayWindow(path, now=now, limit=1).admit('old', NOW, A, known=True)
    time[0] += RETENTION + 1
    window = ReplayWindow(path, now=now, limit=1)
    assert window.admit('new', time[0], A, known=True)
    assert not window.admit('new', time[0], A, known=True)
    assert lines(path) == [f'new {time[0]} {A}']


def test_a_rewrite_takes_expired_ids_out_of_their_client_s_count(tmp_path, monkeypatch):
    monkeypatch.setattr(replay, 'COMPACT_SLACK', 0)
    path = tmp_path / 'seen'
    time, now = clock()
    window = ReplayWindow(path, now=now, limit=2)
    window.admit('ahead', NOW + WINDOW, C, known=True)
    window.admit('behind', NOW - WINDOW, B, known=True)
    time[0] = NOW + WINDOW + 1
    for i in range(8):
        window.admit(f'other{i}', time[0], A, known=True)
    assert not any(line.startswith('behind') for line in lines(path))
    for i in range(3):
        assert window.admit(f'next{i}', time[0], B, known=True)
    assert lines(path)[-1] == f'next2 {time[0]} {B}'


def test_the_seen_file_is_private(tmp_path):
    path = tmp_path / 'state' / 'nested' / 'seen'
    ReplayWindow(path, now=lambda: NOW).admit('a', NOW, A, known=True)
    assert mode(path) == 0o600 and mode(path.parent) == mode(path.parent.parent) == 0o700


def test_the_window_remembers_what_two_plain_lists_would(tmp_path, monkeypatch):
    """Clients, replays and restarts at random, against the rules written as lists."""
    monkeypatch.setattr(replay, 'STRANGER_LIMIT', 4)
    monkeypatch.setattr(replay, 'COMPACT_SLACK', 2)
    rng = random.Random(0)
    path, limit = tmp_path / 'seen', 3
    time, now = clock()
    window = ReplayWindow(path, now=now, limit=limit)
    known, strangers, sent = [], [], []
    for step in range(4000):
        time[0] += rng.choice((0, 0, 0, 1, 40))
        if rng.random() < 0.02:
            window = ReplayWindow(path, now=now, limit=limit)
            known = [event for event in known if event[1] >= time[0] - RETENTION]
            strangers = []
        sent = [event for event in sent if abs(time[0] - event[1]) <= WINDOW]
        if sent and rng.random() < 0.4:
            event = rng.choice(sent)
        else:
            # Never dated ahead: expired ids then precede fresh ones, so rewrites change no answer.
            event = (f'id{step}', time[0], rng.choice((A, B, C)))
            sent.append(event)
        is_known = rng.random() < 0.7
        is_new = event not in known and event not in strangers
        assert window.admit(*event, known=is_known) is is_new, step
        if not is_new:
            continue
        kept = known if is_known else strangers
        kept.append(event)
        counted = [other for other in kept if other[2] == event[2] or not is_known]
        if len(counted) > (limit if is_known else 4):
            kept.remove(counted[0])
        while kept[0][1] < time[0] - RETENTION:
            kept.pop(0)
