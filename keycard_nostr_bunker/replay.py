"""The replay window: which request events are fresh, and not served before."""

import os
import re
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Callable

from .state import FILE_MODE, make_private_dir, write_private

WINDOW = 60
# Longer than the window, so a small step back of the clock forgets no fresh id.
RETENTION = 2 * WINDOW
KNOWN_LIMIT = 4096
STRANGER_LIMIT = 1024
# Keeps a file with few live ids from being rewritten at almost every request.
COMPACT_SLACK = 256
# A time of at most 19 digits, as a 64-bit clock gives: int() raises on more than 4300.
_LINE = re.compile(rb'\s*([!-~]+)\s+([0-9]{1,19})(?:\s+([0-9a-f]{64}))?\s*')


class ReplayWindow:
    """Decides whether a verified request event may be served.

    Ids of known clients, admitted or waiting for approval, are kept in a file
    so a restart does not serve them twice. Each known client has a limit of its
    own, so its requests push out only its own older ids. Strangers' ids stay in
    one small in-memory set, so a flood cannot crowd known clients' ids out.
    After a restart that forgot them, a replayed stranger request is either a
    connect, which is harmless, or a request the client itself sent shortly
    before it was admitted. Safe to call from several threads.
    """

    def __init__(self, path: Path | None = None, now: Callable[[], float] = time.time,
                 limit: int = KNOWN_LIMIT):
        self._now = now
        self._known = _SeenIds(path, RETENTION, limit, now)
        self._strangers = _SeenIds(None, RETENTION, STRANGER_LIMIT, now)
        self._lock = threading.Lock()

    def since(self) -> int:
        """The oldest created_at worth asking a relay for."""
        return int(self._now()) - WINDOW

    def admit(self, event_id: str, created_at: int, client: str, known: bool) -> bool:
        """Record an event from client that may be served. False if it was served
        before; ValueError if it is not fresh. Call it only after the signature
        checked out, or a forged event could block the real one or count against
        another client's limit. client is the pubkey that signed it. A line of the
        file whose third field is not 64 lower-case hex characters is skipped at the
        next start."""
        # Not abs(now - created_at): that raises OverflowError for an integer no float can hold.
        if not created_at - WINDOW <= self._now() <= created_at + WINDOW:
            raise ValueError(f'created_at {created_at} is outside the {WINDOW}s window')
        with self._lock:
            if event_id in self._known or event_id in self._strangers:
                return False
            if known:
                self._known.record(event_id, created_at, client)
            else:
                self._strangers.record(event_id, created_at)
        return True


class _SeenIds:
    """Ids with their created_at and owner, newest last, at most limit for each owner.

    With a path they survive a restart: the file is appended to, and rewritten
    once it carries twice the live ids, dropping those older than max_age.
    """

    def __init__(self, path: Path | None, max_age: int, limit: int, now: Callable[[], float]):
        self._path = path
        self._max_age = max_age
        self._limit = limit
        self._now = now
        self._ids: OrderedDict[str, tuple[int, str]] = OrderedDict()
        self._by_owner: dict[str, deque[str]] = {}
        self._lines = 0
        if path is not None and path.exists():
            for line in path.read_bytes().splitlines():
                match = _LINE.fullmatch(line)
                if match is None:
                    continue
                # No third field: written before ids had owners.
                event_id, created_at, owner = (field.decode() for field in match.groups(b''))
                if event_id not in self._ids:
                    self._add(event_id, int(created_at), owner)
            self._compact()

    def __contains__(self, event_id: str) -> bool:
        return event_id in self._ids

    def __len__(self) -> int:
        return len(self._ids)

    def record(self, event_id: str, created_at: int, owner: str = '') -> None:
        if event_id in self._ids:
            return
        self._add(event_id, created_at, owner)
        self._expire()
        if self._path is None:
            return
        if self._lines >= 2 * len(self._ids) + COMPACT_SLACK:
            self._compact()
            return
        make_private_dir(self._path.parent)
        fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, FILE_MODE)
        with os.fdopen(fd, 'a') as f:
            f.write(_line(event_id, created_at, owner))
        self._lines += 1

    def _add(self, event_id: str, created_at: int, owner: str) -> None:
        self._ids[event_id] = created_at, owner
        owned = self._by_owner.setdefault(owner, deque())
        owned.append(event_id)
        if len(owned) > self._limit:
            del self._ids[owned.popleft()]

    def _expire(self) -> None:
        cutoff = self._now() - self._max_age
        while self._ids and next(iter(self._ids.values()))[0] < cutoff:
            _, (_, owner) = self._ids.popitem(last=False)
            owned = self._by_owner[owner]
            owned.popleft()
            if not owned:
                del self._by_owner[owner]

    def _compact(self) -> None:
        assert self._path is not None
        cutoff = self._now() - self._max_age
        self._ids = OrderedDict((k, v) for k, v in self._ids.items() if v[0] >= cutoff)
        self._by_owner = {}
        for event_id, (_, owner) in self._ids.items():
            self._by_owner.setdefault(owner, deque()).append(event_id)
        write_private(self._path, ''.join(_line(k, *v) for k, v in self._ids.items()))
        self._lines = len(self._ids)


def _line(event_id: str, created_at: int, owner: str) -> str:
    return f'{event_id} {created_at} {owner}\n' if owner else f'{event_id} {created_at}\n'
