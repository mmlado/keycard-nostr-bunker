"""Relays for tests: a websocket server a test plays, and an in-memory Relay for the pool."""

import asyncio
import json
import time
from http import HTTPStatus
from typing import Any, Callable

from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Request, Response


class StandInRelay:
    """A relay on 127.0.0.1 that the test plays: it records, the test speaks for it."""

    def __init__(self) -> None:
        self.connections: list[list[Any]] = []
        self.close_codes: list[int | None] = []
        self.port = 0
        self._server: Server | None = None
        self._ws: ServerConnection | None = None
        self._down = False
        self._read = 0

    @property
    def url(self) -> str:
        return f'ws://127.0.0.1:{self.port}'

    @property
    def received(self) -> list[Any]:
        return [message for connection in self.connections for message in connection]

    async def __aenter__(self) -> 'StandInRelay':
        self._server = await serve(self._serve, '127.0.0.1', 0, process_request=self._admit)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._server is not None
        self._server.close(close_connections=True)
        await self._server.wait_closed()

    def _admit(self, connection: ServerConnection, request: Request) -> Response | None:
        if self._down:
            return connection.respond(HTTPStatus.SERVICE_UNAVAILABLE, 'down\n')
        return None

    async def go_down(self) -> None:
        """Close the connection and turn new ones away with HTTP 503."""
        # The listener stays: a freed port can be taken by another process.
        self._down = True
        if self._ws is not None:
            await self._ws.close(1001)

    def come_back(self) -> None:
        self._down = False

    async def _serve(self, ws: ServerConnection) -> None:
        self._ws = ws
        messages: list[Any] = []
        self.connections.append(messages)
        try:
            async for raw in ws:
                messages.append(json.loads(raw))
        except ConnectionClosed:
            pass
        self.close_codes.append(ws.close_code)

    async def wait_for(self, condition: Callable[[], Any], timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError(f'nothing happened in {timeout}s')
            await asyncio.sleep(0.005)

    async def next_message(self, timeout: float = 5.0) -> Any:
        """The first message received that no earlier call returned."""
        await self.wait_for(lambda: len(self.received) > self._read, timeout)
        self._read += 1
        return self.received[self._read - 1]

    async def send(self, message: Any) -> None:
        """Send a message on the newest connection; a str goes as it is, anything else as JSON."""
        assert self._ws is not None
        await self._ws.send(message if isinstance(message, str) else json.dumps(message))

    async def close(self, code: int = 1000) -> None:
        assert self._ws is not None
        await self._ws.close(code)

    def abort(self) -> None:
        """Cut the connection without a closing handshake."""
        assert self._ws is not None
        self._ws.transport.abort()


class FakeRelay:
    """A Relay in memory: the test hands requests to on_request and reads what was published."""

    def __init__(self, url: str, on_request: Callable, fail: bool = False):
        self.url, self.on_request, self.fail = url, on_request, fail
        self.published: list[dict] = []
        self.started = self.stopped = False

    @classmethod
    def factory(cls, made: list['FakeRelay'], failing: Any = ()) -> Callable:
        """A RelayFactory that adds each relay to made; one in failing fails every publish."""
        def make(url: str, on_request: Callable) -> 'FakeRelay':
            made.append(cls(url, on_request, fail=url in failing))
            return made[-1]
        return make

    def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.stopped = True

    async def publish(self, event: dict) -> bool:
        if self.fail:
            raise ConnectionError('relay gone')
        if self.stopped:
            return False
        self.published.append(event)
        return True
