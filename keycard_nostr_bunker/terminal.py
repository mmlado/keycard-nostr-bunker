"""The person at the terminal, if any: asked for the PIN and approvals, shown the URL."""

import functools
import getpass
import os
import select
import sys
import termios
import threading
from typing import Callable, TextIO

from .admission import Approver, defer
from .perms import Permissions

APPROVAL_TIMEOUT = 60


class Terminal:
    """Questions for the person at this terminal, and text that must stay out of the logs."""

    def __init__(self, stdin: TextIO | None = None, stdout: TextIO | None = None, *,
                 timeout: float = APPROVAL_TIMEOUT,
                 hidden: Callable[[str], str] = getpass.getpass):
        self._in = sys.stdin if stdin is None else stdin
        self._out = sys.stdout if stdout is None else stdout
        self._timeout = timeout
        self._hidden = hidden
        self._busy = threading.Lock()
        self._output = threading.Lock()
        self._prompting = False
        self._held: list[str] = []

    # Checked on first use: commands that never ask must still run with stdin or stdout closed.
    @functools.cached_property
    def asks(self) -> bool:
        """Whether someone at a terminal on stdin can answer."""
        return self._in.isatty()

    @functools.cached_property
    def _shows(self) -> bool:
        return self._out.isatty()

    @property
    def interactive(self) -> bool:
        """Whether setup can ask its questions here and show their answers."""
        return self.asks and self._shows

    def ask_hidden(self, text: str) -> str | None:
        """Ask without echo; None when no one is at the terminal to type it."""
        return self._hidden(text) if self.asks else None

    def show(self, text: str) -> bool:
        """Print text that logs must not hold; False when stdout is not a terminal."""
        if not self._shows:
            return False
        with self._output:
            if self._prompting:
                self._held.append(text)
            else:
                self._print(text)
        return True

    def approver(self, label: str = '') -> Approver:
        """Ask here whether a client may connect; without a terminal, every client waits."""
        if not self.asks:
            return defer

        def approve(client: str, perms: Permissions) -> bool | None:
            return self._approve(client, perms, label)
        return approve

    def _approve(self, client: str, perms: Permissions, label: str) -> bool | None:
        if not self._busy.acquire(blocking=False):
            return None
        try:
            with self._output:
                self._prompting = True
            try:
                return self._ask(client, perms, label)
            finally:
                with self._output:
                    self._prompting = False
                    held, self._held = self._held, []
                    for text in held:
                        self._print(text)
        finally:
            self._busy.release()

    def _ask(self, client: str, perms: Permissions, label: str) -> bool:
        code = client[:4]
        fd = self._in.fileno()
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except (termios.error, OSError):
            pass
        to = f' to identity {label}' if label else ''
        self._out.write(f'\nClient {client} asks to connect{to}.\nIt requests: {perms.describe()}\n'
                        f'Type {code} to approve, anything else to refuse: ')
        self._out.flush()
        ready, _, _ = select.select([self._in], [], [], self._timeout)
        if not ready:
            self._print('\nNo answer, refused')
            return False
        answer = os.read(fd, 1024).decode(errors='replace').partition('\n')[0].strip()
        return answer == code

    def _print(self, text: str) -> None:
        print(text, file=self._out, flush=True)
