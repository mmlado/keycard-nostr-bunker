"""The person at the terminal, if any: asked for the PIN and approvals, shown the URL."""

import contextlib
import functools
import getpass
import logging
import os
import select
import sys
import termios
import threading
from typing import Callable, TextIO

from .admission import Approver, defer
from .perms import Permissions

log = logging.getLogger(__name__)

APPROVAL_TIMEOUT = 60


def _is_terminal(stream: TextIO | None) -> bool:
    """False too for a closed stream, and for the None of a descriptor closed at the start."""
    try:
        return stream is not None and stream.isatty()
    except ValueError:
        return False


def _in_background(fd: int) -> bool:
    """Whether this process is in the terminal's background, where a flush or a read stops it."""
    try:
        return os.tcgetpgrp(fd) != os.getpgrp()
    except OSError:
        # Only the controlling terminal stops a job.
        return False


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

    @functools.cached_property
    def asks(self) -> bool:
        """Whether someone at a terminal on stdin can answer."""
        return _is_terminal(self._in)

    @functools.cached_property
    def _shows(self) -> bool:
        return _is_terminal(self._out)

    # Cached, so the log line at the start and every identity's approver agree.
    @functools.cached_property
    def prompts(self) -> bool:
        """Whether approvals are asked here: stdin and stdout on a terminal, in its foreground."""
        return self.asks and self._shows and not _in_background(self._in.fileno())

    @property
    def interactive(self) -> bool:
        """Whether setup can ask its questions here and show their answers."""
        return self.asks and self._shows

    def ask_hidden(self, text: str) -> str | None:
        """Ask without echo; None when no one is at the terminal to type it."""
        return self._hidden(text) if self.asks else None

    def show(self, text: str) -> bool:
        """Print text that logs must not hold; False unless it was printed or is held."""
        if not self._shows:
            return False
        with self._output:
            if self._prompting:
                self._held.append(text)
            else:
                try:
                    self._print(text)
                except OSError:
                    return False
        return True

    def approver(self, label: str = '') -> Approver:
        """Ask here whether a client may connect; where prompts is false, every client waits."""
        if not self.prompts:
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
            except OSError as e:
                log.warning('%sThe approval prompt for client %s failed: %s',
                            f'[{label}] ' if label else '', client, e)
                return None
            finally:
                with self._output:
                    self._prompting = False
                    held, self._held = self._held, []
                    for text in held:
                        with contextlib.suppress(OSError):
                            self._print(text)
        finally:
            self._busy.release()

    def _ask(self, client: str, perms: Permissions, label: str) -> bool | None:
        code = client[:4]
        fd = self._in.fileno()
        if _in_background(fd):
            return None
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except (termios.error, OSError):
            pass
        to = f' to identity {label}' if label else ''
        self._out.write(f'\nClient {client} asks to connect{to}.\nIt requests: {perms.describe()}\n'
                        f'Type {code} to approve, anything else to refuse: ')
        self._out.flush()
        ready, _, _ = select.select([self._in], [], [], self._timeout)
        if _in_background(fd):
            return None
        if not ready:
            self._print('\nNo answer, refused')
            return False
        typed = os.read(fd, 1024)
        if not typed:
            return None
        return typed.decode(errors='replace').partition('\n')[0].strip() == code

    def _print(self, text: str) -> None:
        print(text, file=self._out, flush=True)
