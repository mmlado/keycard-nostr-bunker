"""Stand-ins for stdin and stdout: a terminal or not, with answers typed into a pipe."""

import io
import os
import weakref
from typing import Callable

from keycard_nostr_bunker.terminal import Terminal


class Screen(io.StringIO):
    """stdout: keeps what is printed, and tells on_prompt when an approval prompt is printed."""

    def __init__(self, tty: bool = True, on_prompt: Callable[[str], None] | None = None):
        super().__init__()
        self.tty = tty
        self._on_prompt = on_prompt

    def isatty(self) -> bool:
        return self.tty

    def write(self, text: str) -> int:
        written = super().write(text)
        if self._on_prompt and text.endswith('anything else to refuse: '):
            self._on_prompt(text)
        return written


class Keyboard:
    """stdin: typed text waits in a pipe, which no flush empties, or with pty=True in a pty."""

    def __init__(self, tty: bool = True, pty: bool = False):
        self.tty = tty
        self._pty = pty
        self._pipe: tuple[int, int] | None = None

    def isatty(self) -> bool:
        return self.tty

    def fileno(self) -> int:
        return self._ends()[0]

    def type(self, text: str) -> None:
        os.write(self._ends()[1], text.encode())

    def _ends(self) -> tuple[int, int]:
        if self._pipe is None:
            if self._pty:
                main, other = os.openpty()
                self._pipe = (other, main)
            else:
                self._pipe = os.pipe()
            weakref.finalize(self, _close, self._pipe)
        return self._pipe


def _close(ends: tuple[int, int]) -> None:
    for fd in ends:
        os.close(fd)


def headless(**options) -> Terminal:
    return Terminal(Keyboard(tty=False), Screen(tty=False), **options)


def approving(tty: bool = True) -> tuple[Terminal, Screen]:
    """A terminal at which each client is approved by typing the code its prompt shows.

    Typed only once the prompt is printed: a pipe has no input queue to flush.
    """
    keyboard = Keyboard()
    screen = Screen(tty, on_prompt=lambda text: keyboard.type(
        text.rsplit('Type ', 1)[1].split()[0] + '\n'))
    return Terminal(keyboard, screen, timeout=5), screen
