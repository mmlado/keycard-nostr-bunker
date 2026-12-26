"""Stand-ins for stdin and stdout, a terminal or not, and a shell's job on a real terminal."""

import errno
import fcntl
import io
import json
import os
import signal
import subprocess
import sys
import termios
import weakref
from typing import Any, Callable

from keycard_nostr_bunker.terminal import Terminal


class Screen(io.StringIO):
    """stdout: keeps what is printed, and tells on_prompt when an approval prompt is printed.

    Once gone is set, every write fails as on a terminal that hung up.
    """

    def __init__(self, tty: bool = True, on_prompt: Callable[[str], None] | None = None):
        super().__init__()
        self.tty = tty
        self.gone = False
        self._on_prompt = on_prompt

    def isatty(self) -> bool:
        return self.tty

    def write(self, text: str) -> int:
        if self.gone:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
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

    def hang_up(self) -> None:
        """Close the end that types, which ends the input and hangs up a pty."""
        self._ends()
        self._close_typing_end()

    def _ends(self) -> tuple[int, int]:
        if self._pipe is None:
            if self._pty:
                main, other = os.openpty()
                self._pipe = (other, main)
            else:
                self._pipe = os.pipe()
            weakref.finalize(self, os.close, self._pipe[0])
            self._close_typing_end = weakref.finalize(self, os.close, self._pipe[1])
        return self._pipe


def headless(**options) -> Terminal:
    return Terminal(Keyboard(tty=False), Screen(tty=False), **options)


def approving() -> tuple[Terminal, Screen]:
    """A terminal at which each client is approved by typing the code its prompt shows.

    Typed only once the prompt is printed: a pipe has no input queue to flush.
    """
    keyboard = Keyboard()
    screen = Screen(on_prompt=lambda text: keyboard.type(
        text.rsplit('Type ', 1)[1].split()[0] + '\n'))
    return Terminal(keyboard, screen, timeout=5), screen


class Job(Keyboard):
    """stdin of a shell's job: its controlling terminal, on which out is a stdout."""

    def __init__(self) -> None:
        super().__init__(pty=True)
        fcntl.ioctl(self.fileno(), termios.TIOCSCTTY, 0)
        self.out = open(self.fileno(), 'w', closefd=False)

    def foreground(self) -> None:
        self._hand_to(os.getpgrp())

    def background(self) -> None:
        self._hand_to(os.getsid(0))

    def behind_another_job(self) -> None:
        """In the background with a job started later, not the shell, in the foreground."""
        other = subprocess.Popen(['sleep', '20'], process_group=0)
        weakref.finalize(self, lambda: (other.kill(), other.wait()))
        self._hand_to(other.pid)

    def shown(self, end: str) -> str:
        """What the terminal shows next, up to end."""
        seen = b''
        while not (text := seen.decode().replace('\r\n', '\n')).endswith(end):
            seen += os.read(self._ends()[1], 4096)
        return text

    def _hand_to(self, group: int) -> None:
        # Unblocked, the signal would stop a job that does this from the background.
        signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTTOU])
        os.tcsetpgrp(self.fileno(), group)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTTOU])


def child_env() -> dict[str, str]:
    """The environment of a Python that imports what this one can."""
    return {**os.environ, 'PYTHONPATH': os.pathsep.join(sys.path)}


def in_a_job(work: Callable[..., Any], *args: str) -> Any:
    """What work(job, *args) returns when it runs as a shell's job; one that is stopped fails.

    work is a function of a test module, and what it returns goes through JSON.
    """
    module = work.__module__
    done = subprocess.run(
        [sys.executable, '-c',
         f'import terminals, {module}; terminals.lead({module}.{work.__name__})', *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, env=child_env(),
        start_new_session=True, timeout=30)
    assert done.returncode == 0, done.stderr or done.returncode
    return json.loads(done.stdout)


def lead(work: Callable[..., Any]) -> None:
    """The session leader that in_a_job starts: runs work in a job and watches it."""
    job = Job()
    group = os.fork()
    if not group:
        os.setpgid(0, 0)
        # A shell starts its jobs with these at their defaults.
        for sig in (signal.SIGTTIN, signal.SIGTTOU):
            signal.signal(sig, signal.SIG_DFL)
        # Under a wrapper script, a process does not have its group's number.
        if child := os.fork():
            sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
        signal.alarm(20)
        print(json.dumps(work(job, *sys.argv[1:])))
        return
    # Its own terminal hangs up when it exits.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    _, status = os.waitpid(group, os.WUNTRACED)
    if os.WIFSTOPPED(status):
        os.killpg(group, signal.SIGKILL)
        os.waitpid(group, 0)
        sys.exit(f'stopped by {signal.Signals(os.WSTOPSIG(status)).name}')
    sys.exit(os.waitstatus_to_exitcode(status))
