"""The card PIN: where it comes from, and when it may be sent to a card."""

import getpass
import logging
import os
import secrets
import sys
from pathlib import Path
from typing import Callable, Mapping

from .errors import CardError
from .state import StateDir, write_private

log = logging.getLogger(__name__)

CREDENTIAL = 'pin'
_ENV = 'KEYCARD_NOSTR_BUNKER_PIN'


def six_digits(pin: str) -> bool:
    """The only form of PIN a Keycard can verify."""
    return len(pin) == 6 and pin.isascii() and pin.isdigit()


def _terminal(text: str) -> str | None:
    return getpass.getpass(text) if sys.stdin.isatty() else None


class CardPin:
    """The user card's PIN for one run, and the cards that must not be sent it again."""

    def __init__(self, pin: str, mark: str | None, record: Path):
        self._pin = pin
        # A line break would split its record line; with no mark, only deleting the record retries.
        self._mark = None if mark is not None and '\n' in mark else mark
        self._record = record
        self._refused: set[bytes] = set()

    @classmethod
    def resolve(cls, config_pin: str, config_path: Path, state: StateDir, *,
                environ: Mapping[str, str] = os.environ,
                prompt: Callable[[str], str | None] = _terminal) -> 'CardPin':
        """Take the PIN from its first source; the only call that may ask for it."""
        pin, mark = _first_source(config_pin, config_path, environ, prompt)
        return cls(pin, mark, state.pin_rejected)

    def unlock(self, key_uid: bytes, retries: int | None,
               verify: Callable[[str], bool]) -> None:
        """Pass the PIN to verify, unless that repeats a refusal or could block the card.

        verify runs at most once, after the gates; False means a wrong PIN and is recorded,
        and an exception it raises passes through with nothing remembered.
        """
        if key_uid in self._refused or self._refused_earlier(key_uid):
            self._refused.add(key_uid)
            raise CardError('PIN was rejected for this card earlier; fix the PIN and restart',
                            f'or delete {self._record} to try the same PIN again')
        if retries == 0:
            raise CardError('PIN is blocked; unblock it with the PUK')
        if retries is not None and retries <= 1:
            self._refused.add(key_uid)
            raise CardError(f'only {retries} PIN attempt left; not spending it. '
                            'Check the PIN with keycard-cli, or unblock it with the PUK')
        if not verify(self._pin):
            self._refused.add(key_uid)
            self._remember(key_uid)
            raise CardError('wrong PIN; not retrying, to keep the card from blocking')
        self._forget(key_uid)

    def _refused_earlier(self, key_uid: bytes) -> bool:
        """Whether an earlier run had this card refuse its PIN, which cannot have changed since."""
        marks = [mark for uid, mark in self._lines() if uid == key_uid.hex()]
        if not marks:
            return False
        return self._mark is None or marks[-1] == self._mark

    def _remember(self, key_uid: bytes) -> None:
        """Nothing derived from the PIN goes in: a refused PIN is often a near miss."""
        others = [line for line in self._lines() if line[0] != key_uid.hex()]
        self._write(others + [(key_uid.hex(), self._mark or '-')])

    def _forget(self, key_uid: bytes) -> None:
        lines = self._lines()
        kept = [line for line in lines if line[0] != key_uid.hex()]
        if len(kept) == len(lines):
            return
        if kept:
            self._write(kept)
        else:
            self._record.unlink(missing_ok=True)

    def _lines(self) -> list[tuple[str, str]]:
        """The record: key UID in hex and source mark, one line for each card that refused."""
        try:
            # read_text would also end a line at a '\r', which a mark's path can hold.
            with self._record.open(newline='') as f:
                text = f.read()
        except FileNotFoundError:
            return []
        fields = [line.split(maxsplit=1) for line in map(str.strip, text.split('\n')) if line]
        if not fields or any(len(pair) != 2 for pair in fields):
            # The old record held a hash of the refused PIN; drop it rather than keep it.
            log.warning('Keycard: dropped an old %s; the PIN will be tried once', self._record)
            self._record.unlink(missing_ok=True)
            return []
        return [(uid, mark) for uid, mark in fields]

    def _write(self, lines: list[tuple[str, str]]) -> None:
        write_private(self._record, ''.join(f'{uid} {mark}\n' for uid, mark in lines))


def stored_pin_file(config_path: Path) -> Path:
    return config_path.with_name(CREDENTIAL)


def store_pin(config_path: Path, pin: str) -> Path:
    path = stored_pin_file(config_path)
    write_private(path, pin + '\n')
    return path


def service_pin_problem(config_pin: str, config_path: Path) -> str | None:
    """Why a service should not be installed for this config's PIN; None when it may be."""
    stored = stored_pin_file(config_path.resolve())
    if not config_pin and not stored.exists():
        return ('A service has no terminal to ask for the PIN. Either write the PIN to '
                f'{stored} (mode 0600), or set keycard.pin in {config_path} and chmod 600 '
                'that file')
    if stored.exists() and os.stat(stored).st_mode & 0o077:
        return f'{stored} is readable by other users; run: chmod 600 {stored}'
    return None


def _first_source(config_pin: str, config_path: Path, environ: Mapping[str, str],
                  prompt: Callable[[str], str | None]) -> tuple[str, str | None]:
    """The PIN, and a mark that changes whenever the PIN may have; None when nothing tells."""
    if config_pin:
        return _checked(config_pin, 'in keycard.pin'), _file_mark(config_path)
    if environ.get(_ENV):
        return _checked(environ[_ENV], f'in {_ENV}'), None
    credentials = environ.get('CREDENTIALS_DIRECTORY')
    if credentials and (Path(credentials) / CREDENTIAL).exists():
        # A decode error would quote the PIN's bytes; a replaced byte is refused as malformed.
        credential = (Path(credentials) / CREDENTIAL).read_text(errors='replace').strip()
        if credential:
            # systemd copies the credential afresh at every start; the file it copies tells.
            return (_checked(credential, f'in the systemd credential {CREDENTIAL}'),
                    _file_mark(stored_pin_file(config_path.resolve())))
        log.warning('Keycard: the systemd credential %s is empty', CREDENTIAL)
    typed = prompt('Keycard PIN: ')
    if typed:
        # Someone types it, so every run may bring another PIN.
        return _checked(typed, 'typed at the prompt'), f'prompt {secrets.token_hex(8)}'
    raise CardError(f'no PIN: set keycard.pin, {_ENV}, or a systemd credential '
                    f'named {CREDENTIAL}')


def _checked(pin: str, where: str) -> str:
    if not six_digits(pin):
        raise CardError(f'the PIN {where} is not six digits, 0 to 9; nothing was sent to the card')
    return pin


def _file_mark(path: Path) -> str | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return f'{path.resolve()} {st.st_ino} {st.st_mtime_ns}'
