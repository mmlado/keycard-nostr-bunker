"""Install the bunker as a systemd user service."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from .pin import CREDENTIAL, stored_pin_file

UNIT_NAME = 'keycard-nostr-bunker.service'

Runner = Callable[..., Any]


class PathError(ValueError):
    """A path that a systemd unit cannot hold."""


def unit_dir() -> Path:
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return base / 'systemd' / 'user'


def unit_path() -> Path:
    return unit_dir() / UNIT_NAME


def executable() -> Path:
    """The keycard-nostr-bunker command this process was started as."""
    candidate = Path(sys.argv[0])
    if candidate.name == 'keycard-nostr-bunker' and candidate.exists():
        return candidate.resolve()
    sibling = Path(sys.executable).with_name('keycard-nostr-bunker')
    if sibling.exists():
        return sibling.resolve()
    found = shutil.which('keycard-nostr-bunker')
    if found:
        return Path(found).resolve()
    raise FileNotFoundError('keycard-nostr-bunker command not found on PATH')


def _quote(path: Path) -> str:
    """A systemd command-line argument: quoted, with specifiers escaped."""
    text = str(path).replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%')
    return f'"{text}"'


def _refuse_line_break(what: str, path: Path) -> None:
    text = str(path)
    if '\n' in text or '\r' in text:
        raise PathError(f'{what} {text!r} holds a line break, which a systemd unit cannot hold')


def _refuse_special_characters(path: Path) -> None:
    text = str(path)
    if any(c < ' ' or c in '\x7f"\'\\' for c in text):
        raise PathError(f'the path of the keycard-nostr-bunker command {text!r} holds a control '
                        'character, a quote or a backslash, which systemd refuses in the path '
                        'of a program')


def unit_text(exe: Path, config: Path, credential: Path | None) -> str:
    _refuse_line_break('the config path', config)
    load = ''
    if credential:
        _refuse_line_break('the path of the stored PIN', credential)
        load = f'LoadCredential={CREDENTIAL}:{str(credential).replace("%", "%%")}\n'
    _refuse_special_characters(exe)
    # systemd expands ${NAME} and $$ in an argument, but not in the path of the program.
    argument = _quote(config).replace('$', '$$')
    return (
        '[Unit]\n'
        'Description=keycard-nostr-bunker NIP-46 remote signer\n'
        'After=network-online.target\n'
        'Wants=network-online.target\n'
        '\n'
        '[Service]\n'
        f'ExecStart={_quote(exe)} run --config {argument}\n'
        f'{load}'
        'Restart=always\n'
        'RestartSec=5\n'
        '\n'
        '[Install]\n'
        'WantedBy=default.target\n'
    )


def install(config: Path, run: Runner = subprocess.run) -> Path:
    """Write the unit for this config, then enable and start it."""
    config = config.resolve()
    if not config.exists():
        raise FileNotFoundError(f'{config} does not exist')
    credential = stored_pin_file(config)
    text = unit_text(executable(), config, credential if credential.exists() else None)
    path = unit_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    _systemctl(run, 'daemon-reload')
    _systemctl(run, 'enable', '--now', UNIT_NAME)
    return path


def uninstall(run: Runner = subprocess.run) -> bool:
    """Stop and disable the service and remove the unit; False if not installed."""
    path = unit_path()
    if not path.exists():
        return False
    run(['systemctl', '--user', 'disable', '--now', UNIT_NAME])
    path.unlink()
    _systemctl(run, 'daemon-reload')
    return True


def _systemctl(run: Runner, *args: str) -> None:
    run(['systemctl', '--user', *args], check=True)
