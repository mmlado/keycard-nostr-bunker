import os
import re
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from keycard.constants import DerivationSource
from keycard.parsing.keypath import KeyPath

from .nip01 import MAX_KIND

DEFAULT_KEY_PATH = "m/43'/60'/1581'/0'/0"
SIGNING_POLICIES = ('allowed_kinds', 'all')
SIGNING_KINDS_SETTING = 'signing.allowed_kinds'
USUAL_KINDS = (0, 1, 3, 4, 5, 6, 7, 13, 10002, 10050, 22242)
DEFAULT_PORTS = {'ws': 80, 'wss': 443}
# The applet computes ECDH only under NIP-06 (m/44'/1237') and EIP-1581 (m/43'/60'/1581').
ECDH_PREFIXES = (bytes.fromhex('8000002c800004d5'), bytes.fromhex('8000002b8000003c8000062d'))
MIN_KEY_PATH_DEPTH = 5
DEFAULT_IDENTITY = 'default'
# A name is also a directory name in the state directory.
IDENTITY_NAME = re.compile(r'[a-z0-9_-]{1,32}')
MAX_ACCOUNT = 2**31 - 1


@dataclass
class RelayConfig:
    urls: list[str] = field(default_factory=lambda: ['wss://nos.lol', 'wss://relay.primal.net'])


@dataclass
class KeycardConfig:
    pin: str = ''
    reader: str = ''
    key_path: str = DEFAULT_KEY_PATH
    trust_test_ca: bool = False
    ca_public_keys: list[str] = field(default_factory=list)


@dataclass
class SignerConfig:
    key_file: str = '~/.config/keycard-nostr-bunker/signer.key'


@dataclass
class SigningConfig:
    policy: str = 'allowed_kinds'
    allowed_kinds: list[int] = field(default_factory=lambda: list(USUAL_KINDS))


@dataclass
class ConnectionConfig:
    secret: str = ''
    rotate_secret: bool = True
    approve_clients: bool = False
    authorized_clients: list[str] = field(default_factory=list)


@dataclass
class IdentityEntry:
    """An [[identity]] table: an identity at a NIP-06 account number, besides the default one."""

    name: str = ''
    account: int = 0
    policy: str = ''
    allowed_kinds: list[int] = field(default_factory=list)
    secret: str = ''
    rotate_secret: bool = True


@dataclass
class IdentityConfig:
    name: str
    key_path: str
    signing: SigningConfig
    secret: str = ''
    rotate_secret: bool = True
    kinds_setting: str = SIGNING_KINDS_SETTING


@dataclass
class Config:
    relay: RelayConfig = field(default_factory=RelayConfig)
    keycard: KeycardConfig = field(default_factory=KeycardConfig)
    signer: SignerConfig = field(default_factory=SignerConfig)
    signing: SigningConfig = field(default_factory=SigningConfig)
    connection: ConnectionConfig = field(default_factory=ConnectionConfig)
    extra_identities: list[IdentityConfig] = field(default_factory=list)


def account_key_path(account: int) -> str:
    return f"m/44'/1237'/{account}'/0/0"


_EXPECTED: dict[Any, str] = {
    str: 'a string',
    bool: 'true or false',
    int: 'an integer',
    list[str]: 'a list of strings',
    list[int]: 'a list of integers',
}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _well_typed(kind: Any, value: Any) -> bool:
    if kind is str:
        return isinstance(value, str)
    if kind is bool:
        return isinstance(value, bool)
    if kind is int:
        return _is_int(value)
    if kind == list[str]:
        return isinstance(value, list) and all(isinstance(v, str) for v in value)
    if kind == list[int]:
        return isinstance(value, list) and all(_is_int(v) for v in value)
    return False


def _apply(section_name: str, section: Any, values: Any) -> None:
    if not isinstance(values, dict):
        raise ValueError(f'[{section_name}] must be a table')
    known = {f.name: f for f in fields(section)}
    for key, value in values.items():
        if key not in known:
            raise ValueError(f'unknown key {section_name}.{key}')
        kind = known[key].type
        if not _well_typed(kind, value):
            hint = ', write it in quotes' if kind is str and _is_int(value) else ''
            raise ValueError(f'{section_name}.{key} must be {_EXPECTED[kind]}{hint}')
        setattr(section, key, value)


def _identity(values: Any, cfg: Config) -> IdentityConfig:
    if not isinstance(values, dict):
        raise ValueError('write each identity as an [[identity]] table')
    entry = IdentityEntry()
    _apply('identity', entry, values)
    for key in ('name', 'account'):
        if key not in values:
            raise ValueError(f'each [[identity]] needs {key}')
    if not IDENTITY_NAME.fullmatch(entry.name) or entry.name == DEFAULT_IDENTITY:
        raise ValueError(f'identity.name {entry.name!r}: up to 32 lowercase letters, digits, '
                         f'- and _, and not {DEFAULT_IDENTITY!r}')
    if not 0 <= entry.account <= MAX_ACCOUNT:
        raise ValueError(f'identity {entry.name}: account must be 0 to {MAX_ACCOUNT}')
    _check_kinds(f'identity {entry.name}: allowed_kinds', entry.allowed_kinds)
    signing = cfg.signing
    lists_kinds = 'allowed_kinds' in values
    # Otherwise kinds listed for an identity under [signing] policy = "all" would limit nothing.
    policy = entry.policy if 'policy' in values else (
        'allowed_kinds' if lists_kinds else signing.policy)
    own = SigningConfig(policy, list(entry.allowed_kinds if lists_kinds else signing.allowed_kinds))
    if own.policy not in SIGNING_POLICIES:
        raise ValueError(f'identity {entry.name}: policy must be one of {SIGNING_POLICIES}')
    rotate = (entry.rotate_secret if 'rotate_secret' in values
              else not entry.secret and cfg.connection.rotate_secret)
    if rotate and entry.secret:
        raise ValueError(f'identity {entry.name}: rotate_secret needs an empty secret')
    return IdentityConfig(entry.name, account_key_path(entry.account), own, entry.secret, rotate,
                          'allowed_kinds' if lists_kinds else SIGNING_KINDS_SETTING)


def _identities(values: Any, cfg: Config) -> list[IdentityConfig]:
    if not isinstance(values, list):
        raise ValueError('write each identity as an [[identity]] table')
    identities = [_identity(entry, cfg) for entry in values]
    names: set[str] = set()
    paths = {KeyPath(cfg.keycard.key_path).to_string()}
    secrets = {cfg.connection.secret: 'connection.secret'} if cfg.connection.secret else {}
    for identity in identities:
        if identity.name in names:
            raise ValueError(f'two identities are named {identity.name}')
        names.add(identity.name)
        path = KeyPath(identity.key_path).to_string()
        if path in paths:
            # One key behind two bunker keys: neither signing policy would limit it.
            raise ValueError(f'identity {identity.name}: {identity.key_path} is already the key '
                             'path of another identity')
        paths.add(path)
        if identity.secret in secrets:
            # One secret would admit a client to every identity that has it.
            raise ValueError(f'identity {identity.name}: secret is already '
                             f'{secrets[identity.secret]}')
        if identity.secret:
            secrets[identity.secret] = f'the secret of identity {identity.name}'
    return identities


def validate_key_path(path: str) -> None:
    try:
        key_path = KeyPath(path)
    except (ValueError, TypeError) as e:
        raise ValueError(f'keycard.key_path: {e}') from e
    data = key_path.data
    under_prefix = any(data.startswith(prefix) for prefix in ECDH_PREFIXES)
    if key_path.source != DerivationSource.MASTER or not under_prefix \
            or len(data) < MIN_KEY_PATH_DEPTH * 4:
        raise ValueError("keycard.key_path must be under m/44'/1237' or m/43'/60'/1581' "
                         "with at least 5 levels; the card refuses ECDH elsewhere")


def normalize_relay_url(url: str) -> str:
    """One spelling per relay, so a relay listed twice is one connection."""
    bad = ValueError(f'relay.urls: {url!r} is not a ws:// or wss:// URL')
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise bad from None
    scheme, host = parts.scheme.lower(), parts.hostname
    if scheme not in DEFAULT_PORTS or not host:
        raise bad
    if ':' in host:
        host = f'[{host}]'
    netloc = host if port in (None, DEFAULT_PORTS[scheme]) else f'{host}:{port}'
    return urlunsplit((scheme, netloc, parts.path.rstrip('/'), parts.query, ''))


def _check_kinds(setting: str, kinds: list[int]) -> None:
    if not all(0 <= kind <= MAX_KIND for kind in kinds):
        raise ValueError(f'{setting} must list only kinds from 0 to {MAX_KIND}')


def _validate(cfg: Config) -> None:
    cfg.relay.urls = list(dict.fromkeys(normalize_relay_url(url) for url in cfg.relay.urls))
    for key in cfg.keycard.ca_public_keys:
        if len(key) != 66 or key[:2] not in ('02', '03') or not _is_hex(key):
            raise ValueError('keycard.ca_public_keys: each key is a 33-byte compressed '
                             'point in hex')
    validate_key_path(cfg.keycard.key_path)
    if cfg.signing.policy not in SIGNING_POLICIES:
        raise ValueError(f'signing.policy must be one of {SIGNING_POLICIES}')
    _check_kinds(SIGNING_KINDS_SETTING, cfg.signing.allowed_kinds)
    for key in cfg.connection.authorized_clients:
        if len(key) != 64 or not _is_hex(key):
            raise ValueError(f'connection.authorized_clients: {key!r} is not '
                             'a 64-character hex pubkey')
    cfg.connection.authorized_clients = [key.lower() for key in cfg.connection.authorized_clients]
    if cfg.connection.rotate_secret and cfg.connection.secret:
        raise ValueError('connection.rotate_secret needs an empty connection.secret')


def _check_private(cfg: Config, path: Path) -> None:
    secrets = [cfg.keycard.pin, cfg.connection.secret,
               *(identity.secret for identity in cfg.extra_identities)]
    if any(secrets) and path.exists() and os.stat(path).st_mode & 0o077:
        raise ValueError(f'{path} holds a PIN or secret but other users can read it; '
                         f'run: chmod 600 {path}')


def _is_hex(value: str) -> bool:
    try:
        bytes.fromhex(value)
        return True
    except ValueError:
        return False


def refuse_writable_config(path: Path) -> None:
    """Raise ValueError if other users can write to the config or a directory on the way to it."""
    directories, target = _way_to(path)
    for directory, holds in directories.items():
        if directory.is_dir() and os.stat(directory).st_mode & 0o022:
            raise ValueError(f'{directory} holds {holds} but other users can write to it; '
                             f'move the config, or run: chmod go-w {directory}')
    if path.exists() and os.stat(path).st_mode & 0o022:
        raise ValueError(f'{target} is the config but other users can write to it; '
                         f'move the config, or run: chmod go-w {target}')


# The kernel gives up after as many links.
MAX_LINKS = 40


def _way_to(path: Path) -> tuple[dict[Path, str], Path]:
    """Each directory that holds the config or a link followed to it, and the file it ends at."""
    path = path.absolute()
    directories = {path.parent: 'the config'}
    current, pending, links = Path(path.anchor), list(path.parts[1:]), 0
    while pending:
        step = current / pending.pop(0)
        if step.name == '..':
            current = current.parent
        elif step.is_symlink():
            links += 1
            if links > MAX_LINKS:
                raise ValueError('too many symbolic links on the way to the config')
            directories.setdefault(current, 'a link on the way to the config')
            link = Path(os.readlink(step))
            pending[:0] = link.parts[1:] if link.is_absolute() else link.parts
            current = Path(link.anchor) if link.is_absolute() else current
        elif step.is_dir():
            current = step
        else:
            # The kernel stops at a missing or non-directory component.
            current = step.joinpath(*pending)
            break
    directories.setdefault(current.parent, 'the config')
    return directories, current


@contextmanager
def config_io(path: Path) -> Iterator[None]:
    """Raise an OSError on the config, or on a file written for it, as a ValueError."""
    try:
        yield
    except OSError as e:
        # The source of a rename was just written, so a failed rename is about its target.
        name = e.filename if e.filename2 is None else e.filename2
        where = '' if name in (None, os.fspath(path)) else f'{name}: '
        raise ValueError(where + (e.strerror or str(e))) from e


def load_config(path: str | Path) -> Config:
    cfg = Config()
    path = Path(path)
    refuse_writable_config(path)
    data: dict[str, Any] = {}
    if path.exists():
        with config_io(path):
            text = path.read_text()
        data = tomllib.loads(text)
        sections = {f.name for f in fields(cfg)} - {'extra_identities'}
        for name, values in data.items():
            if name == 'identity':
                continue
            if name not in sections:
                raise ValueError(f'unknown section [{name}]')
            _apply(name, getattr(cfg, name), values)
    # Rotation is the default, but a secret fixed in the config cannot rotate.
    if cfg.connection.secret and 'rotate_secret' not in data.get('connection', {}):
        cfg.connection.rotate_secret = False
    key_file = Path(cfg.signer.key_file).expanduser()
    if not key_file.is_absolute():
        key_file = path.resolve().parent / key_file
    cfg.signer.key_file = str(key_file)
    _validate(cfg)
    if 'identity' in data:
        cfg.extra_identities = _identities(data['identity'], cfg)
    _check_private(cfg, path)
    return cfg
