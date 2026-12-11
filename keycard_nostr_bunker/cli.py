import argparse
import asyncio
import functools
import logging
import os
import select
import signal
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import __version__, service
from .admission import CONFIG, Admission, AdmissionError, Approver, ClientRecord, defer
from .card import CardError, CardIdentity, CardSession, list_readers
from .config import DEFAULT_IDENTITY, Config, load_config
from .configure import SetupCancelled, setup, write_template
from .identity import Identity, identities, named
from .nip46 import Bunker, Router
from .perms import Permissions
from .pin import CardPin, service_pin_problem
from .relay import OnRequest, Relay, RelayConn, RelayFactory, RelayPool
from .signer import Signer, SignerUnavailable, SoftwareSigner
from .replay import ReplayWindow
from .state import StateDir

log = logging.getLogger('keycard_nostr_bunker')

APPROVAL_TIMEOUT = 60
LOG_FORMAT = '%(asctime)s [%(levelname)s] %(message)s'
LOCAL_CONFIG = Path('config.toml')


def default_config() -> Path:
    """config.toml in the working directory if present, else the XDG one."""
    if LOCAL_CONFIG.exists():
        return LOCAL_CONFIG
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return base / 'keycard-nostr-bunker' / 'config.toml'


def warn_if_open(state: StateDir) -> None:
    """Report a state directory other users can enter; it may be shared, so leave it alone."""
    if state.open_to_others():
        log.warning('%s is open to other users; the files in it are private, but run: '
                    'chmod 700 %s', state.path, state.path)


def show_url(identity: Identity, url: str, reason: str,
             say: Callable[[str], None] = print) -> None:
    """Print the URL on a terminal only; it carries the secret and logs persist."""
    if sys.stdout.isatty():
        say(f'\n{identity.tag.strip()}\n{url}\n' if identity.label else f'\n{url}\n')
    else:
        log.info('%s%s; run "keycard-nostr-bunker url%s" to show the bunker URL',
                 identity.tag, reason, _choose(identity))


def _choose(identity: Identity) -> str:
    return f' --identity {identity.label}' if identity.label else ''


class EscapingFormatter(logging.Formatter):
    """Escapes control characters: log text from clients, relays and readers is untrusted.

    In the message line that includes newlines, so nobody can fake a log line;
    tracebacks keep theirs.
    """

    def formatMessage(self, record: logging.LogRecord) -> str:
        return _escape(super().formatMessage(record), keep='')

    def formatException(self, ei: Any) -> str:
        return _escape(super().formatException(ei), keep='\n')

    def formatStack(self, stack_info: str) -> str:
        return _escape(super().formatStack(stack_info), keep='\n')


def _escape(text: str, keep: str) -> str:
    return ''.join(c if c.isprintable() or c in keep else repr(c)[1:-1] for c in text)


class TerminalApprover:
    """Asks at the terminal. A client that arrives while a prompt is open stays pending.

    Other text for the terminal goes through announce, so it never lands inside
    an open prompt.
    """

    def __init__(self, timeout: float = APPROVAL_TIMEOUT):
        self._timeout = timeout
        self._busy = threading.Lock()
        self._out = threading.Lock()
        self._prompting = False
        self._held: list[str] = []

    def announce(self, text: str) -> None:
        """Print now, or as soon as the open prompt has its answer."""
        with self._out:
            if self._prompting:
                self._held.append(text)
            else:
                print(text, flush=True)

    def __call__(self, client: str, perms: Permissions, label: str = '') -> bool | None:
        if not self._busy.acquire(blocking=False):
            return None
        try:
            with self._out:
                self._prompting = True
            try:
                return self._ask(client, perms, label)
            finally:
                with self._out:
                    self._prompting = False
                    held, self._held = self._held, []
                    for text in held:
                        print(text, flush=True)
        finally:
            self._busy.release()

    def _ask(self, client: str, perms: Permissions, label: str) -> bool:
        code = client[:4]
        fd = sys.stdin.fileno()
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except (termios.error, OSError):
            pass
        to = f' to identity {label}' if label else ''
        print(f'\nClient {client} asks to connect{to}.\nIt requests: {perms.describe()}\n'
              f'Type {code} to approve, anything else to refuse: ', end='', flush=True)
        ready, _, _ = select.select([sys.stdin], [], [], self._timeout)
        if not ready:
            print('\nNo answer, refused', flush=True)
            return False
        answer = os.read(fd, 1024).decode(errors='replace').partition('\n')[0].strip()
        return answer == code


def pubkey_arg(value: str) -> str:
    value = value.strip().lower()
    if len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise argparse.ArgumentTypeError('a pubkey is 64 hex characters')
    return value


def install_service(cfg: Config, config_path: Path) -> int:
    problem = service_pin_problem(cfg.keycard.pin, config_path)
    if problem:
        log.error('%s', problem)
        return 1
    try:
        path = service.install(config_path)
    except (OSError, subprocess.CalledProcessError) as e:
        log.error('Service install failed: %s', e)
        return 1
    print(f'Installed and started {path}')
    print(f'Logs:  journalctl --user -u {service.UNIT_NAME} -f')
    print('URL:   keycard-nostr-bunker url')
    print('To keep it running while logged out: loginctl enable-linger')
    return 0


def uninstall_service() -> int:
    try:
        removed = service.uninstall()
    except (OSError, subprocess.CalledProcessError) as e:
        log.error('Service uninstall failed: %s', e)
        return 1
    print('Service removed' if removed else 'Service was not installed')
    return 0


def _row(record: ClientRecord) -> str:
    if record.via == CONFIG:
        return f'{record.pubkey}  from the config'
    when = (time.strftime('%Y-%m-%d %H:%M', time.localtime(record.since))
            if record.since is not None else 'unknown time')
    via = f'  via {record.via}' if record.via else ''
    return f'{record.pubkey}  {when}{via}  requested: {record.perms.describe()}'


def manage_clients(cfg: Config, action: str, pubkey: str | None, name: str | None) -> int:
    try:
        every = identities(cfg) if name is None else [named(cfg, name)]
    except ValueError as e:
        log.error('%s', e)
        return 1
    match action:
        case 'list':
            _rows(cfg, every, Admission.clients, 'No admitted clients')
        case 'pending':
            _rows(cfg, every, Admission.pending, 'No clients waiting for approval')
        case 'approve':
            assert pubkey
            holder = _holder(every, pubkey, lambda admission: any(
                record.pubkey == pubkey for record in admission.pending()))
            if holder is None:
                return 1
            try:
                record = holder.admission().approve(pubkey)
            except AdmissionError as e:
                print(f'{holder.tag}{e}')
                return 1
            print(f'{holder.tag}Approved {pubkey}, requested: {record.perms.describe()}')
        case 'revoke':
            assert pubkey
            holder = _holder(every, pubkey, lambda admission: admission.known(pubkey))
            if holder is None:
                return 1
            return revoke(holder, holder.admission(), pubkey)
    return 0


def _rows(cfg: Config, every: list[Identity],
          records: Callable[[Admission], list[ClientRecord]], empty: str) -> None:
    width = max(len(identity.label) for identity in identities(cfg))
    rows = []
    for identity in every:
        column = f'{identity.label:<{width}}  ' if identity.label else ''
        rows += [column + _row(record) for record in records(identity.admission())]
    print('\n'.join(rows) if rows else empty)


def _holder(every: list[Identity], pubkey: str,
            holds: Callable[[Admission], bool]) -> Identity | None:
    """The one identity that holds the client, else the first; None if several do."""
    if len(every) == 1:
        return every[0]
    holders = [identity for identity in every if holds(identity.admission())]
    if len(holders) > 1:
        print(f'{pubkey} is a client of identities {", ".join(i.name for i in holders)}; '
              'choose one with --identity')
        return None
    return holders[0] if holders else every[0]


def revoke(identity: Identity, admission: Admission, pubkey: str) -> int:
    tag = identity.tag
    result = admission.revoke(pubkey)
    if result.removed:
        print(f'{tag}Revoked {pubkey}')
    if result.dropped_pending:
        print(f'{tag}Dropped the pending request from {pubkey}')
    if result.in_config:
        print(f'{tag}{pubkey} is in connection.authorized_clients; remove it there and restart '
              'the bunker')
    if not (result.removed or result.dropped_pending or result.in_config):
        print(f'{tag}{pubkey} was not an admitted client')
    if result.secret_fixed:
        setting = 'connection.secret' if identity.name == DEFAULT_IDENTITY else 'identity.secret'
        log.warning('%s%s is fixed in the config; change it there, '
                    'or the revoked client can connect again', tag, setting)
    if result.rotated:
        print(f'{tag}Secret rotated; the running bunker uses the new one at once.')
        if identity.bunker_key() is not None:
            print(identity.url(admission))
    return 1 if result.in_config else 0


def show_url_command(cfg: Config, name: str | None) -> int:
    try:
        identity = named(cfg, name or DEFAULT_IDENTITY)
    except ValueError as e:
        log.error('%s', e)
        return 1
    if identity.bunker_key() is None:
        log.error('%s does not exist yet; run the bunker once first', identity.state.signer_key)
        return 1
    print(identity.url(identity.admission()))
    return 0


def open_card(cfg: Config, config_path: Path,
              every: list[Identity]) -> tuple[CardSession, list[CardIdentity]]:
    """One card session for every identity; the PIN record stays with the default identity."""
    pin = CardPin.resolve(cfg.keycard.pin, config_path, Identity(cfg).state)
    session = CardSession(cfg.keycard, pin)
    users = [session.add_identity(identity.key_path, identity.state.user_pubkey, identity.label)
             for identity in every]
    session.start()
    if session.refused:
        log.error('Keycard: refused: %s', session.refused)
    elif not session.present and not session.held_elsewhere:
        log.warning('Keycard: not present, waiting for it')
    return session, users


def _bunker(identity: Identity, user: Signer, approver: Approver | None,
            say: Callable[[str], None], replay: ReplayWindow) -> Bunker:
    if isinstance(approver, TerminalApprover) and identity.label:
        approver = functools.partial(approver, label=identity.label)

    def rotated() -> None:
        show_url(identity, identity.url(admission), 'Secret rotated', say)

    admission = identity.admission(approver, on_rotate=rotated)
    log.info('%sAdmitted clients: %d', identity.tag, len(admission.clients()))
    waiting = len(admission.pending())
    if approver is None and waiting:
        log.warning('%sClients waiting for approval: %d; with approve_clients off they need a '
                    'current URL, or keycard-nostr-bunker clients approve <pubkey>%s',
                    identity.tag, waiting, _choose(identity))
    return Bunker(identity.make_bunker_key(), user, identity.signing, admission, replay,
                  identity.label, identity.kinds_setting)


async def run(cfg: Config, served: list[tuple[Identity, Signer]],
              relay_factory: RelayFactory | None = None,
              stop: asyncio.Event | None = None) -> None:
    """Serve requests until stop is set; without a stop event, until SIGINT or SIGTERM.

    served pairs each identity with the key that signs for it.
    """
    approver: Approver | None = None
    if cfg.connection.approve_clients:
        interactive = sys.stdin.isatty()
        approver = TerminalApprover() if interactive else defer
        how = 'a prompt here' if interactive else 'keycard-nostr-bunker clients approve <pubkey>'
        log.info('New clients need approval: %s', how)

    say = approver.announce if isinstance(approver, TerminalApprover) else print
    # One window for all: it goes by event id, which no two identities share.
    replay = ReplayWindow(Identity(cfg).state.seen)
    bunkers = [(identity, _bunker(identity, user, approver, say, replay))
               for identity, user in served]
    router = Router([bunker for _, bunker in bunkers])

    def connect_relay(url: str, on_request: OnRequest) -> Relay:
        return RelayConn(url, router.bunker_keys, replay.since, on_request)

    pool = RelayPool(cfg.relay.urls, router.handle, relay_factory or connect_relay)
    if stop is None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
    pool.start()

    for identity, bunker in bunkers:
        show_url(identity, identity.url(bunker.admission), 'Bunker ready')
    try:
        await stop.wait()
    finally:
        log.info('Shutting down')
        await pool.stop()


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('-c', '--config', metavar='FILE', default=argparse.SUPPRESS,
                        help='TOML config file (default: config.toml here, '
                             'else ~/.config/keycard-nostr-bunker/config.toml)')
    common.add_argument('-v', '--verbose', action='store_true', default=argparse.SUPPRESS,
                        help='debug logging')

    parser = argparse.ArgumentParser(prog='keycard-nostr-bunker', parents=[common],
                                     description='NIP-46 remote signer backed by a Keycard')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    commands = parser.add_subparsers(dest='command', metavar='command')

    run = commands.add_parser('run', parents=[common], help='start the bunker (the default)')
    run.add_argument('--no-card', action='store_true',
                     help='sign with a throwaway key instead of a Keycard (testing)')

    commands.add_parser('init', parents=[common],
                        help='write the config by answering a few questions')
    chosen = argparse.ArgumentParser(add_help=False)
    chosen.add_argument('--identity', metavar='NAME', default=argparse.SUPPRESS,
                        help='the identity, by its name in the config')

    commands.add_parser('url', parents=[common, chosen],
                        help='print the bunker:// URL, secret included, without starting')
    commands.add_parser('readers', parents=[common], help='list PC/SC readers')

    svc = commands.add_parser('service', parents=[common], help='systemd user service')
    actions = svc.add_subparsers(dest='action', metavar='action', required=True)
    actions.add_parser('install', parents=[common],
                       help='install, enable and start the service for this config')
    actions.add_parser('uninstall', parents=[common], help='stop and remove the service')

    clients = commands.add_parser('clients', parents=[common], help='admitted clients')
    actions = clients.add_subparsers(dest='action', metavar='action', required=True)
    actions.add_parser('list', parents=[common, chosen], help='list admitted clients')
    actions.add_parser('pending', parents=[common, chosen],
                       help='list clients waiting for approval')
    for name, text in (('approve', 'admit a client waiting for approval'),
                       ('revoke', 'remove an admitted client and rotate the secret')):
        sub = actions.add_parser(name, parents=[common, chosen], help=text)
        sub.add_argument('pubkey', type=pubkey_arg, help='64 hex characters, as shown in the log')
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = args.command or 'run'
    action = getattr(args, 'action', None)
    explicit = hasattr(args, 'config')
    config_path = Path(args.config) if explicit else default_config()

    handler = logging.StreamHandler()
    handler.setFormatter(EscapingFormatter(LOG_FORMAT, '%H:%M:%S'))
    logging.basicConfig(level=logging.DEBUG if getattr(args, 'verbose', False) else logging.INFO,
                        handlers=[handler])
    logging.getLogger('websockets').setLevel(logging.WARNING)
    logging.getLogger('asyncio').setLevel(logging.INFO)

    if command == 'readers':
        try:
            readers = list_readers()
        except CardError as e:
            log.error('%s', e)
            return 1
        print('\n'.join(readers) if readers else 'No PC/SC readers found')
        return 0
    if command == 'service' and action == 'uninstall':
        return uninstall_service()

    if command == 'init':
        if init_config(config_path):
            return 1
        print('Start the bunker with `keycard-nostr-bunker`; `keycard-nostr-bunker url` '
              'prints the URL for a client.')
        return 0
    if not config_path.exists():
        if command != 'run' or (explicit and not interactive()):
            log.error('%s does not exist; run `keycard-nostr-bunker init` to write it', config_path)
            return 1
        if not first_run(config_path):
            return 1
    try:
        cfg = load_config(config_path)
    except ValueError as e:
        log.error('%s: %s', config_path, e)
        return 1
    if command == 'service':
        return install_service(cfg, config_path)
    name = getattr(args, 'identity', None)
    if command == 'clients':
        return manage_clients(cfg, args.action, getattr(args, 'pubkey', None), name)
    if command == 'url':
        return show_url_command(cfg, name)
    return run_bunker(cfg, config_path, getattr(args, 'no_card', False))


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def init_config(path: Path) -> int:
    if not interactive():
        log.error('init asks questions, so it needs a terminal')
        return 1
    try:
        setup(path)
    except SetupCancelled:
        print('\nSetup cancelled; nothing written')
        return 1
    except ValueError as e:
        log.error('%s: %s', path, e)
        return 1
    return 0


def first_run(path: Path) -> bool:
    """No config yet: ask in a terminal, otherwise write the template."""
    if interactive():
        print(f'No config yet at {path}; a few questions first.\n')
        return init_config(path) == 0
    write_template(path)
    log.warning('No config found; wrote the default one to %s. Edit it, or run '
                '`keycard-nostr-bunker init` in a terminal', path)
    return True


def run_bunker(cfg: Config, config_path: Path, no_card: bool) -> int:
    every = identities(cfg)
    log.info('Config: %s', config_path.resolve())
    for identity in every:
        log.info('%sState: %s', identity.tag, identity.state.path)
    if not cfg.relay.urls:
        log.error('No relay URLs configured')
        return 1

    seen: dict[bytes, Identity] = {}
    for identity in every:
        key = identity.make_bunker_key()
        log.info('%sBunker pubkey: %s', identity.tag, key.pubkey.hex())
        warn_if_open(identity.state)
        if key.pubkey in seen:
            # Requests to either URL would reach one identity's key.
            log.error('%s and %s are the same bunker key, so one was copied; delete the copy '
                      'with the secret, clients and pending next to it',
                      seen[key.pubkey].state.signer_key, identity.state.signer_key)
            return 1
        seen[key.pubkey] = identity

    session: CardSession | None = None
    users: list[Signer]
    if no_card:
        # Not the bunker key, or a client allowed to decrypt could read other clients' traffic.
        users = [SoftwareSigner.generate() for _ in every]
        log.warning('No card: signing with a throwaway key made for this run'
                    if len(every) == 1 else
                    'No card: signing with throwaway keys made for this run, one per identity')
    else:
        try:
            session, cards = open_card(cfg, config_path, every)
        except CardError as e:
            log.error('Keycard: %s', e)
            return 1
        users = list(cards)
    try:
        for identity, user in zip(every, users):
            try:
                log.info('%sUser pubkey: %s', identity.tag, user.pubkey.hex())
            except SignerUnavailable:
                log.info('%sUser pubkey: unknown until the bunker opens the Keycard', identity.tag)
            signing = identity.signing
            log.info('%sSigning policy: %s', identity.tag, signing.policy
                     if signing.policy == 'all' else f'allowed_kinds {signing.allowed_kinds}')
        asyncio.run(run(cfg, list(zip(every, users))))
    finally:
        if session is not None:
            session.stop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
