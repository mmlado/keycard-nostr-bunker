import argparse
import asyncio
import getpass
import logging
import os
import secrets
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
from .card import CardError, KeycardSigner, list_readers
from .config import Config, load_config
from .configure import SetupCancelled, setup, write_template
from .nip46 import Bunker
from .perms import Permissions
from .relay import RelayConn, RelayFactory, RelayPool
from .signer import Signer, SoftwareSigner
from .replay import ReplayWindow
from .state import StateDir

log = logging.getLogger('keycard_nostr_bunker')

PIN_ENV = 'KEYCARD_NOSTR_BUNKER_PIN'
PIN_CREDENTIAL = 'pin'
APPROVAL_TIMEOUT = 60
LOG_FORMAT = '%(asctime)s [%(levelname)s] %(message)s'
LOCAL_CONFIG = Path('config.toml')


def default_config() -> Path:
    """config.toml in the working directory if present, else the XDG one."""
    if LOCAL_CONFIG.exists():
        return LOCAL_CONFIG
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return base / 'keycard-nostr-bunker' / 'config.toml'


def bunker_url(pubkey_hex: str, relays: list[str], secret: str) -> str:
    params = [f'relay={url}' for url in relays]
    if secret:
        params.append(f'secret={secret}')
    return f'bunker://{pubkey_hex}?' + '&'.join(params)


def state(cfg: Config) -> StateDir:
    return StateDir.for_signer_key(cfg.signer.key_file)


def warn_if_open(state: StateDir) -> None:
    """Report a state directory other users can enter; it may be shared, so leave it alone."""
    if state.open_to_others():
        log.warning('%s is open to other users; the files in it are private, but run: '
                    'chmod 700 %s', state.path, state.path)


def open_admission(cfg: Config, approver: Approver | None = None,
                   on_rotate: Callable[[], None] | None = None) -> Admission:
    return Admission(state(cfg), secret=cfg.connection.secret,
                     rotate=cfg.connection.rotate_secret, approver=approver,
                     authorized=cfg.connection.authorized_clients, on_rotate=on_rotate)


def current_url(cfg: Config, transport: SoftwareSigner, secret: str) -> str:
    return bunker_url(transport.pubkey.hex(), cfg.relay.urls, secret)


def show_url(url: str, reason: str, say: Callable[[str], None] = print) -> None:
    """Print the URL on a terminal only; it carries the secret and logs persist."""
    if sys.stdout.isatty():
        say(f'\n{url}\n')
    else:
        log.info('%s; run "keycard-nostr-bunker url" to show the bunker URL', reason)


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

    def __call__(self, client: str, perms: Permissions) -> bool | None:
        if not self._busy.acquire(blocking=False):
            return None
        try:
            with self._out:
                self._prompting = True
            try:
                return self._ask(client, perms)
            finally:
                with self._out:
                    self._prompting = False
                    held, self._held = self._held, []
                    for text in held:
                        print(text, flush=True)
        finally:
            self._busy.release()

    def _ask(self, client: str, perms: Permissions) -> bool:
        code = client[:4]
        fd = sys.stdin.fileno()
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except (termios.error, OSError):
            pass
        print(f'\nClient {client} asks to connect.\nIt requests: {perms.describe()}\n'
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


def resolve_pin(cfg: Config, config_path: Path) -> tuple[str, str | None]:
    """The PIN, and a mark that changes whenever the PIN may have; None when nothing tells."""
    if cfg.keycard.pin:
        return cfg.keycard.pin, file_mark(config_path)
    if os.environ.get(PIN_ENV):
        return os.environ[PIN_ENV], None
    credentials = os.environ.get('CREDENTIALS_DIRECTORY')
    if credentials and (Path(credentials) / PIN_CREDENTIAL).exists():
        # systemd copies the credential afresh at every start; the file it copies tells.
        return ((Path(credentials) / PIN_CREDENTIAL).read_text().strip(),
                file_mark(service.pin_file(config_path.resolve())))
    if sys.stdin.isatty():
        # Someone types it, so every run may bring another PIN.
        return getpass.getpass('Keycard PIN: '), f'prompt {secrets.token_hex(8)}'
    raise CardError(f'no PIN: set keycard.pin, {PIN_ENV}, or a systemd credential '
                    f'named {PIN_CREDENTIAL}')


def file_mark(path: Path) -> str | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return f'{path.resolve()} {st.st_ino} {st.st_mtime_ns}'


def install_service(cfg: Config, config_path: Path) -> int:
    pin_file = service.pin_file(config_path.resolve())
    if not cfg.keycard.pin and not pin_file.exists():
        log.error('A service has no terminal to ask for the PIN. Either write the PIN to %s '
                  '(mode 0600), or set keycard.pin in %s and chmod 600 that file',
                  pin_file, config_path)
        return 1
    if pin_file.exists() and os.stat(pin_file).st_mode & 0o077:
        log.error('%s is readable by other users; run: chmod 600 %s', pin_file, pin_file)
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


def manage_clients(cfg: Config, action: str, pubkey: str | None) -> int:
    admission = open_admission(cfg)
    match action:
        case 'list':
            rows = [_row(record) for record in admission.clients()]
            print('\n'.join(rows) if rows else 'No admitted clients')
        case 'pending':
            rows = [_row(record) for record in admission.pending()]
            print('\n'.join(rows) if rows else 'No clients waiting for approval')
        case 'approve':
            assert pubkey
            try:
                record = admission.approve(pubkey)
            except AdmissionError as e:
                print(e)
                return 1
            print(f'Approved {pubkey}, requested: {record.perms.describe()}')
        case 'revoke':
            assert pubkey
            return revoke(cfg, admission, pubkey)
    return 0


def revoke(cfg: Config, admission: Admission, pubkey: str) -> int:
    result = admission.revoke(pubkey)
    if result.removed:
        print(f'Revoked {pubkey}')
    if result.dropped_pending:
        print(f'Dropped the pending request from {pubkey}')
    if result.in_config:
        print(f'{pubkey} is in connection.authorized_clients; remove it there and restart '
              'the bunker')
    if not (result.removed or result.dropped_pending or result.in_config):
        print(f'{pubkey} was not an admitted client')
    if result.secret_fixed:
        log.warning('connection.secret is fixed in the config; change it there, '
                    'or the revoked client can connect again')
    if result.rotated:
        print('Secret rotated; the running bunker uses the new one at once.')
        key_file = state(cfg).signer_key
        if key_file.exists():
            print(current_url(cfg, SoftwareSigner.load(key_file), admission.secret))
    return 1 if result.in_config else 0


def show_url_command(cfg: Config) -> int:
    key_file = state(cfg).signer_key
    if not key_file.exists():
        log.error('%s does not exist yet; run the bunker once first', key_file)
        return 1
    print(current_url(cfg, SoftwareSigner.load(key_file), open_admission(cfg).secret))
    return 0


def open_card(cfg: Config, config_path: Path) -> KeycardSigner:
    pin, pin_source = resolve_pin(cfg, config_path)
    signer = KeycardSigner(cfg.keycard, pin, state(cfg), pin_source=pin_source)
    signer.start()
    if signer.refused:
        log.error('Keycard: refused: %s', signer.refused)
    elif not signer.present:
        log.warning('Keycard: not present, waiting for it')
    return signer


async def run(cfg: Config, transport: SoftwareSigner, user: Signer,
              relay_factory: RelayFactory = RelayConn, stop: asyncio.Event | None = None) -> None:
    """Serve requests until stop is set; without a stop event, until SIGINT or SIGTERM."""
    approver: Approver | None = None
    if cfg.connection.approve_clients:
        interactive = sys.stdin.isatty()
        approver = TerminalApprover() if interactive else defer
        how = 'a prompt here' if interactive else 'keycard-nostr-bunker clients approve <pubkey>'
        log.info('New clients need approval: %s', how)

    say = approver.announce if isinstance(approver, TerminalApprover) else print

    def rotated() -> None:
        show_url(current_url(cfg, transport, admission.secret), 'Secret rotated', say)

    admission = open_admission(cfg, approver, on_rotate=rotated)
    log.info('Admitted clients: %d', len(admission.clients()))
    waiting = len(admission.pending())
    if approver is None and waiting:
        log.warning('Clients waiting for approval: %d; with approve_clients off they need a '
                    'current URL, or keycard-nostr-bunker clients approve <pubkey>', waiting)
    bunker = Bunker(transport, user, cfg.signing, admission, ReplayWindow(state(cfg).seen))
    pool = RelayPool(cfg.relay.urls, transport.pubkey.hex(), bunker.handle, relay_factory)
    if stop is None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
    pool.start()

    show_url(current_url(cfg, transport, admission.secret), 'Bunker ready')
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
    commands.add_parser('url', parents=[common],
                        help='print the bunker:// URL, secret included, without starting')
    commands.add_parser('readers', parents=[common], help='list PC/SC readers')

    svc = commands.add_parser('service', parents=[common], help='systemd user service')
    actions = svc.add_subparsers(dest='action', metavar='action', required=True)
    actions.add_parser('install', parents=[common],
                       help='install, enable and start the service for this config')
    actions.add_parser('uninstall', parents=[common], help='stop and remove the service')

    clients = commands.add_parser('clients', parents=[common], help='admitted clients')
    actions = clients.add_subparsers(dest='action', metavar='action', required=True)
    actions.add_parser('list', parents=[common], help='list admitted clients')
    actions.add_parser('pending', parents=[common], help='list clients waiting for approval')
    for name, text in (('approve', 'admit a client waiting for approval'),
                       ('revoke', 'remove an admitted client and rotate the secret')):
        sub = actions.add_parser(name, parents=[common], help=text)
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
    if command == 'clients':
        return manage_clients(cfg, args.action, getattr(args, 'pubkey', None))
    if command == 'url':
        return show_url_command(cfg)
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
    log.info('Config: %s', config_path.resolve())
    log.info('State: %s', state(cfg).path)
    if not cfg.relay.urls:
        log.error('No relay URLs configured')
        return 1

    transport = SoftwareSigner.load_or_generate(state(cfg).signer_key)
    log.info('Bunker pubkey: %s', transport.pubkey.hex())
    warn_if_open(state(cfg))

    card: KeycardSigner | None = None
    if no_card:
        # Not the transport key, or a client allowed to decrypt could read other clients' traffic.
        user: Signer = SoftwareSigner.generate()
        log.warning('No card: signing with a throwaway key made for this run')
    else:
        try:
            card = user = open_card(cfg, config_path)
        except CardError as e:
            log.error('Keycard: %s', e)
            return 1
    try:
        log.info('User pubkey: %s', user.pubkey.hex())
    except Exception:
        log.info('User pubkey: unknown until the Keycard is inserted')
    log.info('Signing policy: %s', cfg.signing.policy if cfg.signing.policy == 'all'
             else f'allowed_kinds {cfg.signing.allowed_kinds}')

    try:
        asyncio.run(run(cfg, transport, user))
    finally:
        if card is not None:
            card.stop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
