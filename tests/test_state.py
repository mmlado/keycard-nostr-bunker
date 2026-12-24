import stat
import time

import pytest

from keycard_nostr_bunker.replay import ReplayWindow
from keycard_nostr_bunker.state import StateDir, write_private


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def unreadable_state(root):
    """A default and an agent state directory, 0700, with files no one may read."""
    for path in (root, root / 'identities', root / 'identities' / 'agent'):
        path.mkdir(exist_ok=True)
        path.chmod(0o700)
        for name in ('signer.key', 'secret', 'clients', 'pending'):
            (path / name).write_text('x\n')
            (path / name).chmod(0)
    return files(root)


def files(root):
    return {path: (path.stat().st_mode, path.stat().st_mtime_ns)
            for path in root.rglob('*') if path.is_file()}


def refusal(path):
    return (f"{path} holds the bunker's state but other users can write to it; "
            f'run: chmod 700 {path}')


def test_write_private_is_atomic_and_private(tmp_path):
    path = tmp_path / 'dir' / 'file'
    write_private(path, 'x\n')
    assert path.read_text() == 'x\n' and mode(path) == 0o600 and mode(path.parent) == 0o700
    assert list(path.parent.iterdir()) == [path]


def test_layout_names_every_file_once(tmp_path):
    state = StateDir.for_signer_key(tmp_path / 'keys' / 'bunker.key')
    assert state.path == tmp_path / 'keys' and state.signer_key.name == 'bunker.key'
    names = [path.name for path in state.files()]
    assert len(names) == len(set(names))
    assert all(path.parent == state.path for path in state.files())


def test_every_file_the_bunker_writes_is_in_the_layout(tmp_path):
    from keycard_nostr_bunker.admission import Admission, AdmissionError, defer
    from keycard_nostr_bunker.signer import SoftwareSigner
    state = StateDir(tmp_path / 'state')
    SoftwareSigner.load_or_generate(state.signer_key)
    admission = Admission(state, approver=defer)
    try:
        admission.connect('a' * 64, admission.secret, 'sign_event:1', 'wss://relay.example')
    except AdmissionError:
        pass
    admission.approve('a' * 64)
    ReplayWindow(state.seen).admit('id', int(time.time()), 'a' * 64, known=True)
    written = set(state.path.iterdir())
    assert written and written <= set(state.files())


def test_open_to_others(tmp_path):
    shared = tmp_path / 'shared'
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    assert StateDir(shared).open_to_others()
    private = tmp_path / 'private'
    private.mkdir(mode=0o700)
    assert not StateDir(private).open_to_others()
    assert not StateDir(tmp_path / 'missing').open_to_others()


@pytest.mark.parametrize('dir_mode,writable', [
    (0o770, True), (0o707, True), (0o1777, True), (0o750, False), (0o705, False), (0o700, False),
], ids=oct)
def test_a_state_directory_other_users_can_write_to_is_found(tmp_path, dir_mode, writable):
    state = StateDir(tmp_path / 'state')
    state.path.mkdir()
    state.path.chmod(dir_mode)
    assert state.writable_by_others() == (state.path if writable else None)
    assert StateDir(tmp_path / 'missing').writable_by_others() is None


def test_an_identity_s_state_can_be_replaced_from_each_directory_it_is_in(tmp_path):
    default = StateDir(tmp_path / 'state')
    agent = default.identity('agent')
    unreadable_state(default.path)
    assert agent.writable_by_others() is None
    for path in (default.path, default.path / 'identities', agent.path):
        path.chmod(0o770)
        assert agent.writable_by_others() == path
        path.chmod(0o700)
    (default.path / 'identities').chmod(0o770)
    assert default.writable_by_others() is None


def test_an_identity_has_its_own_directory_inside(tmp_path):
    agent = StateDir.for_signer_key(tmp_path / 'bunker.key').identity('agent')
    assert agent.path == tmp_path / 'identities' / 'agent'
    assert agent.signer_key == agent.path / 'signer.key'


def test_every_directory_write_private_makes_is_private(tmp_path):
    path = tmp_path / 'state' / 'identities' / 'agent' / 'secret'
    write_private(path, 'x\n')
    for directory in (path.parent, path.parent.parent, path.parent.parent.parent):
        assert mode(directory) == 0o700, directory


def test_write_private_leaves_existing_directories_as_they_are(tmp_path):
    shared = tmp_path / 'shared'
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    write_private(shared / 'state' / 'secret', 'x\n')
    assert mode(shared) == 0o755 and mode(shared / 'state') == 0o700
