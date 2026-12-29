from pathlib import Path

import pytest

from keycard_nostr_bunker import service


def line_break(what, path):
    return f'the {what} {str(path)!r} holds a line break, which a systemd unit cannot hold'


def special_characters(path):
    return (f'the path of the keycard-nostr-bunker command {str(path)!r} holds a control '
            'character, a quote or a backslash, which systemd refuses in the path of a program')


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'xdg'))
    monkeypatch.setattr(service, 'executable', lambda: Path('/opt/venv/bin/keycard-nostr-bunker'))
    config = tmp_path / 'keycard-nostr-bunker' / 'config.toml'
    config.parent.mkdir()
    config.write_text('[relay]\nurls = ["wss://r"]\n')
    calls = []

    def run(cmd, check=False):
        calls.append(cmd)

    return tmp_path, config, calls, run


def test_unit_text_without_credential():
    text = service.unit_text(Path('/x/keycard-nostr-bunker'), Path('/c/config.toml'), None)
    assert 'ExecStart="/x/keycard-nostr-bunker" run --config "/c/config.toml"\n' in text
    assert 'LoadCredential' not in text
    assert 'Restart=always' in text and 'WantedBy=default.target' in text


def test_unit_text_for_plain_paths_is_this_unit():
    text = service.unit_text(Path('/x/keycard-nostr-bunker'), Path('/c/config.toml'),
                             Path('/c/pin'))
    assert text == ('[Unit]\n'
                    'Description=keycard-nostr-bunker NIP-46 remote signer\n'
                    'After=network-online.target\n'
                    'Wants=network-online.target\n'
                    '\n'
                    '[Service]\n'
                    'ExecStart="/x/keycard-nostr-bunker" run --config "/c/config.toml"\n'
                    'LoadCredential=pin:/c/pin\n'
                    'Restart=always\n'
                    'RestartSec=5\n'
                    '\n'
                    '[Install]\n'
                    'WantedBy=default.target\n')


def test_unit_text_quotes_awkward_paths():
    exe = Path('/my apps/bin/keycard-nostr-bunker')
    text = service.unit_text(exe, Path('/c d/100%/config.toml'), Path('/c d/100%/pin'))
    assert ('ExecStart="/my apps/bin/keycard-nostr-bunker" run '
            '--config "/c d/100%%/config.toml"\n') in text
    assert 'LoadCredential=pin:/c d/100%%/pin\n' in text


def test_unit_text_doubles_a_dollar_in_the_config_path():
    text = service.unit_text(Path('/x/keycard-nostr-bunker'),
                             Path('/c/a$b/${HOME}/a$$b/config.toml'), None)
    assert ('ExecStart="/x/keycard-nostr-bunker" run '
            '--config "/c/a$$b/$${HOME}/a$$$$b/config.toml"\n') in text


def test_unit_text_keeps_a_dollar_in_the_paths_of_the_command_and_the_stored_pin():
    text = service.unit_text(Path('/x/a$b/${HOME}/a$$b/keycard-nostr-bunker'),
                             Path('/c/config.toml'), Path('/c/a$b/${HOME}/a$$b/pin'))
    assert ('ExecStart="/x/a$b/${HOME}/a$$b/keycard-nostr-bunker" run '
            '--config "/c/config.toml"\n') in text
    assert 'LoadCredential=pin:/c/a$b/${HOME}/a$$b/pin\n' in text


def test_unit_text_keeps_the_name_of_a_variable_in_the_config_path_literal():
    text = service.unit_text(Path('/x/a$b'), Path('/tmp/cfg$HOME.toml'), None)
    assert 'ExecStart="/x/a$b" run --config "/tmp/cfg$$HOME.toml"\n' in text


def test_unit_text_refuses_line_breaks_that_would_add_lines_to_the_unit():
    with pytest.raises(ValueError) as e:
        service.unit_text(Path('/bin/bunker'), Path('/tmp/d\nExecStartPre=/bin/true/config.toml'),
                          Path('/tmp/cred\nExecStartPre=/bin/false'))
    assert isinstance(e.value, service.PathError)


@pytest.mark.parametrize('c', ['\n', '\r'])
def test_unit_text_refuses_a_line_break_in_the_config_path(c):
    config = Path(f'/c/a{c}b/config.toml')
    with pytest.raises(service.PathError) as e:
        service.unit_text(Path('/x/keycard-nostr-bunker'), config, None)
    assert str(e.value) == line_break('config path', config)


@pytest.mark.parametrize('c', ['\n', '\r'])
def test_unit_text_refuses_a_line_break_at_the_end_of_the_config_path(c):
    config = Path(f'/c/config.toml{c}')
    with pytest.raises(service.PathError) as e:
        service.unit_text(Path('/x/keycard-nostr-bunker'), config, None)
    assert str(e.value) == line_break('config path', config)


@pytest.mark.parametrize('c', ['\n', '\r'])
def test_unit_text_refuses_a_line_break_in_the_path_of_the_stored_pin(c):
    stored = Path(f'/c/a{c}b/pin')
    with pytest.raises(service.PathError) as e:
        service.unit_text(Path('/x/keycard-nostr-bunker'), Path('/c/config.toml'), stored)
    assert str(e.value) == line_break('path of the stored PIN', stored)


@pytest.mark.parametrize('c', [*map(chr, range(0x20)), '\x7f', '"', "'", '\\'])
def test_unit_text_refuses_a_command_path_that_systemd_refuses(c):
    exe = Path(f'/opt/a{c}b/keycard-nostr-bunker')
    with pytest.raises(service.PathError) as e:
        service.unit_text(exe, Path('/c/config.toml'), None)
    assert str(e.value) == special_characters(exe)


def test_unit_text_refuses_such_a_character_in_the_name_of_the_command_too():
    exe = Path('/opt/bin/keycard"nostr-bunker')
    with pytest.raises(service.PathError) as e:
        service.unit_text(exe, Path('/c/config.toml'), Path('/c/pin'))
    assert str(e.value) == special_characters(exe)


def test_unit_text_takes_every_character_that_systemd_takes_in_the_command_path():
    others = ''.join(c for c in map(chr, range(0x20, 0x100)) if c not in '\x7f"\'\\/') + '\u2028'
    text = service.unit_text(Path(f'/opt/{others}/keycard-nostr-bunker'), Path('/c/config.toml'),
                             None)
    assert (f'ExecStart="/opt/{others.replace("%", "%%")}/keycard-nostr-bunker" run '
            '--config "/c/config.toml"\n') in text


@pytest.mark.parametrize('name,quoted', [('a\tb', 'a\tb'), ('a"b', 'a\\"b'), ("a'b", "a'b"),
                                         ('a\\b', 'a\\\\b')])
def test_unit_text_takes_a_tab_a_quote_or_a_backslash_in_the_other_paths(name, quoted):
    text = service.unit_text(Path('/x/keycard-nostr-bunker'), Path(f'/c/{name}/config.toml'),
                             Path(f'/c/{name}/pin'))
    assert f'ExecStart="/x/keycard-nostr-bunker" run --config "/c/{quoted}/config.toml"\n' in text
    assert f'LoadCredential=pin:/c/{name}/pin\n' in text


def test_unit_text_takes_every_character_but_a_line_break_in_the_other_paths():
    others = ''.join(c for c in map(chr, range(1, 0x100)) if c not in '\n\r/$%"\\') + '\u2028\u2029'
    text = service.unit_text(Path('/x/keycard-nostr-bunker'), Path(f'/c/{others}/config.toml'),
                             Path(f'/c/{others}/pin'))
    assert f'ExecStart="/x/keycard-nostr-bunker" run --config "/c/{others}/config.toml"\n' in text
    assert f'LoadCredential=pin:/c/{others}/pin\n' in text


def test_install_writes_unit_and_enables(env):
    tmp_path, config, calls, run = env
    path = service.install(config, run)
    assert path == tmp_path / 'xdg' / 'systemd' / 'user' / 'keycard-nostr-bunker.service'
    text = path.read_text()
    assert f'ExecStart="/opt/venv/bin/keycard-nostr-bunker" run --config "{config}"\n' in text
    assert 'LoadCredential' not in text
    assert calls == [['systemctl', '--user', 'daemon-reload'],
                     ['systemctl', '--user', 'enable', '--now', 'keycard-nostr-bunker.service']]


def test_install_passes_pin_file_as_credential(env):
    tmp_path, config, calls, run = env
    (config.parent / 'pin').write_text('123456\n')
    text = service.install(config, run).read_text()
    assert f'LoadCredential=pin:{config.parent / "pin"}\n' in text


def test_install_again_writes_the_unit_for_the_new_config(env):
    tmp_path, config, calls, run = env
    service.install(config, run)
    other = tmp_path / 'other.toml'
    other.write_text(config.read_text())
    assert f'--config "{other}"\n' in service.install(other, run).read_text()


def test_install_needs_config(env):
    tmp_path, config, calls, run = env
    with pytest.raises(FileNotFoundError):
        service.install(tmp_path / 'missing.toml', run)
    assert calls == []


@pytest.mark.parametrize('linked', [False, True])
def test_install_writes_nothing_for_a_config_in_a_directory_named_with_a_line_break(env, linked):
    tmp_path, config, calls, run = env
    given = config = config.parent.rename(tmp_path / 'a\nb') / 'config.toml'
    if linked:
        given = tmp_path / 'link.toml'
        given.symlink_to(config)
    with pytest.raises(service.PathError) as e:
        service.install(given, run)
    assert str(e.value) == line_break('config path', config)
    assert calls == [] and not (tmp_path / 'xdg').exists()


def test_install_takes_a_link_with_a_line_break_in_its_name(env):
    tmp_path, config, calls, run = env
    link = tmp_path / 'a\nb.toml'
    link.symlink_to(config)
    assert f'--config "{config}"\n' in service.install(link, run).read_text()


def test_install_writes_nothing_for_a_command_path_with_a_quote(env, monkeypatch):
    tmp_path, config, calls, run = env
    exe = Path('/opt/q"q/keycard-nostr-bunker')
    monkeypatch.setattr(service, 'executable', lambda: exe)
    with pytest.raises(service.PathError) as e:
        service.install(config, run)
    assert str(e.value) == special_characters(exe)
    assert calls == [] and not (tmp_path / 'xdg').exists()


def test_a_refused_install_keeps_the_unit_that_is_there(env, monkeypatch):
    tmp_path, config, calls, run = env
    path = service.install(config, run)
    text = path.read_text()
    calls.clear()
    monkeypatch.setattr(service, 'executable', lambda: Path('/opt/q"q/keycard-nostr-bunker'))
    with pytest.raises(service.PathError):
        service.install(config, run)
    assert path.read_text() == text and calls == []


def test_uninstall(env):
    tmp_path, config, calls, run = env
    assert service.uninstall(run) is False
    path = service.install(config, run)
    calls.clear()
    assert service.uninstall(run) is True
    assert not path.exists()
    assert calls == [['systemctl', '--user', 'disable', '--now', 'keycard-nostr-bunker.service'],
                     ['systemctl', '--user', 'daemon-reload']]
