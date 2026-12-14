import stat
import tomllib
from dataclasses import fields

import pytest
from test_config import NOT_TOML, writable, writable_file

from keycard_nostr_bunker import configure
from keycard_nostr_bunker.config import USUAL_KINDS, Config, load_config
from keycard_nostr_bunker.configure import (SetupCancelled, render, setup, template,
                                            write_template)

DEV_CA = '0317830be73e60535a18b9ebac1795d5247ad66073c943ece13fd05cd2ae7a3388'


def answers(*replies):
    """An input() stand-in that gives the replies in order and records the questions."""
    asked = []
    queue = list(replies)

    def ask(question):
        asked.append(question)
        if not queue:
            raise EOFError
        return queue.pop(0)

    ask.asked = asked
    return ask


def run_setup(path, *replies, pins=()):
    told = []
    setup(path, answers(*replies), answers(*pins), told.append)
    return told


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_template_holds_every_setting_with_the_defaults(tmp_path):
    data = tomllib.loads(template())
    for section in fields(Config):
        if section.name == 'extra_identities':
            continue
        keys = {f.name for f in fields(section.default_factory())}
        assert set(data[section.name]) == keys, section.name
    path = tmp_path / 'config.toml'
    write_template(path)
    cfg, default = load_config(path), Config()
    cfg.signer.key_file = default.signer.key_file = ''
    assert cfg == default and mode(path) == 0o600


def test_render_replaces_only_the_named_line():
    text = render({'connection': {'approve_clients': True}, 'relay': {'urls': ['wss://x']}})
    data = tomllib.loads(text)
    assert data['connection']['approve_clients'] is True and data['relay']['urls'] == ['wss://x']
    assert text.count('\n') == template().count('\n')
    with pytest.raises(KeyError):
        render({'relay': {'nope': 1}})


def test_first_setup_with_every_default(tmp_path):
    path = tmp_path / 'sub' / 'config.toml'
    told = run_setup(path, '', '', '', '', '')
    cfg = load_config(path)
    assert cfg.relay.urls == ['wss://nos.lol', 'wss://relay.primal.net']
    assert cfg.signing.policy == 'allowed_kinds'
    assert cfg.signing.allowed_kinds == list(USUAL_KINDS)
    assert cfg.keycard.trust_test_ca and cfg.keycard.ca_public_keys == []
    assert not cfg.connection.approve_clients and cfg.connection.rotate_secret
    assert '# Derivation path of the Nostr key' in path.read_text()
    assert mode(path) == 0o600 and mode(path.parent) == 0o700
    assert not (tmp_path / 'sub' / 'pin').exists()
    assert told[-1] == f'Wrote {path}' and not any(line.startswith('Old config') for line in told)


def test_every_answer_given(tmp_path):
    path = tmp_path / 'config.toml'
    run_setup(path, 'wss://A.example/ ws://b.example:8080, wss://a.example', '2', '3', DEV_CA,
              'y', 'y', pins=('123456', '123456'))
    cfg = load_config(path)
    assert cfg.relay.urls == ['wss://a.example', 'ws://b.example:8080']
    assert cfg.signing.policy == 'all'
    assert not cfg.keycard.trust_test_ca and cfg.keycard.ca_public_keys == [DEV_CA]
    assert cfg.connection.approve_clients
    pin = tmp_path / 'pin'
    assert pin.read_text() == '123456\n' and mode(pin) == 0o600
    assert '123456' not in path.read_text()


def test_bad_answers_are_asked_again(tmp_path):
    path = tmp_path / 'config.toml'
    told = run_setup(path, 'https://x', 'wss://ok.example', '9', '1', '3', 'abcd', DEV_CA,
                     'maybe', 'n', 'y', pins=('12345', '123456', '654321', '123456', '123456'))
    cfg = load_config(path)
    assert cfg.relay.urls == ['wss://ok.example'] and cfg.keycard.ca_public_keys == [DEV_CA]
    assert "'https://x' is not a ws:// or wss:// URL" in told
    assert 'Answer one of 1, 2' in told
    assert 'The PIN is 6 digits' in told and 'The two PINs differ' in told
    assert (tmp_path / 'pin').read_text() == '123456\n'


def test_setup_refuses_digits_of_another_script_and_asks_again(tmp_path):
    path = tmp_path / 'config.toml'
    told = []
    secret = answers('\u0661\u0662\u0663\u0664\u0665\u0666', '123456', '123456')
    setup(path, answers('', '', '', '', 'y'), secret, told.append)
    assert told.count('The PIN is 6 digits') == 1
    assert secret.asked == ['Card PIN: ', 'Card PIN: ', 'Card PIN again: ']
    assert (tmp_path / 'pin').read_text() == '123456\n'


def test_rerun_keeps_what_it_does_not_ask_and_backs_up(tmp_path):
    path = tmp_path / 'config.toml'
    old = ('[relay]\nurls = ["wss://mine.example"]\n'
           '[keycard]\nkey_path = "m/44\'/1237\'/0\'/0/0"\nca_public_keys = ["' + DEV_CA + '"]\n'
           '[signer]\nkey_file = "~/somewhere/signer.key"\n'
           '[signing]\nallowed_kinds = [1, 7]\n'
           '[connection]\nsecret = "fixed"\napprove_clients = true\n'
           'authorized_clients = ["' + 'ab' * 32 + '"]\n')
    path.write_text(old)
    path.chmod(0o600)
    ask = answers('', '', '', '', '', '')
    setup(path, ask, answers(), lambda text: None)
    assert '[wss://mine.example]' in ask.asked[0]
    assert ask.asked[1] == 'Choice [3]: ' and ask.asked[2] == 'Choice [3]: '
    assert ask.asked[3].endswith(f'[{DEV_CA}]: ') and ask.asked[4].endswith('[Y/n]: ')
    cfg = load_config(path)
    assert cfg.relay.urls == ['wss://mine.example']
    assert cfg.signing.allowed_kinds == [1, 7] and cfg.keycard.ca_public_keys == [DEV_CA]
    assert cfg.keycard.key_path == "m/44'/1237'/0'/0/0"
    assert cfg.connection.secret == 'fixed' and not cfg.connection.rotate_secret
    assert cfg.connection.approve_clients
    assert cfg.connection.authorized_clients == ['ab' * 32]
    assert 'key_file = "~/somewhere/signer.key"' in path.read_text()
    [backup] = tmp_path.glob('config.toml.*.bak')
    assert backup.read_text() == old and mode(backup) == 0o600


def test_a_stored_pin_is_kept_unless_replaced(tmp_path):
    path = tmp_path / 'config.toml'
    (tmp_path / 'pin').write_text('111111\n')
    run_setup(path, '', '', '', '', '')
    assert (tmp_path / 'pin').read_text() == '111111\n'
    run_setup(path, '', '', '', '', 'n', pins=('222222', '222222'))
    assert (tmp_path / 'pin').read_text() == '222222\n'


@pytest.mark.parametrize('dir_mode', [0o770, 0o707, 0o1777], ids=oct)
def test_setup_asks_nothing_in_a_directory_others_can_write_to(tmp_path, dir_mode):
    shared = tmp_path / 'shared'
    shared.mkdir()
    shared.chmod(dir_mode)
    ask = answers()
    with pytest.raises(ValueError) as e:
        setup(shared / 'config.toml', ask, answers(), [].append)
    assert str(e.value) == writable(shared)
    assert ask.asked == [] and list(shared.iterdir()) == []


def test_setup_asks_nothing_over_a_config_others_can_write_to(tmp_path):
    path = tmp_path / 'config.toml'
    path.write_text(NOT_TOML)
    path.chmod(0o666)
    ask = answers()
    with pytest.raises(ValueError) as e:
        setup(path, ask, answers(), [].append)
    assert str(e.value) == writable_file(path.resolve())
    assert ask.asked == [] and list(tmp_path.iterdir()) == [path] and path.read_text() == NOT_TOML


def test_setup_writes_nothing_into_a_directory_made_during_the_questions(tmp_path, monkeypatch):
    path = tmp_path / 'new' / 'config.toml'
    monkeypatch.setattr(configure, 'write_private', lambda *a: pytest.fail('wrote'))
    replies = answers('', '', '', '', 'y')

    def ask(question):
        if not path.parent.exists():
            path.parent.mkdir()
            path.parent.chmod(0o777)
        return replies(question)

    with pytest.raises(ValueError) as e:
        setup(path, ask, answers('123456', '123456'), [].append)
    assert str(e.value) == writable(path.parent)
    assert list(path.parent.iterdir()) == []


@pytest.mark.parametrize('write', [
    lambda path: setup(path, answers('', '', '', '', ''), answers(), [].append),
    write_template,
], ids=['setup', 'template'])
def test_nothing_is_written_into_a_directory_made_just_before_it(tmp_path, monkeypatch, write):
    path = tmp_path / 'new' / 'config.toml'
    make_private_dir = configure.make_private_dir

    def raced(directory):
        if not directory.exists():
            directory.mkdir()
            directory.chmod(0o777)
        make_private_dir(directory)

    monkeypatch.setattr(configure, 'make_private_dir', raced)
    monkeypatch.setattr(configure, 'write_private', lambda *a: pytest.fail('wrote'))
    with pytest.raises(ValueError) as e:
        write(path)
    assert str(e.value) == writable(path.parent)


def test_the_template_is_not_written_into_a_directory_others_can_write_to(tmp_path):
    shared = tmp_path / 'shared'
    shared.mkdir()
    shared.chmod(0o770)
    with pytest.raises(ValueError) as e:
        write_template(shared / 'config.toml')
    assert str(e.value) == writable(shared)
    assert list(shared.iterdir()) == []


def test_a_candidate_that_fails_its_check_is_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(configure, 'render', lambda values: '[relay]\nurls = 1\n')
    with pytest.raises(ValueError):
        setup(tmp_path / 'config.toml', answers('', '', '', '', ''), answers(), [].append)
    assert list(tmp_path.iterdir()) == []


def test_leaving_writes_nothing(tmp_path):
    path = tmp_path / 'config.toml'
    with pytest.raises(SetupCancelled):
        run_setup(path, 'wss://a.example', '1')
    assert list(tmp_path.iterdir()) == []


AGENTS = ('[[identity]]\nname = "agent"\naccount = 1\nallowed_kinds = [1]\nrotate_secret = false\n'
          '[[identity]]\nname = "bot"\naccount = 2\npolicy = "all"\nsecret = "mine"\n')


def test_rerun_keeps_the_identities(tmp_path):
    path = tmp_path / 'config.toml'
    path.write_text('[signing]\nallowed_kinds = [1, 7]\n' + AGENTS)
    path.chmod(0o600)
    before = load_config(path).extra_identities
    setup(path, answers('', '', '', '', '', ''), answers(), lambda text: None)
    assert load_config(path).extra_identities == before
    assert [identity.name for identity in before] == ['agent', 'bot']
    assert path.read_text().endswith('\n' + AGENTS.replace('[[identity]]', '\n[[identity]]', 2)[1:])


def test_the_identity_in_the_template_loads_once_uncommented(tmp_path):
    text = template()
    example = text[text.index('# [[identity]]'):]
    uncommented = ''.join(line[2:] + '\n' for line in example.splitlines())
    path = tmp_path / 'config.toml'
    path.write_text(text + uncommented)
    [agent] = load_config(path).extra_identities
    assert agent.name == 'agent' and agent.key_path == "m/44'/1237'/1'/0/0"
    assert agent.signing.allowed_kinds == [1, 7]
    keys = {line.split(' = ')[0] for line in uncommented.splitlines() if ' = ' in line}
    assert keys == {'name', 'account', 'policy', 'allowed_kinds'}


def test_a_config_of_identities_only_is_not_a_first_setup(tmp_path):
    path = tmp_path / 'config.toml'
    path.write_text(AGENTS)
    path.chmod(0o600)
    ask = answers('', '', '', '', '', '')
    setup(path, ask, answers(), lambda text: None)
    cfg = load_config(path)
    assert not cfg.keycard.trust_test_ca
    assert [identity.name for identity in cfg.extra_identities] == ['agent', 'bot']
