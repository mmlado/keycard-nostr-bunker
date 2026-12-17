from pathlib import Path

import pytest

from keycard_nostr_bunker.config import (DEFAULT_KEY_PATH, USUAL_KINDS, load_config,
                                         normalize_relay_url, validate_key_path)


def write(tmp_path, text, mode=0o600):
    path = tmp_path / 'config.toml'
    path.write_text(text)
    path.chmod(mode)
    return path


def writable(directory):
    return (f'{directory} holds the config but other users can write to it; '
            f'move the config, or run: chmod go-w {directory}')


def writable_link(directory):
    return (f'{directory} holds a link on the way to the config but other users can write to it; '
            f'move the config, or run: chmod go-w {directory}')


def writable_file(path):
    return (f'{path} is the config but other users can write to it; '
            f'move the config, or run: chmod go-w {path}')


NOT_TOML = 'urls = ['
VALID = '[signer]\nkey_file = "/nonexistent/signer.key"\n[relay]\nurls = ["wss://a"]\n'


@pytest.mark.parametrize('text', [NOT_TOML, VALID], ids=['not-toml', 'valid'])
@pytest.mark.parametrize('dir_mode', [0o770, 0o707, 0o1777], ids=oct)
def test_a_config_in_a_directory_others_can_write_to_is_refused_unread(tmp_path, dir_mode, text):
    shared = tmp_path / 'shared'
    shared.mkdir()
    path = write(shared, text)
    shared.chmod(dir_mode)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == writable(shared)


@pytest.mark.parametrize('text', [NOT_TOML, VALID], ids=['not-toml', 'valid'])
@pytest.mark.parametrize('file_mode', [0o620, 0o602], ids=oct)
def test_a_config_others_can_write_to_is_refused_unread(tmp_path, file_mode, text):
    path = write(tmp_path, text, mode=file_mode)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == writable_file(path.resolve())


def test_a_linked_config_is_refused_where_others_can_write_to_the_link_or_the_file(tmp_path):
    mine, also_mine, shared = (tmp_path / name for name in ('mine', 'also_mine', 'shared'))
    for directory in (mine, also_mine, shared):
        directory.mkdir(mode=0o700)
    good, planted = write(also_mine, VALID), write(shared, VALID)
    shared.chmod(0o770)
    links = {name: mine / name for name in ('to_good.toml', 'to_planted.toml')}
    links['to_good.toml'].symlink_to(good)
    links['to_planted.toml'].symlink_to(planted)
    (shared / 'link.toml').symlink_to(good)
    assert load_config(links['to_good.toml']).relay.urls == ['wss://a']
    for link in (links['to_planted.toml'], shared / 'link.toml'):
        with pytest.raises(ValueError) as e:
            load_config(link)
        assert str(e.value) == writable(shared)
    good.chmod(0o620)
    with pytest.raises(ValueError) as e:
        load_config(links['to_good.toml'])
    assert str(e.value) == writable_file(good.resolve())


@pytest.mark.parametrize('how', ['absolute', 'relative', 'linked-directory'])
def test_a_link_on_the_way_in_a_directory_others_can_write_to_is_refused(tmp_path, how):
    mine, also_mine, shared = (tmp_path / name for name in ('mine', 'also_mine', 'shared'))
    for directory in (mine, also_mine, shared):
        directory.mkdir(mode=0o700)
    write(also_mine, VALID)
    hop = {'absolute': also_mine / 'config.toml', 'relative': Path('../also_mine/config.toml'),
           'linked-directory': also_mine}[how]
    (shared / 'hop').symlink_to(hop)
    path = mine / 'config.toml'
    path.symlink_to(shared / 'hop' / 'config.toml' if how == 'linked-directory' else shared / 'hop')
    assert load_config(path).relay.urls == ['wss://a']
    shared.chmod(0o770)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == writable_link(shared)


def test_a_relative_link_into_a_directory_others_can_write_to_is_refused(tmp_path):
    mine, shared = tmp_path / 'mine', tmp_path / 'shared'
    for directory in (mine, shared):
        directory.mkdir(mode=0o700)
    write(shared, VALID)
    path = mine / 'config.toml'
    path.symlink_to('../shared/config.toml')
    assert load_config(path).relay.urls == ['wss://a']
    shared.chmod(0o770)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == writable(shared)


def test_a_link_loop_is_refused(tmp_path):
    path = tmp_path / 'config.toml'
    path.symlink_to(tmp_path / 'other.toml')
    (tmp_path / 'other.toml').symlink_to(path)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == 'too many symbolic links on the way to the config'


def test_a_config_through_a_linked_directory_is_read_and_checked_where_it_ends(tmp_path):
    real, shared = tmp_path / 'real', tmp_path / 'shared'
    for directory in (real, shared):
        directory.mkdir(mode=0o700)
    good = write(real, VALID)
    (tmp_path / 'link').symlink_to(real)
    path = tmp_path / 'link' / 'config.toml'
    assert load_config(path).relay.urls == ['wss://a']
    good.chmod(0o620)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == writable_file(good.resolve())
    good.unlink()
    good.symlink_to(write(shared, VALID))
    shared.chmod(0o770)
    with pytest.raises(ValueError) as e:
        load_config(path)
    assert str(e.value) == writable(shared)


@pytest.mark.parametrize('blocker', ['missing', 'file'])
def test_a_link_through_a_component_that_is_no_directory_is_a_missing_config(tmp_path, blocker):
    if blocker == 'file':
        (tmp_path / 'gone').write_text('')
    path = tmp_path / 'config.toml'
    path.symlink_to(tmp_path / 'gone' / '..' / 'config.toml')
    assert load_config(path) == load_config(tmp_path / 'none.toml')


def test_the_mode_of_a_config_named_through_proc_is_checked(tmp_path):
    path = write(tmp_path, VALID, mode=0o666)
    with open(path) as held:
        path.unlink()
        with pytest.raises(ValueError) as e:
            load_config(Path(f'/proc/self/fd/{held.fileno()}'))
    assert str(e.value) == writable_file(f'{path.resolve()} (deleted)')


def test_a_config_in_the_working_directory_is_named_by_its_absolute_path(tmp_path, monkeypatch):
    shared = tmp_path / 'shared'
    shared.mkdir()
    write(shared, VALID)
    shared.chmod(0o1777)
    monkeypatch.chdir(shared)
    with pytest.raises(ValueError) as e:
        load_config(Path('config.toml'))
    assert str(e.value) == writable(Path.cwd())


@pytest.mark.parametrize('dir_mode', [0o700, 0o750, 0o755, 0o711], ids=oct)
@pytest.mark.parametrize('file_mode', [0o600, 0o644], ids=oct)
def test_read_and_execute_bits_alone_are_no_reason_to_refuse(tmp_path, dir_mode, file_mode):
    directory = tmp_path / 'config'
    directory.mkdir()
    path = write(directory, VALID, mode=file_mode)
    directory.chmod(dir_mode)
    assert load_config(path).relay.urls == ['wss://a']


def test_defaults_when_missing(tmp_path):
    cfg = load_config(tmp_path / 'none.toml')
    assert cfg.relay.urls == ['wss://nos.lol', 'wss://relay.primal.net']
    assert cfg.keycard.key_path == DEFAULT_KEY_PATH
    assert cfg.keycard.trust_test_ca is False
    assert cfg.signing.policy == 'allowed_kinds' and cfg.signing.allowed_kinds == list(USUAL_KINDS)
    default_key = Path('~/.config/keycard-nostr-bunker/signer.key').expanduser()
    assert cfg.signer.key_file == str(default_key)


def test_parse(tmp_path):
    path = write(tmp_path, '''
[relay]
urls = ["wss://a", "wss://b"]
[keycard]
pin = "123456"
reader = "ACS"
key_path = "m/44'/1237'/0'/0/0"
trust_test_ca = true
ca_public_keys = ["0317830be73e60535a18b9ebac1795d5247ad66073c943ece13fd05cd2ae7a3388"]
[signer]
key_file = "/tmp/x.key"
[signing]
policy = "all"
allowed_kinds = [0, 1, 3]
[connection]
secret = "abc"
approve_clients = true
''')
    cfg = load_config(path)
    assert cfg.relay.urls == ['wss://a', 'wss://b']
    assert cfg.keycard.pin == '123456' and cfg.keycard.reader == 'ACS'
    assert cfg.keycard.key_path == "m/44'/1237'/0'/0/0"
    assert cfg.keycard.trust_test_ca is True
    assert len(cfg.keycard.ca_public_keys) == 1
    assert cfg.signer.key_file == '/tmp/x.key'
    assert cfg.signing.policy == 'all' and cfg.signing.allowed_kinds == [0, 1, 3]
    assert cfg.connection.secret == 'abc'
    assert cfg.connection.approve_clients is True and cfg.connection.rotate_secret is False


def test_invalid_policy(tmp_path):
    with pytest.raises(ValueError, match='signing.policy'):
        load_config(write(tmp_path, '[signing]\npolicy = "interactive"\n'))


def test_rotate_needs_generated_secret(tmp_path):
    with pytest.raises(ValueError, match='rotate_secret'):
        load_config(write(tmp_path, '[connection]\nsecret = "fixed"\nrotate_secret = true\n'))
    cfg = load_config(write(tmp_path, '[connection]\nrotate_secret = true\n'))
    assert cfg.connection.rotate_secret


@pytest.mark.parametrize('text,rotates', [
    ('', True),
    ('[connection]\nsecret = "fixed"\n', False),
    ('[connection]\nrotate_secret = false\n', False),
])
def test_rotation_is_the_default_unless_the_secret_is_fixed(tmp_path, text, rotates):
    assert load_config(write(tmp_path, text)).connection.rotate_secret is rotates


def test_relay_urls_are_normalized_and_deduplicated(tmp_path):
    cfg = load_config(write(tmp_path, '[relay]\nurls = ["wss://Nos.lol/", " wss://nos.lol", '
                                      '"wss://relay.example:443", "ws://local:8080/path/", '
                                      '"wss://relay.example"]\n'))
    assert cfg.relay.urls == ['wss://nos.lol', 'wss://relay.example', 'ws://local:8080/path']


@pytest.mark.parametrize('url,normal', [('WSS://[::1]:443/', 'wss://[::1]'),
                                        ('ws://h:80?a=1#x', 'ws://h?a=1')])
def test_normalize_relay_url(url, normal):
    assert normalize_relay_url(url) == normal


@pytest.mark.parametrize('text,message', [
    ('[approval]\nmode = "always"\n', r'unknown section \[approval\]'),
    ('[connection]\naprove_clients = true\n', 'unknown key connection.aprove_clients'),
    ('[keycard]\ntrust_test_ca = "false"\n', 'keycard.trust_test_ca must be true or false'),
    ('[keycard]\npin = 123456\n', 'keycard.pin must be a string, write it in quotes'),
    ('[signing]\nallowed_kinds = ["1"]\n', 'signing.allowed_kinds must be a list of integers'),
    ('[relay]\nurls = "wss://a"\n', 'relay.urls must be a list of strings'),
    ('[relay]\nurls = ["https://a"]\n', 'not a ws:// or wss:// URL'),
    ('[relay]\nurls = ["wss://"]\n', 'not a ws:// or wss:// URL'),
    ('[relay]\nurls = ["wss://a:port"]\n', 'not a ws:// or wss:// URL'),
    ('[keycard]\nca_public_keys = ["abcd"]\n', 'ca_public_keys'),
    ('[keycard]\nkey_path = "m/44\'/60\'/0\'/0/0"\n', 'key_path must be under'),
    ('[keycard]\nkey_path = "m/44\'/1237\'/0\'"\n', 'key_path must be under'),
    ('relay = 1\n', r'\[relay\] must be a table'),
])
def test_rejected_config(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        load_config(write(tmp_path, text))


@pytest.mark.parametrize('path', ["m/44'/1237'/0'/0/0", "m/43'/60'/1581'/0'/0",
                                  "m/43'/60'/1581'/1'/5/7"])
def test_valid_key_paths(path):
    validate_key_path(path)


def test_relative_key_file_is_next_to_the_config(tmp_path):
    cfg = load_config(write(tmp_path, '[signer]\nkey_file = "state/signer.key"\n'))
    assert cfg.signer.key_file == str(tmp_path / 'state' / 'signer.key')


def test_secrets_need_a_private_config(tmp_path):
    with pytest.raises(ValueError, match='chmod 600'):
        load_config(write(tmp_path, '[keycard]\npin = "123456"\n', mode=0o644))
    with pytest.raises(ValueError, match='chmod 600'):
        load_config(write(tmp_path, '[connection]\nsecret = "s"\n', mode=0o640))
    with pytest.raises(ValueError, match='chmod 600'):
        load_config(write(tmp_path, '[[identity]]\nname = "agent"\naccount = 1\nsecret = "s"\n',
                          mode=0o644))
    assert load_config(write(tmp_path, '[keycard]\npin = "123456"\n')).keycard.pin == '123456'
    assert load_config(write(tmp_path, '[relay]\nurls = ["wss://a"]\n', mode=0o644))


def test_authorized_clients(tmp_path):
    key = 'AB' * 32
    cfg = load_config(write(tmp_path, f'[connection]\nauthorized_clients = ["{key}"]\n'))
    assert cfg.connection.authorized_clients == [key.lower()]
    with pytest.raises(ValueError, match='authorized_clients'):
        load_config(write(tmp_path, '[connection]\nauthorized_clients = ["abcd"]\n'))


AGENT = '[[identity]]\nname = "agent"\naccount = 1\n'


def test_no_identity_entries_by_default(tmp_path):
    assert load_config(write(tmp_path, '')).extra_identities == []


def test_an_identity_is_at_its_account_number_and_signs_as_signing_says(tmp_path):
    cfg = load_config(write(tmp_path, '[signing]\npolicy = "all"\n' + AGENT))
    [agent] = cfg.extra_identities
    assert agent.name == 'agent' and agent.key_path == "m/44'/1237'/1'/0/0"
    assert agent.signing.policy == 'all'
    assert agent.signing is not cfg.signing


def test_an_identity_can_have_its_own_signing_policy(tmp_path):
    cfg = load_config(write(tmp_path, AGENT + 'policy = "allowed_kinds"\nallowed_kinds = [1]\n'
                            '[[identity]]\nname = "bot"\naccount = 2\nallowed_kinds = [7]\n'))
    agent, bot = cfg.extra_identities
    assert (agent.signing.policy, agent.signing.allowed_kinds) == ('allowed_kinds', [1])
    assert (bot.signing.policy, bot.signing.allowed_kinds) == ('allowed_kinds', [7])
    assert (agent.kinds_setting, bot.kinds_setting) == ('allowed_kinds', 'allowed_kinds')
    assert cfg.signing.allowed_kinds == list(USUAL_KINDS)


def test_policy_alone_takes_the_kinds_of_signing_and_kinds_alone_limit_to_them(tmp_path):
    cfg = load_config(write(tmp_path, '[signing]\npolicy = "all"\nallowed_kinds = [1, 7]\n'
                            + AGENT + 'policy = "allowed_kinds"\n'
                            '[[identity]]\nname = "bot"\naccount = 2\nallowed_kinds = []\n'))
    agent, bot = cfg.extra_identities
    assert (agent.signing.policy, agent.signing.allowed_kinds) == ('allowed_kinds', [1, 7])
    assert (bot.signing.policy, bot.signing.allowed_kinds) == ('allowed_kinds', [])
    assert (agent.kinds_setting, bot.kinds_setting) == ('signing.allowed_kinds', 'allowed_kinds')


def test_an_identity_that_lists_the_kinds_of_signing_names_its_own(tmp_path):
    [agent] = load_config(write(tmp_path, '[signing]\nallowed_kinds = [1, 7]\n'
                                + AGENT + 'allowed_kinds = [1, 7]\n')).extra_identities
    assert agent.kinds_setting == 'allowed_kinds'


def test_an_identity_without_kinds_of_its_own_names_those_of_signing(tmp_path):
    [agent] = load_config(write(tmp_path, AGENT)).extra_identities
    assert agent.signing.allowed_kinds == list(USUAL_KINDS)
    assert agent.kinds_setting == 'signing.allowed_kinds'


@pytest.mark.parametrize('text,secret,rotate', [
    (AGENT, '', True),
    ('[connection]\nrotate_secret = false\n' + AGENT, '', False),
    ('[connection]\nsecret = "fixed"\n' + AGENT, '', False),
    ('[connection]\nsecret = "fixed"\n' + AGENT + 'rotate_secret = true\n', '', True),
    (AGENT + 'secret = "mine"\n', 'mine', False),
    (AGENT + 'rotate_secret = false\n', '', False),
])
def test_an_identity_s_secret_and_rotation_override_connection(tmp_path, text, secret, rotate):
    [agent] = load_config(write(tmp_path, text)).extra_identities
    assert (agent.secret, agent.rotate_secret) == (secret, rotate)


@pytest.mark.parametrize('text,error', [
    ('[identity]\nname = "agent"\naccount = 1\n', r'\[\[identity\]\] table'),
    ('[identity]\n', r'\[\[identity\]\] table'),
    ('[extra_identities]\nname = "agent"\n', r'unknown section \[extra_identities\]'),
    ('identity = [1]\n', r'\[\[identity\]\] table'),
    ('[[identity]]\naccount = 1\n', 'needs name'),
    ('[[identity]]\nname = "agent"\n', 'needs account'),
    (AGENT + 'colour = "red"\n', 'unknown key identity.colour'),
    ('[[identity]]\nname = "agent"\naccount = "1"\n', 'identity.account must be an integer'),
    ('[[identity]]\nname = 1\naccount = 1\n', 'identity.name must be a string'),
    (AGENT + 'allowed_kinds = ["1"]\n', 'identity.allowed_kinds must be a list of integers'),
    (AGENT + 'policy = "some"\n', 'identity agent: policy must be one of'),
    (AGENT + 'secret = 1\n', 'identity.secret must be a string'),
    (AGENT + 'rotate_secret = 1\n', 'identity.rotate_secret must be true or false'),
    (AGENT + 'secret = "mine"\nrotate_secret = true\n',
     'identity agent: rotate_secret needs an empty secret'),
    ('[connection]\nsecret = "same"\n' + AGENT + 'secret = "same"\n',
     'identity agent: secret is already connection.secret'),
    (AGENT + 'secret = "same"\n[[identity]]\nname = "bot"\naccount = 2\nsecret = "same"\n',
     'identity bot: secret is already the secret of identity agent'),
    ('[[identity]]\nname = "Agent"\naccount = 1\n', 'up to 32 lowercase'),
    ('[[identity]]\nname = "../agent"\naccount = 1\n', 'up to 32 lowercase'),
    ('[[identity]]\nname = ""\naccount = 1\n', 'up to 32 lowercase'),
    (f'[[identity]]\nname = "{"a" * 33}"\naccount = 1\n', 'up to 32 lowercase'),
    ('[[identity]]\nname = "default"\naccount = 1\n', "not 'default'"),
    ('[[identity]]\nname = "agent"\naccount = -1\n', 'account must be 0 to 2147483647'),
    ('[[identity]]\nname = "agent"\naccount = 2147483648\n', 'account must be 0 to 2147483647'),
    (AGENT + AGENT, 'two identities are named agent'),
    (AGENT + '[[identity]]\nname = "bot"\naccount = 1\n',
     "identity bot: m/44'/1237'/1'/0/0 is already the key path of another identity"),
    ('[keycard]\nkey_path = "m/44\'/1237\'/0\'/0/0"\n[[identity]]\nname = "agent"\naccount = 0\n',
     "identity agent: m/44'/1237'/0'/0/0 is already the key path"),
    ('[keycard]\nkey_path = "m/44\'/1237\'/00\'/0/0"\n[[identity]]\nname = "agent"\naccount = 0\n',
     'is already the key path'),
])
def test_bad_identities_are_refused(tmp_path, text, error):
    with pytest.raises(ValueError, match=error):
        load_config(write(tmp_path, text))


@pytest.mark.parametrize('kinds', ['[70000]', '[-1]', '[1, 70000]'])
@pytest.mark.parametrize('policy', ['allowed_kinds', 'all'])
def test_a_kind_outside_0_to_65535_under_signing_is_refused(tmp_path, policy, kinds):
    with pytest.raises(ValueError, match=r'^signing\.allowed_kinds .*0 to 65535'):
        load_config(write(tmp_path, f'[signing]\npolicy = "{policy}"\nallowed_kinds = {kinds}\n'))


@pytest.mark.parametrize('kinds', ['[70000]', '[-1]', '[1, 70000]'])
@pytest.mark.parametrize('policy', ['policy = "allowed_kinds"\n', 'policy = "all"\n', ''])
def test_a_kind_outside_0_to_65535_under_an_identity_is_refused(tmp_path, policy, kinds):
    with pytest.raises(ValueError, match=r'^identity agent: allowed_kinds .*0 to 65535'):
        load_config(write(tmp_path, AGENT + policy + f'allowed_kinds = {kinds}\n'))


def test_the_kinds_0_and_65535_load(tmp_path):
    cfg = load_config(write(tmp_path, '[signing]\nallowed_kinds = [0, 65535]\n'
                            + AGENT + 'allowed_kinds = [0, 65535]\n'))
    assert cfg.signing.allowed_kinds == cfg.extra_identities[0].signing.allowed_kinds == [0, 65535]


def test_names_may_hold_digits_dashes_and_underscores(tmp_path):
    cfg = load_config(write(tmp_path, f'[[identity]]\nname = "a-1_{"b" * 28}"\naccount = 0\n'
                            '[[identity]]\nname = "x"\naccount = 2147483647\n'))
    assert [i.key_path for i in cfg.extra_identities] == ["m/44'/1237'/0'/0/0",
                                                          "m/44'/1237'/2147483647'/0/0"]


def test_an_identity_s_own_policy_wins_over_its_kinds(tmp_path):
    [agent] = load_config(write(tmp_path, AGENT + 'policy = "all"\nallowed_kinds = [1]\n')
                          ).extra_identities
    assert (agent.signing.policy, agent.signing.allowed_kinds) == ('all', [1])
