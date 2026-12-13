"""The terminal: what is asked and shown with a person at it, and without one."""

import inspect
import os
import select
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from terminals import Keyboard, Screen

from keycard_nostr_bunker import cli
from keycard_nostr_bunker import terminal as terminal_module
from keycard_nostr_bunker.admission import defer
from keycard_nostr_bunker.config import Config
from keycard_nostr_bunker.identity import Identity
from keycard_nostr_bunker.perms import Permissions
from keycard_nostr_bunker.terminal import Terminal

CLIENT = 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
CODE = CLIENT[:4]
PROMPT = (f'\nClient {CLIENT} asks to connect.\nIt requests: {Permissions(None).describe()}\n'
          f'Type {CODE} to approve, anything else to refuse: ')


HIDDEN = '''
import fcntl, termios
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
from keycard_nostr_bunker.terminal import Terminal
print('GOT', Terminal().ask_hidden('PIN: '))
'''


def unasked(text):
    pytest.fail('asked')


def until(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_without_a_terminal_on_stdin_nothing_is_asked():
    terminal = Terminal(Keyboard(tty=False), Screen(), hidden=unasked)
    assert terminal.ask_hidden('Keycard PIN: ') is None
    assert terminal.approver() is defer and terminal.approver('agent') is defer


def test_at_a_terminal_a_secret_is_asked_without_echo():
    asked = []
    terminal = Terminal(Keyboard(), Screen(tty=False),
                        hidden=lambda text: asked.append(text) or '5')
    assert terminal.ask_hidden('Keycard PIN: ') == '5' and asked == ['Keycard PIN: ']


def test_by_default_the_pin_is_typed_without_echo():
    main, other = os.openpty()
    child = subprocess.Popen([sys.executable, '-c', HIDDEN], stdin=other, stdout=other,
                             stderr=other, start_new_session=True,
                             cwd=Path(terminal_module.__file__).parents[1])
    os.close(other)
    seen = b''
    try:
        while select.select([main], [], [], 5)[0]:
            try:
                chunk = os.read(main, 4096)
            except OSError:  # EIO once the child has closed its end
                break
            seen += chunk
            if seen.endswith(b'PIN: '):
                os.write(main, b'123456\n')
    finally:
        os.close(main)
        child.wait(5)
    assert seen.count(b'123456') == 1 and b'GOT 123456' in seen, seen


def test_setup_needs_a_terminal_on_stdin_and_stdout():
    assert Terminal(Keyboard(), Screen()).interactive
    assert not Terminal(Keyboard(), Screen(tty=False)).interactive
    assert not Terminal(Keyboard(tty=False), Screen()).interactive


@pytest.mark.parametrize('tty', [True, False])
def test_text_is_shown_on_a_terminal_only(tty):
    screen = Screen(tty)
    assert Terminal(Keyboard(tty=False), screen).show('bunker://x') is tty
    assert screen.getvalue() == ('bunker://x\n' if tty else '')


def test_off_a_terminal_text_shown_during_a_prompt_is_never_printed():
    keyboard, screen = Keyboard(), Screen(tty=False)
    terminal = Terminal(keyboard, screen, timeout=5)
    results = []
    worker = threading.Thread(
        target=lambda: results.append(terminal.approver()(CLIENT, Permissions(None))))
    worker.start()
    until(lambda: screen.getvalue() == PROMPT)
    assert terminal.show('bunker://x') is False
    keyboard.type(CODE + '\n')
    worker.join(5)
    assert results == [True] and screen.getvalue() == PROMPT


@pytest.mark.parametrize('label,asks', [
    ('', 'asks to connect.'),
    ('agent', 'asks to connect to identity agent.'),
])
def test_the_prompt_takes_the_code_from_stdin(label, asks):
    keyboard, screen = Keyboard(), Screen(tty=False)
    keyboard.type(CODE + '\n')
    assert Terminal(keyboard, screen, timeout=5).approver(label)(CLIENT, Permissions(None))
    assert screen.getvalue() == PROMPT.replace('asks to connect.', asks)


def test_spaces_around_the_code_still_approve():
    keyboard = Keyboard()
    keyboard.type(f' {CODE} \n')
    assert Terminal(keyboard, Screen(), timeout=5).approver()(CLIENT, Permissions(None))


@pytest.mark.parametrize('answer', ['yes', CODE + 'x', CODE[:3], ''])
def test_another_answer_refuses(answer):
    keyboard, screen = Keyboard(), Screen()
    keyboard.type(answer + '\n')
    assert Terminal(keyboard, screen, timeout=5).approver()(CLIENT, Permissions(None)) is False
    assert screen.getvalue() == PROMPT


def test_the_prompt_reaches_the_screen_before_the_answer_is_awaited():
    read, write = os.pipe()
    keyboard = Keyboard()
    results = []
    with os.fdopen(write, 'w') as out, os.fdopen(read, 'rb', buffering=0) as screen:
        terminal = Terminal(keyboard, out, timeout=5)
        worker = threading.Thread(
            target=lambda: results.append(terminal.approver()(CLIENT, Permissions(None))))
        worker.start()
        shown = b''
        while not shown.endswith(b'anything else to refuse: '):
            assert select.select([screen], [], [], 2)[0], shown
            shown += screen.read(4096)
        keyboard.type(CODE + '\n')
        worker.join(5)
    assert results == [True]


def test_what_was_typed_before_the_prompt_does_not_answer_it():
    keyboard = Keyboard(pty=True)
    screen = Screen(on_prompt=lambda text: keyboard.type(CODE + '\n'))
    keyboard.type('zzzz\n')
    until(lambda: select.select([keyboard], [], [], 0)[0])
    assert Terminal(keyboard, screen, timeout=5).approver()(CLIENT, Permissions(None))


def test_a_prompt_waits_a_minute_by_default():
    assert inspect.signature(Terminal).parameters['timeout'].default == 60


def test_no_answer_refuses_when_the_prompt_times_out():
    screen = Screen()
    assert Terminal(Keyboard(), screen, timeout=0.05).approver()(CLIENT, Permissions(None)) is False
    assert screen.getvalue() == PROMPT + '\nNo answer, refused\n'


def test_text_shown_while_a_prompt_is_open_waits_for_its_answer():
    keyboard, screen = Keyboard(), Screen()
    terminal = Terminal(keyboard, screen, timeout=5)
    results = []
    worker = threading.Thread(
        target=lambda: results.append(terminal.approver()(CLIENT, Permissions(None))))
    worker.start()
    until(lambda: screen.getvalue() == PROMPT)
    assert terminal.show('URL')
    assert screen.getvalue() == PROMPT
    keyboard.type(CODE + '\n')
    worker.join(5)
    assert results == [True] and screen.getvalue() == PROMPT + 'URL\n'
    terminal.show('NOW')
    assert screen.getvalue() == PROMPT + 'URL\nNOW\n'


def test_a_url_shown_while_a_prompt_is_open_waits_for_its_answer(tmp_path):
    cfg = Config()
    cfg.signer.key_file = str(tmp_path / 'signer.key')
    keyboard, screen = Keyboard(), Screen()
    terminal = Terminal(keyboard, screen, timeout=5)
    results = []
    worker = threading.Thread(
        target=lambda: results.append(terminal.approver()(CLIENT, Permissions(None))))
    worker.start()
    until(lambda: screen.getvalue() == PROMPT)
    cli.show_url(Identity(cfg), 'bunker://x', 'Secret rotated', terminal)
    assert screen.getvalue() == PROMPT
    keyboard.type(CODE + '\n')
    worker.join(5)
    assert results == [True] and screen.getvalue() == PROMPT + '\nbunker://x\n\n'


def test_a_client_that_arrives_while_a_prompt_is_open_stays_pending():
    keyboard, screen = Keyboard(), Screen()
    terminal = Terminal(keyboard, screen, timeout=5)
    results = []
    worker = threading.Thread(
        target=lambda: results.append(terminal.approver()(CLIENT, Permissions(None))))
    worker.start()
    until(lambda: screen.getvalue() == PROMPT)
    started = time.monotonic()
    assert terminal.approver('agent')('ab' * 32, Permissions(None)) is None
    assert time.monotonic() - started < 0.5
    keyboard.type(CODE + '\n')
    worker.join(5)
    assert results == [True] and screen.getvalue() == PROMPT
