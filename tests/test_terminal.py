"""The terminal: what is asked and shown with a person at it, and without one."""

import errno
import inspect
import json
import logging
import os
import select
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from terminals import Keyboard, Screen, child_env, in_a_job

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


def typed(text):
    return '5'


def uses(terminal):
    """What a terminal made with hidden=typed is good for."""
    return {'asks': terminal.asks, 'pin': terminal.ask_hidden('PIN: '),
            'interactive': terminal.interactive, 'shows': terminal.show('text'),
            'prompts': terminal.prompts, 'defers': terminal.approver() is defer}


IN_THE_FOREGROUND = {'asks': True, 'pin': '5', 'interactive': True, 'shows': True,
                     'prompts': True, 'defers': False}
IN_THE_BACKGROUND = {**IN_THE_FOREGROUND, 'prompts': False, 'defers': True}
WITHOUT = {'stdin': {'asks': False, 'pin': None, 'interactive': False, 'shows': True,
                     'prompts': False, 'defers': True},
           'stdout': {'asks': True, 'pin': '5', 'interactive': False, 'shows': False,
                      'prompts': False, 'defers': True}}


def failure(code, tag=''):
    """The log of one prompt that failed with this errno."""
    return [('keycard_nostr_bunker.terminal', logging.WARNING,
             f'{tag}The approval prompt for client {CLIENT} failed: '
             f'[Errno {code}] {os.strerror(code)}')]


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


@pytest.mark.parametrize('stream', ['stdin', 'stdout'])
@pytest.mark.parametrize('closed', [False, True], ids=['none', 'closed'])
def test_a_stream_that_is_none_or_closed_is_no_terminal(monkeypatch, stream, closed):
    gone = open(os.devnull) if closed else None
    if gone is not None:
        gone.close()
    monkeypatch.setattr(sys, stream, gone)
    streams = {'stdin': Keyboard(), 'stdout': Screen(), stream: None}
    assert uses(Terminal(**streams, hidden=typed)) == WITHOUT[stream]


@pytest.mark.parametrize('stream,close', [('stdin', '<&-'), ('stdout', '>&-')])
def test_a_python_started_with_a_stream_closed_has_no_terminal_there(stream, close):
    pty = Keyboard(pty=True)
    code = ('import json, sys, test_terminal as t; print(json.dumps('
            f'[sys.{stream} is None, t.uses(t.Terminal(hidden=t.typed))]), file=sys.stderr)')
    child = subprocess.run(['sh', '-c', f'exec "$@" {close}', 'sh', sys.executable, '-c', code],
                           stdin=pty, stdout=pty, stderr=subprocess.PIPE, env=child_env(),
                           timeout=30)
    assert child.returncode == 0, child.stderr
    assert json.loads(child.stderr) == [True, WITHOUT[stream]]


def used_in(job, *places):
    """What one terminal is good for in each place the job goes to."""
    terminal = Terminal(job, job.out, hidden=typed)
    seen = []
    for place in places:
        getattr(job, place)()
        seen.append(uses(terminal))
    return seen


@pytest.mark.parametrize('places,expected', [
    (['foreground', 'background'], IN_THE_FOREGROUND),
    (['background', 'foreground'], IN_THE_BACKGROUND),
    (['behind_another_job', 'foreground'], IN_THE_BACKGROUND),
], ids=['foreground', 'background', 'behind another job'])
def test_where_a_job_starts_decides_once_whether_it_prompts(places, expected):
    assert in_a_job(used_in, *places) == [expected, expected]


@pytest.mark.parametrize('tty', [True, False])
def test_text_is_shown_on_a_terminal_only(tty):
    screen = Screen(tty)
    assert Terminal(Keyboard(tty=False), screen).show('bunker://x') is tty
    assert screen.getvalue() == ('bunker://x\n' if tty else '')


def test_with_stdout_off_a_terminal_no_prompt_is_shown_and_the_client_waits():
    screen = Screen(tty=False)
    terminal = Terminal(Keyboard(), screen, timeout=5)
    assert terminal.approver() is defer and terminal.approver('agent') is defer
    assert terminal.approver()(CLIENT, Permissions(None)) is None and screen.getvalue() == ''


@pytest.mark.parametrize('label,asks', [
    ('', 'asks to connect.'),
    ('agent', 'asks to connect to identity agent.'),
])
def test_the_prompt_takes_the_code_from_stdin(label, asks):
    keyboard, screen = Keyboard(), Screen()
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
    main, other = os.openpty()
    keyboard = Keyboard()
    results = []
    # Given a buffer size, or the stream flushes at each newline by itself.
    with os.fdopen(other, 'w', 4096) as out, os.fdopen(main, 'rb', buffering=0) as screen:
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


def asked_in_the_background_and_again_in_the_foreground(job):
    job.foreground()
    approve = Terminal(job, job.out).approver()
    job.background()
    results = [approve(CLIENT, Permissions(None))]
    print('END', file=job.out, flush=True)
    shown = job.shown('END\n')
    job.foreground()
    worker = threading.Thread(target=lambda: results.append(approve(CLIENT, Permissions(None))))
    worker.start()
    shown += job.shown('anything else to refuse: ')
    job.type(CODE + '\n')
    worker.join(5)
    return [results, shown]


def test_a_job_moved_to_the_background_asks_again_only_once_it_is_back():
    assert in_a_job(asked_in_the_background_and_again_in_the_foreground) == [
        [None, True], 'END\n' + PROMPT]


def left_during_a_prompt(job, answer):
    wait = select.select

    def leave_and_wait(*args):
        job.background()
        job.type(answer)
        return wait(*args)

    job.foreground()
    # The job has to leave after the last check that comes before the wait.
    select.select = leave_and_wait
    screen = Screen()
    terminal = Terminal(job, screen, timeout=60 if answer else 0.05)
    return [terminal.approver()(CLIENT, Permissions(None)), screen.getvalue()]


@pytest.mark.parametrize('answer', ['', CODE + '\n'], ids=['no answer', 'the code'])
def test_a_job_moved_to_the_background_during_a_prompt_leaves_the_terminal_alone(answer):
    assert in_a_job(left_during_a_prompt, answer) == [None, PROMPT]


@pytest.mark.parametrize('pty,end', [
    (True, lambda keyboard: keyboard.type('\x04')),
    (True, Keyboard.hang_up),
    (False, Keyboard.hang_up),
], ids=['ctrl-d', 'hung up', 'closed pipe'])
def test_the_end_of_input_leaves_the_client_waiting(caplog, pty, end):
    caplog.set_level(logging.DEBUG)
    keyboard = Keyboard(pty=pty)
    screen = Screen(on_prompt=lambda text: end(keyboard))
    assert Terminal(keyboard, screen, timeout=5).approver()(CLIENT, Permissions(None)) is None
    assert screen.getvalue() == PROMPT and caplog.records == []


@pytest.mark.parametrize('buffering', [-1, 4096], ids=['write', 'flush'])
def test_a_terminal_that_hung_up_before_the_prompt_leaves_the_client_waiting(caplog, buffering):
    keyboard = Keyboard(pty=True)
    out = open(keyboard.fileno(), 'w', buffering, closefd=False)
    approve = Terminal(keyboard, out, timeout=5).approver()
    keyboard.hang_up()
    assert approve(CLIENT, Permissions(None)) is None
    assert caplog.record_tuples == failure(errno.EIO)
    with pytest.raises(OSError):
        out.close()


@pytest.mark.parametrize('prompted', [False, True], ids=['prompt', 'no answer'])
def test_a_prompt_that_cannot_be_written_leaves_the_client_waiting(caplog, prompted):
    screen = Screen(on_prompt=lambda text: setattr(screen, 'gone', True))
    screen.gone = not prompted
    terminal = Terminal(Keyboard(), screen, timeout=0.05)
    assert terminal.approver()(CLIENT, Permissions(None)) is None
    assert caplog.record_tuples == failure(errno.EIO) and caplog.records[0].exc_info is None


def test_a_prompt_that_fails_is_logged_with_the_tag_of_its_identity(caplog):
    screen = Screen()
    screen.gone = True
    assert Terminal(Keyboard(), screen).approver('agent')(CLIENT, Permissions(None)) is None
    assert caplog.record_tuples == failure(errno.EIO, '[agent] ')


def test_a_prompt_whose_answer_cannot_be_read_or_awaited_leaves_the_client_waiting(caplog):
    fd = os.open('/', os.O_RDONLY)
    stdin = SimpleNamespace(isatty=lambda: True, fileno=lambda: fd)
    approve = Terminal(stdin, Screen(), timeout=5).approver()
    assert approve(CLIENT, Permissions(None)) is None
    assert caplog.record_tuples == failure(errno.EISDIR)
    os.close(fd)
    caplog.clear()
    assert approve(CLIENT, Permissions(None)) is None
    assert caplog.record_tuples == failure(errno.EBADF)


def test_a_url_that_cannot_be_printed_is_hinted_at_in_the_log(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    cfg = Config()
    cfg.signer.key_file = str(tmp_path / 'signer.key')
    screen = Screen()
    terminal = Terminal(Keyboard(tty=False), screen)
    screen.gone = True
    assert terminal.show('bunker://x') is False
    cli.show_url(Identity(cfg), 'bunker://x', 'Secret rotated', terminal)
    assert caplog.messages == [
        'Secret rotated; run "keycard-nostr-bunker url" to show the bunker URL']


def test_text_held_during_a_prompt_is_dropped_when_it_cannot_be_printed():
    def answer(text):
        if held:
            assert terminal.show(held.pop())
            screen.gone = True
        keyboard.type(CODE + '\n')

    held = ['URL']
    keyboard, screen = Keyboard(), Screen(on_prompt=answer)
    terminal = Terminal(keyboard, screen, timeout=5)
    assert terminal.approver()(CLIENT, Permissions(None)) is True
    screen.gone = False
    assert terminal.approver()(CLIENT, Permissions(None)) is True
    assert screen.getvalue() == PROMPT * 2


def shown_during_a_prompt_that_is_left(job):
    def leave(text):
        job.background()
        shown.append(terminal.show('URL'))
        job.type('\n')

    job.foreground()
    shown = []
    screen = Screen(on_prompt=leave)
    terminal = Terminal(job, screen)
    return [terminal.approver()(CLIENT, Permissions(None)), shown, screen.getvalue()]


def test_text_held_during_a_prompt_that_ends_in_the_background_is_still_printed():
    assert in_a_job(shown_during_a_prompt_that_is_left) == [None, [True], PROMPT + 'URL\n']
