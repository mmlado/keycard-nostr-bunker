import logging
import os
import sys

import pytest


@pytest.fixture(autouse=True)
def umask():
    # Under umask 002 the directories tests make are group-writable, which the bunker refuses.
    old = os.umask(0o022)
    yield
    os.umask(old)


@pytest.fixture(autouse=True)
def digit_limit():
    # PYTHONINTMAXSTRDIGITS may have set one under which other tokens are times.
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)
    yield
    sys.set_int_max_str_digits(old)


@pytest.fixture
def emitted(caplog, capfd, recwarn):
    """What was logged, warned and written to the streams since the last call."""
    caplog.set_level(logging.DEBUG)

    def emitted():
        # Sorted: a worker thread's records and the loop's come in no fixed order.
        records = sorted((r.name, r.levelname, r.getMessage()) for r in caplog.records)
        got = records, [str(warning.message) for warning in recwarn], tuple(capfd.readouterr())
        caplog.clear()
        recwarn.clear()
        return got
    return emitted
