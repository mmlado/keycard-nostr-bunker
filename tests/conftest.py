import os

import pytest


@pytest.fixture(autouse=True)
def umask():
    # Under umask 002 the directories tests make are group-writable, which the bunker refuses.
    old = os.umask(0o022)
    yield
    os.umask(old)
