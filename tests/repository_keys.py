"""A repository whose path key one machine holds, for tests: the file it
commits, and the machine's secret as a container is given it."""

import base64

from mipiti_mcp import path_key
from mipiti_mcp.approvals import approver_line
from mipiti_mcp.machine_keys import MACHINE, load_approval_key, load_opening_key

MACHINE_ENV = {MACHINE.env_key: base64.b64encode(bytes(range(64))).decode()}
_OPENING = load_opening_key(MACHINE_ENV)
_HELD = path_key.start("dev", _OPENING.public_key().public_bytes_raw())

PATH_KEY_TEXT = path_key.rewritten("", _HELD)
KEYS = path_key.open_keys(_HELD, _OPENING)
APPROVAL_PUBLIC = load_approval_key(MACHINE_ENV).public_key().public_bytes_raw()


def set_up(root, monkeypatch) -> None:
    """``root`` commits the path key and this machine's approval key, and
    this machine holds the secret."""
    (root / ".mipiti").mkdir()
    (root / ".mipiti" / "path-key").write_text(PATH_KEY_TEXT)
    (root / ".mipiti" / "approvers").write_text(approver_line("dev", APPROVAL_PUBLIC) + "\n")
    for name, value in MACHINE_ENV.items():
        monkeypatch.setenv(name, value)
