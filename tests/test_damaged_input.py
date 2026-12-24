"""A request or an answer of an unexpected shape is refused in the package's
own words, and no path leaves in clear with it.

One valid request is damaged one place at a time: every part of it is dropped,
doubled, or replaced with a value of each other kind.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mipiti_mcp import approvals, protect
from mipiti_mcp.code_refs import RefError

from .repository_keys import KEYS

OTHERS = [None, True, 0, 1.5, "", "x", "\ud800", "é", [], [None], [[]], {}, {"a": None},
          10 ** 400]
KEY = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
CITE = {"path": "a/b.py", "lines": "1-2", "digest": "a" * 64}
ASKED = {"model_id": "m", protect.EVIDENCE_FOR: {"id": "C1", "text": "t"},
         "assertions": [{"type": "file_exists", "description": "d", "params": {
             "file": "a/b.py", "allowlist": [{"file": "a", "site": "3"}]}}],
         "evidence": {"paths": ["a/b.py"], "cites": [CITE],
                      "said": {"kind": "quote", "text": "q"}},
         "checked_locations": [{"file": "a/b.py", "start_line": 1, "end_line": 2}],
         "path": "a/b.py"}


def _places(value, at=()):
    yield at
    for k in (value if isinstance(value, dict) else
              range(len(value)) if isinstance(value, list) else ()):
        yield from _places(value[k], (*at, k))


def _damaged(value):
    for at in _places(value):
        if not at:
            yield from (("whole", o) for o in OTHERS)
            continue
        for other in (*OTHERS, "dropped", "doubled"):
            changed = copy.deepcopy(value)
            held = changed
            for k in at[:-1]:
                held = held[k]
            if other == "dropped":
                del held[at[-1]]
            elif other == "doubled":
                held[at[-1]] = [held[at[-1]]] * 2
            else:
                held[at[-1]] = other
            yield f"{at} {repr(other)[:20]}", changed


def _repository():
    return protect.Repository(root=Path("/nonexistent"), keys=lambda: KEYS,
                              approval_key=lambda: KEY,
                              files=lambda: frozenset({"a/b.py"}), name="o/r")


def test_a_damaged_request_is_refused_or_leaves_encrypted():
    sent = 0
    for what, asked in _damaged(ASKED):
        try:
            sealed = protect.seal_request(asked, _repository())
        except RefError:
            continue
        except Exception as e:
            raise AssertionError(f"{what}: {type(e).__name__}: {e}") from e
        assert "a/b.py" not in json.dumps(sealed), what
        sent += 1
    assert sent


def test_a_damaged_answer_is_written_out_as_far_as_it_can_be():
    for what, answer in _damaged(protect.seal_request(ASKED, _repository())):
        try:
            protect.open_references(answer, lambda: KEYS)
        except Exception as e:
            raise AssertionError(f"{what}: {type(e).__name__}: {e}") from e


@pytest.mark.parametrize("params", [{"n": float("nan")}, {"n": "\ud800"}, {"n": {1}}])
def test_what_no_approval_can_cover_is_refused(params):
    with pytest.raises(approvals.ApprovalError, match="no approval can cover"):
        approvals.approve(KEY, "m", "t", params, "d", approvals.Tie("C1"))


def test_a_citation_that_holds_something_else_is_refused():
    for held in ('{"a": 1, "b": 2, "c": 3}', "[1, 2, 3]", "null", "[" * 100_000):
        with pytest.raises(RefError):
            KEYS.open_cite(KEYS._seal("cite", held))
