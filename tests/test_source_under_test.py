"""The tests run against this checkout's source.

An editable install of the package from another checkout puts that
checkout's ``mipiti_mcp`` first on the path, and every test then passes or
fails against code that is not the change under test.
"""

from pathlib import Path

import mipiti_mcp


def test_the_package_under_test_is_this_checkouts_source():
    here = (Path(__file__).resolve().parents[1] / "src" / "mipiti_mcp").resolve()
    imported = Path(mipiti_mcp.__file__).resolve().parent
    assert imported == here, (
        f"the tests imported mipiti_mcp from {imported}, not this checkout's {here}")
