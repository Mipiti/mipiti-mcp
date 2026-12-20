"""The objective scope read: it reaches its route, counts every live
objective's reading before filtering, returns only the rows the filters
name, and its published text names each reading an agent acts on."""

import asyncio
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx

from mipiti_mcp import server
from mipiti_mcp.client import MipitiClient

ROUTE = "https://test.api.mipiti.io/api/models/tm-1/objectives/scope"

REPORT = {
    "model_id": "tm-1", "model_version": 9, "applies": True, "complete": True,
    "out_of_scope": 2,
    "objectives": [
        {"co_id": "CO-1", "asset_id": "A-01", "attacker_id": "T-01", "reading": "in_scope",
         "out_of_scope": False, "unreachable": False, "dispositioned": False},
        {"co_id": "CO-2", "asset_id": "A-01", "attacker_id": "T-02",
         "reading": "attacker_carried", "out_of_scope": True, "unreachable": False,
         "dispositioned": False, "carried_by": "T-01"},
        {"co_id": "CO-3", "asset_id": "A-02", "attacker_id": "T-01", "reading": "adds_nothing",
         "out_of_scope": True, "unreachable": False, "dispositioned": False},
        {"co_id": "CO-4", "asset_id": "A-02", "attacker_id": "T-02", "reading": "in_scope",
         "out_of_scope": False, "unreachable": False, "dispositioned": False},
    ],
}


@pytest.mark.asyncio
@respx.mock
async def test_the_client_reads_the_scope_route(mock_env: None) -> None:
    read = respx.get(ROUTE).mock(return_value=httpx.Response(200, json={"applies": False}))
    assert await MipitiClient().get_objective_scope("tm-1") == {"applies": False}
    assert read.called


async def _call(**filters) -> dict:
    client = AsyncMock()
    client.get_objective_scope = AsyncMock(
        return_value={**REPORT, "objectives": list(REPORT["objectives"])})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_objective_scope(server_version="0", model_id="tm-1", **filters)
    client.get_objective_scope.assert_awaited_once_with("tm-1")
    return out


@pytest.mark.asyncio
async def test_unfiltered_returns_every_row_and_counts_each_reading() -> None:
    out = await _call()
    assert [r["co_id"] for r in out["objectives"]] == ["CO-1", "CO-2", "CO-3", "CO-4"]
    assert out["by_reading"] == {"in_scope": 2, "attacker_carried": 1, "adds_nothing": 1}
    assert out["out_of_scope"] == 2 and out["applies"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("filters,expected", [
    ({"attacker_id": "T-01"}, ["CO-1", "CO-3"]),
    ({"asset_id": "A-01"}, ["CO-1", "CO-2"]),
    ({"reading": "in_scope"}, ["CO-1", "CO-4"]),
    ({"attacker_id": "T-02", "asset_id": "A-01"}, ["CO-2"]),
    ({"attacker_id": "T-09"}, []),
])
async def test_filters_narrow_the_rows_and_never_the_counts(filters, expected) -> None:
    out = await _call(**filters)
    assert [r["co_id"] for r in out["objectives"]] == expected
    assert out["by_reading"] == {"in_scope": 2, "attacker_carried": 1, "adds_nothing": 1}
    assert out["out_of_scope"] == 2


def test_the_tool_publishes_every_reading() -> None:
    tools = {t.name: " ".join((t.description or "").split())
             for t in asyncio.run(server.mcp.list_tools())}
    text = tools["get_objective_scope"]
    for word in ("Read-only", "``in_scope``", "``computing``", "``adds_nothing``",
                 "``attacker_carried``", "``environment_carried``", "``no_behavioural_model``",
                 "``carried_by``", "``by_reading``", "rather than inferring it"):
        assert word in text, word
