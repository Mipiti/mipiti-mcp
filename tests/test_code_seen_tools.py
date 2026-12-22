"""The code a model has seen: declaring a baseline reaches its route with the
body the API takes, and a reconcile carries the code_seen observation's
tokens as they are."""

import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from fastmcp.exceptions import ToolError

from mipiti_mcp import server
from mipiti_mcp.client import MipitiClient

API = "https://test.api.mipiti.io/api/models/tm-1"
TOKEN = "a" * 64


def _body(route) -> dict:
    return json.loads(route.calls.last.request.content)


@pytest.mark.asyncio
@respx.mock
async def test_a_declaration_posts_the_repository_and_commit(mock_env: None) -> None:
    route = respx.post(API + "/seen/baselines").mock(
        return_value=httpx.Response(200, json={"added": True}))
    out = await MipitiClient().declare_code_baseline("tm-1", "github.com/acme/shop", "b" * 40,
                                                     rationale="the model describes main")
    assert out == {"added": True}
    assert _body(route) == {"repo": "github.com/acme/shop", "commit": "b" * 40,
                            "rationale": "the model describes main"}


@pytest.mark.asyncio
async def test_a_declaration_without_a_commit_is_refused_before_the_call() -> None:
    client = AsyncMock()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.declare_code_baseline(server_version="0", model_id="tm-1",
                                               repo="github.com/acme/shop", commit=" ")
    client.declare_code_baseline.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_code_seen_observation_is_sent_as_it_is() -> None:
    client = AsyncMock()
    client.reconcile_model.return_value = {"code_seen": [{"index": 0, "marked": 1}]}
    obs = [{"kind": "code_seen", "repo": "github.com/acme/shop", "key_fingerprint": "f" * 32,
            "chunker_version": 1, "outcome": "no_model_change",
            "units": [{"path_token": TOKEN, "unit_token": TOKEN, "component_id": "CMP1"}],
            "evidence": {"note": "read the handler"}}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.reconcile_model(server_version="0", model_id="tm-1",
                                           observations=json.dumps(obs))
    assert out["code_seen"][0]["marked"] == 1
    assert client.reconcile_model.await_args.kwargs["observations"] == obs
