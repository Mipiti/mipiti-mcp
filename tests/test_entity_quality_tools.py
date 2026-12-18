"""The quality check's repairs: applying its corrections and answering its
question, through the tools and the client."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from fastmcp.exceptions import ToolError

from mipiti_mcp import server
from mipiti_mcp.client import MipitiClient

BASE = "https://test.api.mipiti.io/api/models/tm-1/entities"


def _client(**methods: object) -> AsyncMock:
    client = AsyncMock()
    for name, value in methods.items():
        setattr(client, name, AsyncMock(return_value=value))
    return client


def _body(route) -> dict:
    return json.loads(route.calls.last.request.content)


def _ctx() -> AsyncMock:
    ctx = AsyncMock()
    ctx.report_progress = AsyncMock()
    return ctx


def _apply_client(result: dict, **methods: object) -> AsyncMock:
    """A client whose apply job starts and completes with ``result``."""
    client = _client(start_apply_entity_proposals={"job_id": "j1"},
                     get_operation={"status": "completed", "result": result}, **methods)
    return client


@pytest.mark.asyncio
@respx.mock
async def test_the_client_reaches_both_routes(mock_env: None) -> None:
    client = MipitiClient()
    apply = respx.post(BASE + "/apply-proposals").mock(return_value=httpx.Response(
        200, json={"results": [{"entity_id": "A-3", "outcome": "applied"}], "version": 4}))
    out = await client.apply_entity_proposals(
        "tm-1", [{"entity_id": "A-3", "input_hash": "h1", "proposal_hash": "p1"}])
    assert out["version"] == 4
    assert _body(apply) == {"proposals": [
        {"entity_id": "A-3", "input_hash": "h1", "proposal_hash": "p1"}]}
    answer = respx.post(BASE + "/T-4/answer").mock(return_value=httpx.Response(
        200, json={"entity_id": "T-4", "queued": 1}))
    await client.answer_entity_question("tm-1", "T-4", "Session tokens.", "h2")
    assert _body(answer) == {"text": "Session tokens.", "input_hash": "h2"}


@pytest.mark.asyncio
async def test_the_tools_forward_what_they_were_given_and_name_no_whole_model() -> None:
    model = {"id": "tm-1", "version": 4, "title": "T", "assets": [{"id": "A-3"}]}
    client = _apply_client(
        {"results": [{"entity_id": "A-3", "outcome": "applied"}], "version": 4,
         "model": model},
        answer_entity_question={"entity_id": "T-4", "queued": 1})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        applied = await server.apply_entity_proposals(
            server_version="0", model_id="tm-1", ctx=_ctx(),
            proposals='[{"entity_id": " A-3 ", "input_hash": " h1 ", "proposal_hash": " p1 "}]')
        await server.answer_entity_question(
            server_version="0", model_id="tm-1", entity_id=" T-4 ",
            text=" Session tokens. ", input_hash=" h2 ")
    client.start_apply_entity_proposals.assert_awaited_once_with(
        "tm-1", [{"entity_id": "A-3", "input_hash": "h1", "proposal_hash": "p1"}])
    client.answer_entity_question.assert_awaited_once_with(
        "tm-1", "T-4", "Session tokens.", "h2")
    # The whole model is not handed back: its reference is.
    assert "assets" not in json.dumps(applied.get("model"))


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,kwargs", [
    ("apply_entity_proposals", {"proposals": "nope"}),
    ("apply_entity_proposals", {"proposals": "[]"}),
    ("apply_entity_proposals", {"proposals": '[{"entity_id": "A-3"}]'}),
    ("answer_entity_question", {"entity_id": " ", "text": "t", "input_hash": "h"}),
    ("answer_entity_question", {"entity_id": "A-3", "text": " ", "input_hash": "h"}),
    ("answer_entity_question", {"entity_id": "A-3", "text": "x" * 4001, "input_hash": "h"}),
    ("answer_entity_question", {"entity_id": "A-3", "text": "t", "input_hash": " "}),
])
async def test_an_act_the_api_would_refuse_is_refused_before_the_call(
        tool: str, kwargs: dict) -> None:
    client = _client()
    extra = {"ctx": _ctx()} if tool == "apply_entity_proposals" else {}
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await getattr(server, tool)(server_version="0", model_id="tm-1", **kwargs, **extra)
    client.start_apply_entity_proposals.assert_not_awaited()
    client.answer_entity_question.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_stale_answer_is_reported_as_such() -> None:
    request = httpx.Request("POST", "http://x/answer")
    refusal = httpx.HTTPStatusError("stale", request=request, response=httpx.Response(
        409, json={"detail": {"code": "stale", "input_hash": "h9"}}, request=request))
    client = AsyncMock()
    client.answer_entity_question = AsyncMock(side_effect=refusal)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="409.*stale"):
            await server.answer_entity_question(
                server_version="0", model_id="tm-1", entity_id="A-3", text="t",
                input_hash="h1")


@pytest.mark.asyncio
async def test_an_item_naming_no_correction_is_sent_to_be_answered_unbound() -> None:
    client = _apply_client({"results": [
        {"entity_id": "A-3", "outcome": "unbound", "proposal_hash": "p1"}]})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.apply_entity_proposals(
            server_version="0", model_id="tm-1", ctx=_ctx(),
            proposals='[{"entity_id": "A-3", "input_hash": "h1"}]')
    client.start_apply_entity_proposals.assert_awaited_once_with(
        "tm-1", [{"entity_id": "A-3", "input_hash": "h1", "proposal_hash": ""}])
    assert out["results"][0]["outcome"] == "unbound"


@pytest.mark.asyncio
@respx.mock
async def test_the_client_settles_a_pending_rating(mock_env: None) -> None:
    client = MipitiClient()
    settle = respx.post(BASE + "/A-3/rating/settle").mock(return_value=httpx.Response(
        200, json={"entity_id": "A-3", "choice": "keep_person", "version_created": False}))
    await client.settle_entity_rating("tm-1", "A-3", "asset", "keep_person", "ph")
    assert _body(settle) == {"entity_kind": "asset", "choice": "keep_person",
                             "pair_hash": "ph"}
    await client.settle_entity_rating("tm-1", "A-3", "asset", "set", "ph",
                                      factors={"blast_radius": "Isolated"},
                                      rationale="measured", change_reason="audited")
    assert _body(settle) == {"entity_kind": "asset", "choice": "set", "pair_hash": "ph",
                             "factors": {"blast_radius": "Isolated"},
                             "rationale": "measured", "change_reason": "audited"}


@pytest.mark.asyncio
async def test_the_settle_tool_forwards_the_choice_as_read() -> None:
    client = _client(settle_entity_rating={"entity_id": "A-3", "choice": "take_model",
                                           "version_created": False})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.settle_entity_rating(
            server_version="0", model_id="tm-1", entity_id=" A-3 ", entity_kind="asset",
            choice="take_model", pair_hash=" ph ")
    client.settle_entity_rating.assert_awaited_once_with(
        "tm-1", "A-3", "asset", "take_model", "ph", factors=None, rationale="",
        change_reason="")


@pytest.mark.asyncio
@pytest.mark.parametrize("kwargs", [
    {"entity_id": " ", "entity_kind": "asset", "choice": "keep_person", "pair_hash": "p"},
    {"entity_id": "A-3", "entity_kind": "boundary", "choice": "keep_person", "pair_hash": "p"},
    {"entity_id": "A-3", "entity_kind": "asset", "choice": "average", "pair_hash": "p"},
    {"entity_id": "A-3", "entity_kind": "asset", "choice": "keep_person", "pair_hash": " "},
    {"entity_id": "A-3", "entity_kind": "asset", "choice": "set", "pair_hash": "p"},
    {"entity_id": "A-3", "entity_kind": "asset", "choice": "set", "pair_hash": "p",
     "factors": "nope"},
])
async def test_a_settling_the_api_would_refuse_is_refused_before_the_call(kwargs: dict) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.settle_entity_rating(server_version="0", model_id="tm-1", **kwargs)
    client.settle_entity_rating.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_version_conflict_says_to_read_the_model_again() -> None:
    request = httpx.Request("PUT", "http://x/assets/A-3")
    refusal = httpx.HTTPStatusError("conflict", request=request, response=httpx.Response(
        409, json={"detail": {"code": "version_conflict", "current_version": 7,
                              "model_id": "tm-1", "reason": "version 7 was saved since"}},
        request=request))
    client = AsyncMock()
    client.start_apply_entity_proposals = AsyncMock(side_effect=refusal)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="current version is 7.*Read the model again"):
            await server.apply_entity_proposals(
                server_version="0", model_id="tm-1", ctx=_ctx(),
                proposals='[{"entity_id": "A-3", "input_hash": "h1", "proposal_hash": "p1"}]')


@pytest.mark.asyncio
@respx.mock
async def test_the_client_dismisses_advice(mock_env: None) -> None:
    client = MipitiClient()
    route = respx.post(BASE + "/T-4/advice/dismiss").mock(return_value=httpx.Response(
        200, json={"entity_id": "T-4", "advice_hash": "a1"}))
    await client.dismiss_entity_advice("tm-1", "T-4", "h1", "a1", "drops a capability")
    assert _body(route) == {"input_hash": "h1", "advice_hash": "a1",
                            "note": "drops a capability"}


@pytest.mark.asyncio
async def test_the_dismiss_tool_forwards_what_it_was_given() -> None:
    client = _client(dismiss_entity_advice={"entity_id": "T-4", "advice_hash": "a1"})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.dismiss_entity_advice(
            server_version="0", model_id="tm-1", entity_id=" T-4 ", input_hash=" h1 ",
            advice_hash=" a1 ", note=" drops a capability ")
    client.dismiss_entity_advice.assert_awaited_once_with(
        "tm-1", "T-4", "h1", "a1", "drops a capability")


@pytest.mark.asyncio
@pytest.mark.parametrize("kwargs", [
    {"entity_id": " ", "input_hash": "h", "advice_hash": "a"},
    {"entity_id": "T-4", "input_hash": " ", "advice_hash": "a"},
    {"entity_id": "T-4", "input_hash": "h", "advice_hash": " "},
    {"entity_id": "T-4", "input_hash": "h", "advice_hash": "a", "note": "x" * 2001},
])
async def test_a_dismissal_the_api_would_refuse_is_refused_before_the_call(
        kwargs: dict) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.dismiss_entity_advice(server_version="0", model_id="tm-1", **kwargs)
    client.dismiss_entity_advice.assert_not_awaited()


def test_the_tools_are_published_with_their_rules() -> None:
    import asyncio
    tools = {t.name: " ".join((t.description or "").split())
             for t in asyncio.run(server.mcp.list_tools())}
    for word in ("``applied``", "``rejected``", "``stale``", "``none``", "``unavailable``",
                 "``unbound``", "``refused``", "``property_removed``", "``proposal_hash``",
                 "``drops``", "a judgment normally the owner's", "``answer_entity_question``",
                 "declared not applicable", "the residual that policy accepts",
                 "never moves a position, credentials or components"):
        assert word in tools["apply_entity_proposals"], word
    for word in ("``keep_person``", "``take_model``", "``set``", "``rating_reconfirmed``",
                 "``pair_hash``", "``nothing_pending``"):
        assert word in tools["settle_entity_rating"], word
    for name in ("edit_asset", "edit_attacker"):
        assert "settles the pair" in tools[name], name
    for word in ("``not_flagged``", "``defect``", "``invalid``", "never guess",
                 "never weaken a true claim", "The answer decides nothing",
                 "creates no model version", "charged to whoever answers", "``billing``",
                 "``message``", "relay the cost to the person", "reads ``unchecked``"):
        assert word in tools["answer_entity_question"], word
    # Once an answer is stored its flag is not served: the text describes the
    # entity as unchecked meanwhile, never as keeping its verdict.
    assert "stands until" not in tools["answer_entity_question"]
    assert "``quality``" in tools["get_entity"]
    for word in ("``advice_hash``", "``no_advice``", "``stale``", "creates no model version",
                 "``edit_asset``", "decides nothing about the model"):
        assert word in tools["dismiss_entity_advice"], word
