"""A generation or refine is estimated before it runs; one that stopped
for what it may spend comes back as data naming how to resume it; a held run
is approved more of only once confirmed."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from mipiti_mcp import server
from mipiti_mcp.client import MipitiClient, StreamStopped


class _Ctx:
    async def report_progress(self, *a, **k):
        return None


def _client(monkeypatch, **methods):
    mock = MagicMock()
    for name, value in methods.items():
        setattr(mock, name, value if isinstance(value, AsyncMock) else AsyncMock(return_value=value))
    monkeypatch.setattr(server, "_get_client", lambda: mock)
    return mock


_STOP = {"type": "error", "code": "estimate_exhausted", "message": "It reached its figure.",
         "job_id": "job-7", "spent": 40.0, "figures": {"expected": 30, "approved": 40},
         "resume": {"resume_job": "job-7"}}


@pytest.mark.asyncio
async def test_a_refine_without_confirmation_is_only_estimated(monkeypatch) -> None:
    mock = _client(monkeypatch, estimate_refine={
        "estimate_only": True, "action": "refine_threat_model",
        "estimate": {"credits": 12.5, "sufficient": True},
        "figures": {"expected": 12.5, "approved": 30.0, "largest": 4.0}})
    out = await server.refine_threat_model("v", "tm-1", "Add CSRF", _Ctx())
    assert out["estimated"] is True
    assert out["estimate"]["credits"] == 12.5 and out["figures"]["approved"] == 30.0
    mock.estimate_refine.assert_awaited_once_with("tm-1", "Add CSRF")
    mock.refine_threat_model.assert_not_called()


@pytest.mark.asyncio
async def test_a_stopped_refine_is_data_naming_its_resume(monkeypatch) -> None:
    _client(monkeypatch, refine_threat_model=AsyncMock(side_effect=StreamStopped(_STOP)))
    out = await server.refine_threat_model("v", "tm-1", "Add CSRF", _Ctx(),
                                           confirm_estimate=True)
    assert out["stopped"] is True and out["resume_job"] == "job-7"
    assert out["spent"] == 40.0 and out["figures"]["approved"] == 40
    assert "extend_held_run" in out["next"] and "resume_job='job-7'" in out["next"]


@pytest.mark.asyncio
async def test_a_stop_for_the_balance_says_to_add_credits(monkeypatch) -> None:
    stop = dict(_STOP, code="insufficient_credits")
    _client(monkeypatch, generate_threat_model=AsyncMock(side_effect=StreamStopped(stop)))
    out = await server.generate_threat_model("v", "A login page", _Ctx(),
                                             confirm_estimate=True)
    assert out["stopped"] is True and "add credits" in out["next"]
    assert "generate_threat_model" in out["next"]


_ESTIMATE = {"estimate_only": True, "action": "generate_threat_model",
             "estimate": {"credits": 60.0, "whole": 180.0, "sufficient": True,
                          "variable": [{"per": "asset", "credits": 5.0}]},
             "figures": {"expected": 180.0, "approved": 270.0, "largest": 12.0}}


@pytest.mark.asyncio
async def test_a_generation_without_confirmation_is_only_estimated(monkeypatch) -> None:
    mock = _client(monkeypatch, estimate_generation=_ESTIMATE, generate_threat_model={},
                   generate_from_behavioural_model={})
    out = await server.generate_threat_model("v", "A login page", _Ctx(), force=True,
                                             parent_id="tm-0")
    assert out["estimated"] is True and "generate_threat_model" in out["next"]
    assert out["estimate"] == _ESTIMATE["estimate"] and out["figures"] == _ESTIMATE["figures"]
    mock.estimate_generation.assert_awaited_once_with(
        "A login page", force_generate=True, parent_id="tm-0")
    out = await server.generate_from_behavioural_model("v", " tm-1 ", _Ctx())
    assert out["estimated"] is True and out["model_id"] == "tm-1"
    assert "generate_from_behavioural_model" in out["next"]
    mock.estimate_generation.assert_awaited_with("", model_id="tm-1")
    out = await server.generate_threat_model("v", "", _Ctx(), model_id="tm-1")
    assert out["estimated"] is True
    mock.generate_threat_model.assert_not_called()
    mock.generate_from_behavioural_model.assert_not_called()


@pytest.mark.asyncio
async def test_an_estimate_the_generation_would_be_refused_is_the_refusal(monkeypatch) -> None:
    refusal = {"generated": False, "http_status": 409, "code": "not_awaiting_generation"}
    _client(monkeypatch, estimate_generation=refusal)
    assert await server.generate_from_behavioural_model("v", "tm-1", _Ctx()) == refusal


@pytest.mark.asyncio
async def test_a_stopped_generation_from_the_behavioural_model_resumes(monkeypatch) -> None:
    from mipiti_mcp.types import ChatResponse
    mock = _client(monkeypatch, estimate_generation=_ESTIMATE,
                   generate_from_behavioural_model=AsyncMock(side_effect=StreamStopped(_STOP)))
    out = await server.generate_from_behavioural_model("v", "tm-1", _Ctx(),
                                                       confirm_estimate=True)
    assert out["stopped"] is True and "resume_job='job-7'" in out["next"]
    assert "generate_from_behavioural_model" in out["next"]
    mock.generate_from_behavioural_model = AsyncMock(return_value=ChatResponse(content="c"))
    await server.generate_from_behavioural_model("v", "tm-1", _Ctx(), resume_job="job-7")
    assert mock.generate_from_behavioural_model.await_args.kwargs["resume_job"] == "job-7"
    mock.estimate_generation.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("asked,body", [
    ({"feature_description": "A login page", "force_generate": True, "parent_id": "tm-0"},
     {"force_generate": True, "parent_id": "tm-0"}),
    ({"model_id": "tm-1"}, {"model_id": "tm-1", "resume": True}),
])
async def test_the_client_estimates_the_generation_it_would_send(asked, body) -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=_ESTIMATE)

    client = MipitiClient(api_key="k", api_url="http://test")
    client._client = httpx.AsyncClient(base_url="http://test",
                                       transport=httpx.MockTransport(handler))
    assert await client.estimate_generation(**asked) == _ESTIMATE
    assert seen["url"] == "http://test/api/model/stream?estimate_only=true"
    messages = seen["body"].pop("messages")
    assert (asked.get("feature_description") or "tm-1") in messages[0]["content"]
    assert seen["body"] == {"intent": "generate", **body}


@pytest.mark.asyncio
async def test_a_refine_over_the_allowance_is_parked(monkeypatch) -> None:
    parked = {"type": "error", "code": "allowance_exceeded", "message": "parked",
              "escalation_id": "esc-1"}
    _client(monkeypatch, refine_threat_model=AsyncMock(side_effect=StreamStopped(parked)))
    out = await server.refine_threat_model("v", "tm-1", "x", _Ctx(), confirm_estimate=True)
    assert out["parked"] is True and out["escalation_id"] == "esc-1"


@pytest.mark.asyncio
async def test_any_other_error_event_is_still_an_error(monkeypatch) -> None:
    _client(monkeypatch, refine_threat_model=AsyncMock(
        side_effect=StreamStopped({"type": "error", "message": "boom"})))
    with pytest.raises(Exception, match="boom"):
        await server.refine_threat_model("v", "tm-1", "x", _Ctx(), confirm_estimate=True)


@pytest.mark.asyncio
async def test_a_resume_is_sent_with_its_job_and_not_estimated(monkeypatch) -> None:
    from mipiti_mcp.types import ChatResponse
    mock = _client(monkeypatch, refine_threat_model=ChatResponse(content="nothing to do"))
    await server.refine_threat_model("v", "tm-1", "Add CSRF", _Ctx(), resume_job="job-7")
    mock.estimate_refine.assert_not_called()
    assert mock.refine_threat_model.await_args.kwargs["resume_job"] == "job-7"


@pytest.mark.asyncio
async def test_a_held_run_is_estimated_until_confirmed(monkeypatch) -> None:
    mock = _client(monkeypatch, extend_held_run={"estimate_only": True, "credits": 20})
    await server.extend_held_run("v", "job-7")
    assert mock.extend_held_run.await_args.kwargs["estimate_only"] is True
    await server.extend_held_run("v", "job-7", credits=25, confirm_estimate=True)
    assert mock.extend_held_run.await_args.kwargs == {"credits": 25, "estimate_only": False}


def _sse(events: list[tuple[str, dict]]) -> bytes:
    return "".join(f"event: {t}\ndata: {json.dumps(d)}\n\n" for t, d in events).encode()


@pytest.mark.asyncio
async def test_the_client_sends_resume_job_and_keeps_the_stop_whole() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              content=_sse([("error", _STOP)]))

    client = MipitiClient(api_key="k", api_url="http://test")
    client._client = httpx.AsyncClient(base_url="http://test",
                                       transport=httpx.MockTransport(handler))
    with pytest.raises(StreamStopped) as got:
        await client.refine_threat_model("tm-1", "Add CSRF", resume_job="job-7")
    assert seen["body"]["resume_job"] == "job-7" and seen["body"]["intent"] == "refine"
    assert got.value.event["resume"] == {"resume_job": "job-7"}


@pytest.mark.asyncio
async def test_the_client_extends_by_the_held_runs_path() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"estimate_only": True})

    client = MipitiClient(api_key="k", api_url="http://test")
    client._client = httpx.AsyncClient(base_url="http://test",
                                       transport=httpx.MockTransport(handler))
    await client.extend_held_run("job/7", credits=5, estimate_only=True)
    assert seen["url"] == "http://test/api/held-runs/job%2F7/extend?estimate_only=true"
    assert seen["body"] == {"credits": 5}
