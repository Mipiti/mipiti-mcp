"""A write the API answers as a job is polled to its end and read as the
route's own answer; a write the API answers in the request is read as before;
a request that timed out says whether it may still land."""

from __future__ import annotations

import httpx
import pytest
import respx

from mipiti_mcp import client as client_mod
from mipiti_mcp.client import MipitiClient
from mipiti_mcp.server import _api_error

API = "https://test.api.mipiti.io"
ANSWERS = f"{API}/api/models/m1/behavioural-model/answers"
OPERATION = f"{API}/api/operations/j1"
ACCEPTED = {"status_code": 202, "json": {"job_id": "j1"},
            "headers": {"Preference-Applied": "respond-async"}}


@pytest.fixture
def client(mock_env: None, monkeypatch) -> MipitiClient:
    c = MipitiClient()
    monkeypatch.setattr(c, "_run_for_write", _no_run)
    return c


async def _no_run(model_id):
    return ""


@respx.mock
async def test_every_write_asks_to_be_answered_as_a_job(client) -> None:
    route = respx.post(ANSWERS).mock(return_value=httpx.Response(200, json={"ok": True}))
    assert await client.answer_behavioural_questions("m1", [{"question_id": "q"}]) == {"ok": True}
    assert route.calls[0].request.headers["Prefer"] == "respond-async"


@respx.mock
async def test_a_write_answered_as_a_job_is_polled_and_read_as_the_routes_answer(
        client, monkeypatch) -> None:
    monkeypatch.setattr(client_mod.asyncio, "sleep", _instant)
    respx.post(ANSWERS).mock(return_value=httpx.Response(**ACCEPTED))
    respx.get(OPERATION).mock(side_effect=[
        httpx.Response(200, json={"status": "running", "poll_after_seconds": 0}),
        httpx.Response(200, json={"status": "completed", "result": {"model_version": 7}}),
    ])
    assert await client.answer_behavioural_questions(
        "m1", [{"question_id": "q"}]) == {"model_version": 7}


@respx.mock
async def test_a_refusal_answered_by_the_job_keeps_the_routes_status_and_detail(
        client, monkeypatch) -> None:
    monkeypatch.setattr(client_mod.asyncio, "sleep", _instant)
    respx.post(ANSWERS).mock(return_value=httpx.Response(**ACCEPTED))
    respx.get(OPERATION).mock(return_value=httpx.Response(200, json={
        "status": "completed",
        "result": {"refused": True, "http_status": 409, "detail": {"code": "review_stale"}}}))
    with pytest.raises(httpx.HTTPStatusError) as raised:
        await client.answer_behavioural_questions("m1", [{"question_id": "q"}])
    assert raised.value.response.status_code == 409
    assert raised.value.response.json() == {"detail": {"code": "review_stale"}}


@respx.mock
async def test_a_failed_job_raises_its_error(client, monkeypatch) -> None:
    monkeypatch.setattr(client_mod.asyncio, "sleep", _instant)
    respx.post(ANSWERS).mock(return_value=httpx.Response(**ACCEPTED))
    respx.get(OPERATION).mock(return_value=httpx.Response(
        200, json={"status": "failed", "error": "the store refused the write"}))
    with pytest.raises(RuntimeError, match="the store refused the write"):
        await client.answer_behavioural_questions("m1", [{"question_id": "q"}])


@respx.mock
async def test_a_job_outlasting_the_wait_says_it_may_still_land(client, monkeypatch) -> None:
    monkeypatch.setattr(client_mod.asyncio, "sleep", _instant)
    monkeypatch.setattr(client_mod, "JOB_WAIT_SECONDS", -1.0)
    respx.post(ANSWERS).mock(return_value=httpx.Response(**ACCEPTED))
    respx.get(OPERATION).mock(return_value=httpx.Response(200, json={"status": "running"}))
    with pytest.raises(client_mod.JobNotFinished, match="may still land"):
        await client.answer_behavioural_questions("m1", [{"question_id": "q"}])


@respx.mock
async def test_a_202_without_the_applied_preference_is_the_routes_own_answer(client) -> None:
    respx.post(ANSWERS).mock(return_value=httpx.Response(202, json={"job_id": "own"}))
    # No operation route is mocked: a poll would fail the test as unmocked.
    assert await client.answer_behavioural_questions(
        "m1", [{"question_id": "q"}]) == {"job_id": "own"}


@respx.mock
async def test_a_replayed_job_answer_is_known_by_its_body(client, monkeypatch) -> None:
    """A repeated request's kept answer is replayed with no header but its
    content type: the body says it is a job."""
    monkeypatch.setattr(client_mod.asyncio, "sleep", _instant)
    respx.post(ANSWERS).mock(return_value=httpx.Response(
        202, json={"job_id": "j1", "preference_applied": "respond-async"},
        headers={"x-idempotency-replay": "true"}))
    respx.get(OPERATION).mock(return_value=httpx.Response(
        200, json={"status": "completed", "result": {"model_version": 9}}))
    assert await client.answer_behavioural_questions(
        "m1", [{"question_id": "q"}]) == {"model_version": 9}


@respx.mock
async def test_an_installed_waiter_is_the_one_used(client) -> None:
    seen = []

    async def waiter(job_id):
        seen.append(job_id)
        return {"model_version": 3}
    client.job_waiter = waiter
    respx.post(ANSWERS).mock(return_value=httpx.Response(**ACCEPTED))
    assert await client.answer_behavioural_questions(
        "m1", [{"question_id": "q"}]) == {"model_version": 3}
    assert seen == ["j1"]


def test_the_server_installs_its_waiter_once(mock_env: None) -> None:
    from mipiti_mcp.server import _with_job_waiter

    c = MipitiClient()
    assert c.job_waiter is None
    waiter = _with_job_waiter(c).job_waiter
    assert waiter is not None and _with_job_waiter(c).job_waiter is waiter


@respx.mock
async def test_outside_a_tool_call_the_servers_waiter_polls_on_its_own(
        mock_env: None, monkeypatch) -> None:
    from mipiti_mcp.server import _with_job_waiter

    monkeypatch.setattr(client_mod.asyncio, "sleep", _instant)
    c = _with_job_waiter(MipitiClient())
    respx.get(OPERATION).mock(return_value=httpx.Response(
        200, json={"status": "completed", "result": {"ok": 1}}))
    assert await c.job_waiter("j1") == {"ok": 1}


def _timeout(cls, method):
    return cls("timed out", request=httpx.Request(method, f"{ANSWERS}"))


def test_a_write_that_timed_out_says_it_may_still_land() -> None:
    message = str(_api_error(_timeout(httpx.ReadTimeout, "POST")))
    assert "POST /api/models/m1/behavioural-model/answers" in message
    assert "may still land" in message and "Read the model" in message


def test_a_write_that_never_connected_says_nothing_was_written() -> None:
    message = str(_api_error(_timeout(httpx.ConnectTimeout, "POST")))
    assert "Nothing was written" in message


def test_a_read_that_timed_out_says_nothing_was_written() -> None:
    message = str(_api_error(_timeout(httpx.ReadTimeout, "GET")))
    assert "Nothing was written" in message and "may still land" not in message


def test_an_error_with_no_message_names_its_type() -> None:
    assert str(_api_error(RuntimeError())) == "RuntimeError"


async def _instant(_seconds):
    return None
