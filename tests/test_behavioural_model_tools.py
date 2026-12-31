"""The behavioural model tools: each reaches its route with the body the API
takes, refusals that are answers come back as data, a program's refused
judgment surfaces its escalation, and the published text says what an agent
must do with an estimate or a possible threat."""

import asyncio
import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from fastmcp.exceptions import ToolError

from mipiti_mcp import server
from mipiti_mcp.client import MipitiClient
from mipiti_mcp.code_refs import TOKEN
from mipiti_mcp.server import build_instructions

from .repository_keys import set_up

BASE = "https://test.api.mipiti.io/api/models/tm-1/behavioural-model"


def _body(route) -> dict:
    return json.loads(route.calls.last.request.content)


# ------------------------------------------------------------------
# Client: routes and bodies
# ------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_reads_use_get_on_their_routes(mock_env: None) -> None:
    client = MipitiClient()
    for tail, call in (
        ("", client.get_behavioural_model),
        ("/links", client.get_behavioural_links),
        ("/threats", client.get_behavioural_threats),
    ):
        route = respx.get(BASE + tail).mock(
            return_value=httpx.Response(200, json={"status": "ok"}))
        assert await call("tm-1") == {"status": "ok"}
        assert route.called
    delta = respx.get(BASE + "/controls/CTRL-1/delta").mock(
        return_value=httpx.Response(200, json={"status": "absent"}))
    assert (await client.get_control_delta("tm-1", "CTRL-1"))["status"] == "absent"
    assert delta.called


@pytest.mark.asyncio
@respx.mock
async def test_extract_estimate_sends_only_the_flag(mock_env: None) -> None:
    route = respx.post(BASE + "/extract").mock(return_value=httpx.Response(
        200, json={"confirmed": False, "model_version": 4, "set_revision": 2,
                   "estimate": {"credits": 12.0}}))
    out = await MipitiClient().extract_behavioural_model("tm-1")
    assert out["estimate"]["credits"] == 12.0
    assert _body(route) == {"confirm_estimate": False}


@pytest.mark.asyncio
@respx.mock
async def test_extract_confirmation_names_the_reviewed_values(mock_env: None) -> None:
    route = respx.post(BASE + "/extract").mock(return_value=httpx.Response(
        200, json={"confirmed": True, "status": "extracted"}))
    await MipitiClient().extract_behavioural_model(
        "tm-1", confirm_estimate=True, model_version=4, set_revision=2)
    assert _body(route) == {"confirm_estimate": True, "model_version": 4,
                            "set_revision": 2}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "review_stale"),
                                         (409, "has_behavioural_model"),
                                         (402, "insufficient_credits")])
async def test_extract_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(BASE + "/extract").mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().extract_behavioural_model("tm-1", confirm_estimate=True)
    assert out["confirmed"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
@respx.mock
async def test_regenerate_estimate_sends_only_the_flag(mock_env: None) -> None:
    route = respx.post(BASE + "/regenerate").mock(return_value=httpx.Response(
        200, json={"confirmed": False, "model_version": 4, "estimate": {"credits": 12.0}}))
    out = await MipitiClient().regenerate_behavioural_model("tm-1")
    assert out["estimate"]["credits"] == 12.0
    assert _body(route) == {"confirm_estimate": False}


@pytest.mark.asyncio
@respx.mock
async def test_regenerate_confirmation_names_the_estimated_version(mock_env: None) -> None:
    route = respx.post(BASE + "/regenerate").mock(return_value=httpx.Response(
        200, json={"confirmed": True, "queued": True}))
    await MipitiClient().regenerate_behavioural_model(
        "tm-1", confirm_estimate=True, model_version=4)
    assert _body(route) == {"confirm_estimate": True, "model_version": 4}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "review_stale"),
                                         (409, "extraction_running"),
                                         (402, "insufficient_credits")])
async def test_regenerate_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(BASE + "/regenerate").mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().regenerate_behavioural_model("tm-1", confirm_estimate=True)
    assert out["confirmed"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
@respx.mock
async def test_reread_estimates_then_confirms_naming_the_version(mock_env: None) -> None:
    route = respx.post(BASE + "/reread").mock(return_value=httpx.Response(
        200, json={"confirmed": False, "model_version": 7, "estimate": {"credits": 3.0}}))
    out = await MipitiClient().reread_behavioural_description("tm-1")
    assert out["estimate"]["credits"] == 3.0
    assert _body(route) == {"confirm_estimate": False}
    await MipitiClient().reread_behavioural_description(
        "tm-1", confirm_estimate=True, model_version=7)
    assert _body(route) == {"confirm_estimate": True, "model_version": 7}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "nothing_to_reread"),
                                         (409, "parked_work"),
                                         (402, "insufficient_credits")])
async def test_reread_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(BASE + "/reread").mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().reread_behavioural_description("tm-1", confirm_estimate=True)
    assert out["confirmed"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
@respx.mock
async def test_regenerate_other_failures_raise(mock_env: None) -> None:
    respx.post(BASE + "/regenerate").mock(
        return_value=httpx.Response(404, json={"detail": "Not found."}))
    with pytest.raises(httpx.HTTPStatusError):
        await MipitiClient().regenerate_behavioural_model("tm-1")


@pytest.mark.asyncio
@respx.mock
async def test_extract_other_failures_raise(mock_env: None) -> None:
    respx.post(BASE + "/extract").mock(
        return_value=httpx.Response(404, json={"detail": "Threat model not found."}))
    with pytest.raises(httpx.HTTPStatusError):
        await MipitiClient().extract_behavioural_model("tm-1")


@pytest.mark.asyncio
@respx.mock
async def test_writes_use_the_verbs_and_bodies_the_api_takes(mock_env: None) -> None:
    client = MipitiClient()
    ok = httpx.Response(200, json={"changed": True})

    answers = respx.post(BASE + "/answers").mock(return_value=ok)
    await client.answer_behavioural_questions(
        "tm-1", [{"question_id": "q1", "text": "Only the owner."}], extract_now=True)
    assert _body(answers) == {
        "answers": [{"question_id": "q1", "text": "Only the owner."}],
        "extract_now": True}

    element = respx.put(BASE + "/elements").mock(return_value=ok)
    await client.edit_behavioural_element("tm-1", "actions", {"id": "a1"})
    assert _body(element) == {"collection": "actions", "element": {"id": "a1"}}

    remove = respx.post(BASE + "/elements/remove").mock(return_value=ok)
    await client.remove_behavioural_element("tm-1", "state_elements", "copies")
    assert _body(remove) == {"collection": "state_elements", "element_id": "copies"}

    release = respx.post(BASE + "/elements/release").mock(return_value=ok)
    await client.release_behavioural_element("tm-1", "channels", "ch1")
    assert _body(release) == {"collection": "channels", "element_id": "ch1"}

    many = respx.post(BASE + "/elements/release-many").mock(return_value=ok)
    await client.release_behavioural_elements(
        "tm-1", [{"collection": "channels", "element_id": "ch1"},
                 {"collection": "actions", "element_id": "a1"}])
    assert _body(many) == {"elements": [{"collection": "channels", "element_id": "ch1"},
                                        {"collection": "actions", "element_id": "a1"}]}

    confirm = respx.post(BASE + "/confirm").mock(return_value=ok)
    await client.confirm_behavioural_model("tm-1", "abc", note="reviewed")
    assert _body(confirm) == {"ir_hash": "abc", "note": "reviewed"}

    link = respx.put(BASE + "/links/n1").mock(return_value=ok)
    await client.declare_behavioural_link("tm-1", "n1", "A1", component_id="C1")
    assert _body(link) == {"entity_id": "A1", "component_id": "C1"}

    accept = respx.post(BASE + "/links/accept").mock(return_value=ok)
    await client.accept_behavioural_link_proposals("tm-1", "h1")
    assert _body(accept) == {"proposals_hash": "h1"}

    delta = respx.put(BASE + "/controls/CTRL-1/delta").mock(return_value=ok)
    await client.submit_control_delta("tm-1", "CTRL-1", [{"op": "x"}])
    assert _body(delta) == {"edits": [{"op": "x"}], "unexpressed": []}

    declare = respx.post(BASE + "/controls/CTRL-1/delta/declare").mock(return_value=ok)
    await client.declare_control_delta(
        "tm-1", "CTRL-1", nothing_spans=[{"start": 0, "end": 4}],
        declaration_hash="d1", confirm=True)
    assert _body(declare) == {"nothing_spans": [{"start": 0, "end": 4}],
                              "resolutions": [], "placements": [], "confirm": True,
                              "declaration_hash": "d1"}
    await client.declare_control_delta("tm-1", "CTRL-1")
    assert _body(declare) == {"nothing_spans": [], "resolutions": [], "placements": [],
                              "confirm": False}

    reading = respx.post(BASE + "/deltas/second-reading").mock(return_value=ok)
    await client.request_delta_second_reading("tm-1", ["CTRL-1", "CTRL-2"])
    assert _body(reading) == {"control_ids": ["CTRL-1", "CTRL-2"],
                              "confirm_estimate": False}


@pytest.mark.asyncio
@respx.mock
async def test_an_element_write_answers_what_it_did_not_the_whole_model(mock_env: None) -> None:
    """A large model's whole state runs to megabytes, more than a client
    holds beside its work: an edit, a removal and a release each answer the
    element as it now stands, the questions about it and the counts."""
    whole = {"model_id": "tm-1", "model_version": 9, "changed": True, "status": "extracted",
             "ir_hash": "h9", "owner_questions_open": 1,
             "ir": {"channels": [{"id": "ch1", "rank": "declared"}, {"id": "ch2"}],
                    "actions": [{"id": "a" * 20} for _ in range(500)]},
             "questions": [{"question_id": "q1", "element_ref": "ch1", "closure": "held"},
                           {"question_id": "q2", "element_ref": "ch2", "closure": "traced"}]}
    # A server with no job route: the edit is made in one request.
    respx.post(BASE + "/elements/edit-job").mock(
        return_value=httpx.Response(404, json={"detail": "Not Found"}))
    for verb, tail, tool, arg in (
            ("put", "/elements", server.edit_behavioural_element,
             {"element": json.dumps({"id": "ch1"}), "ctx": _ctx()}),
            ("post", "/elements/remove", server.remove_behavioural_element, {"element_id": "ch1"}),
            ("post", "/elements/release", server.release_behavioural_element,
             {"element_id": "ch1"})):
        getattr(respx, verb)(BASE + tail).mock(return_value=httpx.Response(200, json=whole))
        out = await tool(server_version="x", model_id="tm-1", collection="channels", **arg)
        assert "ir" not in out and out["ir_hash"] == "h9" and out["model_version"] == 9
        assert out["element"] == {"id": "ch1", "rank": "declared"}
        assert [q["question_id"] for q in out["questions_about_it"]] == ["q1"]
        assert out["questions_open"] == 2
        assert len(json.dumps(out)) < 2000


@pytest.mark.asyncio
@respx.mock
async def test_a_batch_release_answers_each_element_and_never_the_whole_model(
        mock_env: None) -> None:
    whole = {"model_id": "tm-1", "model_version": 10, "changed": True, "status": "extracted",
             "ir_hash": "h10", "ir": {"actions": [{"id": "a" * 20} for _ in range(500)]},
             "questions": [{"question_id": "q1"}],
             "results": [{"collection": "channels", "element_id": "ch1", "outcome": "released"},
                         {"collection": "channels", "element_id": "ch2",
                          "outcome": "not_declared"}]}
    route = respx.post(BASE + "/elements/release-many").mock(
        return_value=httpx.Response(200, json=whole))
    out = await server.release_behavioural_elements(
        server_version="x", model_id="tm-1",
        elements=json.dumps([{"collection": "channels", "element_id": "ch1"},
                             {"collection": " channels ", "element_id": " ch2 "}]))
    assert _body(route) == {"elements": [{"collection": "channels", "element_id": "ch1"},
                                         {"collection": "channels", "element_id": "ch2"}]}
    assert "ir" not in out and out["model_version"] == 10 and out["questions_open"] == 1
    assert [r["outcome"] for r in out["results"]] == ["released", "not_declared"]
    assert len(json.dumps(out)) < 2000


@pytest.mark.asyncio
@pytest.mark.parametrize("elements", [
    "[]", "{}", "not json", '[{"collection": "actions"}]', '[{"element_id": "a1"}]',
    json.dumps([{"collection": "actions", "element_id": f"a{i}"} for i in range(201)]),
])
async def test_a_batch_release_the_api_would_refuse_is_refused_before_the_call(elements) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.release_behavioural_elements(
                server_version="x", model_id="tm-1", elements=elements)
    client.release_behavioural_elements.assert_not_awaited()


@pytest.mark.asyncio
@respx.mock
async def test_check_estimate_sends_only_the_flag(mock_env: None) -> None:
    route = respx.post(BASE + "/check").mock(return_value=httpx.Response(
        200, json={"confirmed": False, "model_version": 4, "set_revision": 2,
                   "estimate": {"credits": 30.0}}))
    out = await MipitiClient().request_model_check("tm-1")
    assert out["estimate"]["credits"] == 30.0
    assert _body(route) == {"confirm_estimate": False}


@pytest.mark.asyncio
@respx.mock
async def test_check_confirmation_names_the_reviewed_values(mock_env: None) -> None:
    route = respx.post(BASE + "/check").mock(return_value=httpx.Response(
        200, json={"confirmed": True, "job_id": "j1", "status": "queued"}))
    out = await MipitiClient().request_model_check(
        "tm-1", confirm_estimate=True, model_version=4, set_revision=2,
        obligations=["ob1"], scope={"domain": 1})
    assert out["job_id"] == "j1"
    assert _body(route) == {"confirm_estimate": True, "model_version": 4,
                            "set_revision": 2, "obligations": ["ob1"],
                            "scope": {"domain": 1}}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "not_confirmed"),
                                         (409, "review_stale"),
                                         (409, "no_runner_size"),
                                         (503, "not_priced"),
                                         (402, "insufficient_credits")])
async def test_check_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(BASE + "/check").mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().request_model_check("tm-1", confirm_estimate=True)
    assert out["confirmed"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status", [400, 403, 404])
async def test_check_other_failures_raise(mock_env: None, status: int) -> None:
    respx.post(BASE + "/check").mock(
        return_value=httpx.Response(status, json={"detail": {"code": "x"}}))
    with pytest.raises(httpx.HTTPStatusError):
        await MipitiClient().request_model_check("tm-1")


@pytest.mark.asyncio
@respx.mock
async def test_check_status_and_its_controls(mock_env: None) -> None:
    client = MipitiClient()
    read = respx.get(BASE + "/check").mock(return_value=httpx.Response(
        200, json={"model_id": "tm-1", "status": "running", "terminal": False}))
    assert (await client.get_model_check("tm-1"))["status"] == "running"
    assert read.called
    for tail, call, key in (
        ("/check/pause", client.pause_model_check, "paused"),
        ("/check/resume", client.resume_model_check, "resumed"),
        ("/check/discard", client.discard_model_check, "discarded"),
    ):
        respx.post(BASE + tail).mock(return_value=httpx.Response(
            200, json={"model_id": "tm-1", "job_id": "j1", "status": "x"}))
        out = await call("tm-1")
        assert out[key] is True and out["job_id"] == "j1", tail
        respx.post(BASE + tail).mock(return_value=httpx.Response(
            409, json={"detail": {"code": "not_running", "message": "m"}}))
        out = await call("tm-1")
        assert out[key] is False and out["http_status"] == 409, tail
        assert out["code"] == "not_running", tail


STREAM = "https://test.api.mipiti.io/api/model/stream"


def _sse(*events: tuple[str, dict]) -> httpx.Response:
    payload = "".join(f"event: {e}\ndata: {json.dumps(d)}\n\n" for e, d in events)
    return httpx.Response(200, content=payload.encode(),
                          headers={"content-type": "text/event-stream"})


_RESULT = {"type": "result", "markdown": "", "csv": "", "model_id": "tm-1", "version": 2,
           "threat_model": {"id": "tm-1", "title": "T", "version": 2}}


@pytest.mark.asyncio
@respx.mock
async def test_a_new_generation_names_no_model_and_asks_no_resume(mock_env: None) -> None:
    route = respx.post(STREAM).mock(return_value=_sse(("result", _RESULT)))
    await MipitiClient().generate_threat_model("desc")
    body = _body(route)
    assert body["intent"] == "generate"
    assert "model_id" not in body and "resume" not in body


@pytest.mark.asyncio
@respx.mock
async def test_generating_from_the_behavioural_model_asks_a_resume_of_it(
        mock_env: None) -> None:
    route = respx.post(STREAM).mock(return_value=_sse(("result", _RESULT)))
    out = await MipitiClient().generate_from_behavioural_model("tm-1")
    assert out.model_id == "tm-1"
    body = _body(route)
    assert (body["intent"], body["model_id"], body["resume"]) == ("generate", "tm-1", True)
    # The message names the model, as the request's model_id does.
    assert "tm-1" in body["messages"][-1]["content"]


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("code", ["not_awaiting_generation", "generation_in_progress"])
async def test_a_refused_resume_comes_back_as_data(mock_env: None, code: str) -> None:
    respx.post(STREAM).mock(return_value=httpx.Response(
        409, json={"detail": {"code": code, "message": "m", "model_id": "tm-1"}}))
    out = await MipitiClient().generate_from_behavioural_model("tm-1")
    assert out == {"generated": False, "http_status": 409, "code": code,
                   "message": "m", "model_id": "tm-1"}


@pytest.mark.asyncio
@respx.mock
async def test_a_resume_of_a_model_that_is_not_there_raises(mock_env: None) -> None:
    respx.post(STREAM).mock(return_value=httpx.Response(
        404, json={"detail": "Threat model not found."}))
    with pytest.raises(httpx.HTTPStatusError) as err:
        await MipitiClient().generate_from_behavioural_model("tm-1")
    assert err.value.response.status_code == 404


@pytest.mark.asyncio
@respx.mock
async def test_the_reads_send_their_view_wait_and_page(mock_env: None) -> None:
    client = MipitiClient()
    read = respx.get(BASE).mock(return_value=httpx.Response(200, json={"view": "x"}))
    await client.get_behavioural_model("tm-1")
    assert dict(read.calls.last.request.url.params) == {}
    await client.get_behavioural_model("tm-1", view="status", wait_seconds=10)
    assert dict(read.calls.last.request.url.params) == {"view": "status",
                                                        "wait_seconds": "10"}
    await client.get_behavioural_model("tm-1", view="questions", offset=50, limit=20)
    assert dict(read.calls.last.request.url.params) == {"view": "questions",
                                                        "offset": "50", "limit": "20"}
    threats = respx.get(BASE + "/threats").mock(
        return_value=httpx.Response(200, json={"total": 0}))
    await client.get_behavioural_threats("tm-1")
    assert dict(threats.calls.last.request.url.params) == {}
    await client.get_behavioural_threats("tm-1", co_id="CO5", offset=25, limit=10,
                                         standing="possible_threat")
    assert dict(threats.calls.last.request.url.params) == {
        "co_id": "CO5", "standing": "possible_threat", "offset": "25", "limit": "10"}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("entity_type,entity_id", [
    ("asset", "A1"), ("attacker", "T1"), ("component", "CMP1"),
    ("trust_boundary", "TB1"), ("assumption", "AS1")])
async def test_a_removal_starts_its_job(mock_env: None, entity_type: str,
                                        entity_id: str) -> None:
    route = respx.post(
        f"https://test.api.mipiti.io/api/models/tm-1/entities/{entity_type}/"
        f"{entity_id}/remove-job").mock(return_value=httpx.Response(200, json={"job_id": "j"}))
    out = await MipitiClient().start_remove_entity("tm-1", entity_type, entity_id)
    assert out == {"job_id": "j"} and route.called


@pytest.mark.asyncio
@respx.mock
async def test_a_dry_run_is_sent_only_when_asked(mock_env: None) -> None:
    route = respx.post(BASE + "/answers").mock(return_value=httpx.Response(
        200, json={"dry_run": True, "outcome": {"extracts": False}}))
    client = MipitiClient()
    await client.answer_behavioural_questions("tm-1", [{"question_id": "q1", "text": "x"}],
                                              dry_run=True)
    assert _body(route)["dry_run"] is True
    await client.answer_behavioural_questions("tm-1", [{"question_id": "q1", "text": "x"}])
    assert "dry_run" not in _body(route)


@pytest.mark.asyncio
@respx.mock
async def test_a_refused_judgment_raises_with_its_escalation(mock_env: None) -> None:
    respx.post(BASE + "/confirm").mock(return_value=httpx.Response(
        403, json={"detail": {"code": "delegation_required",
                              "escalation_id": "E-1"}}))
    with pytest.raises(httpx.HTTPStatusError) as err:
        await MipitiClient().confirm_behavioural_model("tm-1", "abc")
    assert "E-1" in err.value.response.text


@pytest.mark.asyncio
@respx.mock
async def test_confirm_estimate_sends_only_what_is_set(mock_env: None) -> None:
    route = respx.post(BASE + "/confirm").mock(return_value=httpx.Response(
        200, json={"confirmed": False, "model_version": 7,
                   "estimate": {"regeneration": 3.0, "certifications": 2,
                                "ceiling": 9.0}}))
    out = await MipitiClient().confirm_behavioural_model("tm-1", "abc")
    assert out["estimate"]["ceiling"] == 9.0
    assert _body(route) == {"ir_hash": "abc", "note": ""}


@pytest.mark.asyncio
@respx.mock
async def test_confirm_computing_estimate_is_passed_through(mock_env: None) -> None:
    respx.post(BASE + "/confirm").mock(return_value=httpx.Response(
        200, json={"estimate": {"status": "computing"}, "poll_after_seconds": 5}))
    out = await MipitiClient().confirm_behavioural_model("tm-1", "abc")
    assert out["estimate"]["status"] == "computing"
    assert out["poll_after_seconds"] == 5


@pytest.mark.asyncio
@respx.mock
async def test_confirm_with_estimate_names_the_version(mock_env: None) -> None:
    route = respx.post(BASE + "/confirm").mock(
        return_value=httpx.Response(200, json={"status": "confirmed"}))
    await MipitiClient().confirm_behavioural_model(
        "tm-1", "abc", confirm_estimate=True, model_version=7)
    assert _body(route) == {"ir_hash": "abc", "note": "", "confirm_estimate": True,
                            "model_version": 7}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "review_stale"),
                                         (409, "estimate_computing"),
                                         (409, "extraction_running"),
                                         (402, "insufficient_credits")])
async def test_confirm_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(BASE + "/confirm").mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().confirm_behavioural_model(
        "tm-1", "abc", confirm_estimate=True, model_version=7)
    assert out["confirmed"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
async def test_confirm_tool_forwards_the_estimate_flow() -> None:
    client = _client(confirm_behavioural_model={"confirmed": False})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.confirm_behavioural_model(
            server_version="0", model_id="tm-1", ir_hash=" abc ",
            confirm_estimate=True, model_version=7)
    client.confirm_behavioural_model.assert_awaited_once_with(
        "tm-1", "abc", note="", confirm_estimate=True, model_version=7)


def test_confirm_tool_text_tells_the_flow() -> None:
    import asyncio
    tools = {t.name: " ".join((t.description or "").split())
             for t in asyncio.run(server.mcp.list_tools())}
    for word in ("``confirm_estimate``", "``model_version``", "``estimate_computing``",
                 "``poll_after_seconds``", "spending allowance",
                 "Never retry a 402 or a 403"):
        assert word in tools["confirm_behavioural_model"], word
    assert "``regeneration_owed``" in tools["get_behavioural_model"]


# ------------------------------------------------------------------
# Tools
# ------------------------------------------------------------------


def _client(**methods: object) -> AsyncMock:
    client = AsyncMock()
    for name, value in methods.items():
        setattr(client, name, AsyncMock(return_value=value))
    return client


def _ctx() -> AsyncMock:
    ctx = AsyncMock()
    ctx.report_progress = AsyncMock()
    return ctx


@pytest.mark.asyncio
async def test_extract_tool_forwards_the_pin_and_returns_the_answer() -> None:
    client = _client(extract_behavioural_model={"confirmed": False, "estimate": {}})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.extract_behavioural_model(
            server_version="0", model_id="tm-1", confirm_estimate=True,
            model_version=4, set_revision=2)
    client.extract_behavioural_model.assert_awaited_once_with(
        "tm-1", confirm_estimate=True, model_version=4, set_revision=2)
    assert out["confirmed"] is False


@pytest.mark.asyncio
async def test_regenerate_tool_forwards_the_pin_and_returns_the_answer() -> None:
    client = _client(regenerate_behavioural_model={"confirmed": False, "estimate": {}})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.regenerate_behavioural_model(
            server_version="0", model_id="tm-1", confirm_estimate=True, model_version=4)
    client.regenerate_behavioural_model.assert_awaited_once_with(
        "tm-1", confirm_estimate=True, model_version=4)
    assert out["confirmed"] is False


@pytest.mark.asyncio
async def test_answers_are_parsed_and_forwarded() -> None:
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = json.dumps([{"question_id": "q1", "text": "Only the owner."}])
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=answers)
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", [{"question_id": "q1", "text": "Only the owner."}],
        extract_now=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    {"question_id": "q1", "text": "x", "beyond_structure": "yes"},
    {"question_id": "q1", "text": "x", "beyond_structure": 1},
    {"question_id": "q1", "text": "x", "beyond_structure": True,
     "structured": {"classes": ["a"]}},
    {"question_id": "q1", "text": "x", "beyond_structure": True,
     "disposition": "not_needed"},
    {"question_id": "q1", "text": "x", "beyond_structure": True,
     "disposition": "as_stated"},
    {"question_id": "q1", "text": " ", "beyond_structure": True},
    {"question_id": "q1", "beyond_structure": True},
])
async def test_a_misused_beyond_structure_is_refused_before_the_call(
        answer: dict) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", answers=json.dumps([answer]))
    client.answer_behavioural_questions.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    {"question_id": "q1", "text": "x", "premise": "yes"},
    {"question_id": "q1", "text": "x", "premise": True, "disposition": "unknown"},
])
async def test_a_misused_premise_is_refused_before_the_call(answer: dict) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", answers=json.dumps([answer]))
    client.answer_behavioural_questions.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_premise_is_forwarded() -> None:
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = [{"question_id": "q1", "text": "Retries are capped.", "premise": True}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers))
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False)


def test_the_premise_is_documented() -> None:
    text = " ".join(_descriptions()["answer_behavioural_questions"].split())
    for word in ("``premise: true``", "owner's behalf", "never narrowing"):
        assert word in text, word


@pytest.mark.asyncio
async def test_beyond_structure_is_forwarded_when_valid() -> None:
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = [{"question_id": "q1", "text": "Also on retry.", "beyond_structure": True},
               {"question_id": "q2", "beyond_structure": False, "text": "y"},
               {"question_id": "q3", "structured": {"classes": ["a"]},
                "text": "a note", "beyond_structure": False}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers))
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False)


@pytest.mark.asyncio
@respx.mock
async def test_beyond_structure_reaches_the_route_in_the_body(mock_env: None) -> None:
    route = respx.post(BASE + "/answers").mock(
        return_value=httpx.Response(200, json={"changed": True}))
    answer = {"question_id": "q1", "text": "Also on retry.", "beyond_structure": True}
    await MipitiClient().answer_behavioural_questions("tm-1", [answer])
    assert _body(route)["answers"] == [answer]


@pytest.mark.asyncio
@respx.mock
async def test_a_structured_value_refusal_surfaces_with_its_detail(
        mock_env: None) -> None:
    respx.post(BASE + "/answers").mock(return_value=httpx.Response(
        422, json={"detail": {"code": "structured_value_required",
                              "questions": [{"question_id": "q1",
                                             "forms_offered": ["as_stated"]}]}}))
    with pytest.raises(httpx.HTTPStatusError) as err:
        await MipitiClient().answer_behavioural_questions(
            "tm-1", [{"question_id": "q1", "text": "x"}])
    assert "structured_value_required" in err.value.response.text


def test_answer_tool_text_states_the_structured_rule() -> None:
    tools = _descriptions()
    for word in ("``structured_forms``", "``structured_value_required``",
                 "``forms_offered``", "``beyond_structure: true``", "``replaces``"):
        assert word in tools["answer_behavioural_questions"], word
    assert "``structured_forms``" in tools["get_behavioural_model"]


@pytest.mark.asyncio
@pytest.mark.parametrize("answers,extract_now", [
    ("not json", False),
    ('{"question_id": "q1"}', False),
    ('[{"question_id": "q1"}]', False),
    ('[{"question_id": "", "text": "x"}]', False),
    ('[{"question_id": "q1", "disposition": "fact"}]', False),
    ('[{"question_id": "q1", "disposition": "skip"}]', False),
    ("[]", False),
])
async def test_malformed_answers_are_refused_before_the_call(
        answers: str, extract_now: bool) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", answers=answers,
                extract_now=extract_now)
    client.answer_behavioural_questions.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_disposition_answers_without_text() -> None:
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = [{"question_id": "q1", "disposition": "unknown"},
               {"question_id": "q2", "disposition": "as_stated", "text": "note"}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers))
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False)


@pytest.mark.asyncio
async def test_a_structured_answer_and_a_contradiction_are_forwarded() -> None:
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = [{"question_id": "q1", "structured": {"classes": ["org_admin"]}},
               {"question_id": "q2", "text": "It also resets.",
                "contradicts": {"direction": "code_does_more"}}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers))
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False)


@pytest.mark.asyncio
async def test_a_zone_or_receiver_the_offer_does_not_list_is_forwarded_unchanged() -> None:
    # Which ids are new is the API's to decide from the offer: the tool keeps
    # no list of its own that would refuse them.
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = [{"question_id": "q1", "structured": {"zones": {"feed": "vendor_zone"}}},
               {"question_id": "q2", "structured": {"zone": "partner_net"}},
               {"question_id": "q3", "structured": {"receivers": ["partner_api"]}}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers))
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False)


@pytest.mark.asyncio
async def test_a_contents_answer_and_its_dismissal_are_forwarded_unchanged() -> None:
    client = _client(answer_behavioural_questions={"extracted": False})
    answers = [{"question_id": "q1", "structured": {"elements": [
                    "batch_feed", {"id": "vendor_api_key", "secret": True}]}},
               {"question_id": "q2", "disposition": "not_needed",
                "text": "The provider only receives a redirect."}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers))
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False)


def test_the_contents_form_is_published() -> None:
    tool = _descriptions()["answer_behavioural_questions"]
    assert "A contents id not offered" in tool


@pytest.mark.asyncio
@respx.mock
async def test_an_idle_reextraction_refusal_names_its_code(mock_env: None) -> None:
    respx.post(BASE + "/answers").mock(return_value=httpx.Response(
        409, json={"detail": {"code": "extraction_running",
                              "message": "An extraction is running."}}))
    with patch("mipiti_mcp.server._get_client", return_value=MipitiClient()):
        with pytest.raises(ToolError, match="extraction_running"):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", extract_now=True)


def test_the_published_text_names_the_new_forms_and_the_refusal() -> None:
    text = _descriptions()["answer_behavioural_questions"]
    for term in ("new_zones", "new_actors", "id_in_use", "extraction_running"):
        assert f"``{term}``" in text, term
    assert "dropped_elements" in _descriptions()["get_behavioural_model"]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    {"question_id": "q1", "structured": ["org_admin"]},
    {"question_id": "q1", "text": "x", "contradicts": {"direction": "sideways"}},
    {"question_id": "q1", "text": "x", "contradicts": "code_does_more"},
])
async def test_a_malformed_structured_answer_or_contradiction_is_refused(answer) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", answers=json.dumps([answer]))
    client.answer_behavioural_questions.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_generation_saved_first_returns_the_model_and_its_job() -> None:
    from mipiti_mcp.types import ChatResponse

    extracting = {"model_id": "tm-9", "version": 1, "title": "Keys",
                  "job": {"state": "queued"}, "estimate": {"credits": 40}}
    client = _client(generate_threat_model=ChatResponse.model_validate(
        {"type": "chat_response", "content": "Saved.", "extracting": extracting}))
    ctx = AsyncMock()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.generate_threat_model(
            server_version="0", feature_description="desc", ctx=ctx, confirm_estimate=True)
    assert out["extracting"] is True and out["generated"] is False
    assert (out["model_id"], out["job"]["state"]) == ("tm-9", "queued")


@pytest.mark.asyncio
@respx.mock
async def test_drift_intent_and_record_only_reach_their_routes(mock_env: None) -> None:
    client = MipitiClient()
    intent = respx.post("https://test.api.mipiti.io/api/models/tm-1/findings/f-1/drift-intent"
                        ).mock(return_value=httpx.Response(200, json={"intent": "defect"}))
    await client.decide_drift_intent("tm-1", "f-1", "defect", control_id="C1",
                                     head_commit="abc")
    assert _body(intent) == {"intent": "defect", "control_id": "C1", "head_commit": "abc",
                             "note": ""}
    decide = respx.post("https://test.api.mipiti.io/api/models/tm-1/proposals/p-1/decide"
                        ).mock(return_value=httpx.Response(200, json={"proposal": {}}))
    await client.decide_proposal("tm-1", "p-1", "accept", record_only=True)
    assert _body(decide)["record_only"] is True
    await client.decide_proposal("tm-1", "p-1", "accept")
    assert "record_only" not in _body(decide)


@pytest.mark.asyncio
@pytest.mark.parametrize("intent,control", [("maybe", ""), ("defect", "")])
async def test_a_drift_intent_the_api_would_refuse_is_refused_before_the_call(
        intent: str, control: str) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.decide_drift_intent(server_version="0", model_id="tm-1",
                                             finding_id="f-1", intent=intent,
                                             control_id=control)
    client.decide_drift_intent.assert_not_awaited()


def test_the_answer_tool_names_every_disposition() -> None:
    text = _descriptions()["answer_behavioural_questions"]
    for disposition in server._ANSWER_DISPOSITIONS[1:]:
        assert f"``{disposition}``" in text, disposition


@pytest.mark.asyncio
async def test_extract_now_with_no_answers_is_allowed() -> None:
    client = _client(answer_behavioural_questions={"extracted": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", extract_now=True)
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", [], extract_now=True)


@pytest.mark.asyncio
async def test_element_edit_needs_an_object_with_an_id() -> None:
    client = _client(edit_behavioural_element={"changed": True},
                     start_edit_behavioural_element=None)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="id"):
            await server.edit_behavioural_element(
                server_version="0", model_id="tm-1", collection="actions",
                element='{"name": "x"}', ctx=_ctx())
        with pytest.raises(ToolError, match="object"):
            await server.edit_behavioural_element(
                server_version="0", model_id="tm-1", collection="actions",
                element="[1]", ctx=_ctx())
        await server.edit_behavioural_element(
            server_version="0", model_id="tm-1", collection="actions",
            element='{"id": "a1"}', ctx=_ctx())
    client.edit_behavioural_element.assert_awaited_once_with(
        "tm-1", "actions", {"id": "a1"})


@pytest.mark.asyncio
async def test_an_element_edit_runs_as_a_job_polled_to_its_end() -> None:
    """An edit over a large model can outlast a request: it is started as a
    job and polled, and what the job answers is what the tool answers."""
    whole = {"model_id": "tm-1", "model_version": 9, "changed": True, "ir_hash": "h9",
             "ir": {"actions": [{"id": "a1"}]}, "questions": []}
    client = _client(start_edit_behavioural_element={"job_id": "j1"})
    client.get_operation = AsyncMock(side_effect=[
        {"status": "running"}, {"status": "completed", "result": whole}])
    with patch("mipiti_mcp.server._get_client", return_value=client), \
            patch("mipiti_mcp.server.asyncio.sleep", AsyncMock()):
        out = await server.edit_behavioural_element(
            server_version="0", model_id="tm-1", collection="actions",
            element='{"id": "a1"}', ctx=_ctx(), model_version=8)
    client.start_edit_behavioural_element.assert_awaited_once_with(
        "tm-1", "actions", {"id": "a1"}, model_version=8)
    client.edit_behavioural_element.assert_not_awaited()
    assert out["model_version"] == 9 and out["element"] == {"id": "a1"}


@pytest.mark.asyncio
async def test_a_refused_job_edit_reads_as_the_one_request_refusal() -> None:
    """A changed element comes back as data, as the one-request edit's 409
    does; any other refusal (a program's judgment parked) is raised with its
    status and detail, the escalation named."""
    changed = {"refused": True, "http_status": 409,
               "detail": {"code": "element_changed", "model_version": 10}}
    parked = {"refused": True, "http_status": 403,
              "detail": {"code": "escalated", "escalation_id": "esc-1"}}
    for result, expect in ((changed, None), (parked, "esc-1")):
        client = _client(start_edit_behavioural_element={"job_id": "j1"})
        client.get_operation = AsyncMock(return_value={"status": "completed",
                                                       "result": result})
        with patch("mipiti_mcp.server._get_client", return_value=client):
            if expect is None:
                out = await server.edit_behavioural_element(
                    server_version="0", model_id="tm-1", collection="actions",
                    element='{"id": "a1"}', ctx=_ctx())
                assert out == {"changed": False, "http_status": 409,
                               "code": "element_changed", "model_version": 10}
            else:
                with pytest.raises(ToolError, match="403.*esc-1"):
                    await server.edit_behavioural_element(
                        server_version="0", model_id="tm-1", collection="actions",
                        element='{"id": "a1"}', ctx=_ctx())


@pytest.mark.asyncio
async def test_a_dry_run_is_one_request_and_no_job() -> None:
    client = _client(edit_behavioural_element={"dry_run": True, "changed": True},
                     start_edit_behavioural_element={"job_id": "j1"})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.edit_behavioural_element(
            server_version="0", model_id="tm-1", collection="actions",
            element='{"id": "a1"}', ctx=_ctx(), dry_run=True)
    client.start_edit_behavioural_element.assert_not_awaited()
    assert out["dry_run"] is True


@pytest.mark.asyncio
@respx.mock
async def test_the_client_starts_the_edit_job_and_reads_an_old_server_as_none(
        mock_env: None) -> None:
    client = MipitiClient()
    route = respx.post(BASE + "/elements/edit-job").mock(
        return_value=httpx.Response(200, json={"job_id": "j1"}))
    assert await client.start_edit_behavioural_element(
        "tm-1", "actions", {"id": "a1"}, model_version=3) == {"job_id": "j1"}
    assert _body(route) == {"collection": "actions", "element": {"id": "a1"},
                            "model_version": 3}
    route.mock(return_value=httpx.Response(404, json={"detail": "Not Found"}))
    assert await client.start_edit_behavioural_element("tm-1", "actions", {"id": "a1"}) is None


@pytest.mark.asyncio
async def test_a_removal_names_its_element_and_sends_it_trimmed() -> None:
    client = _client(remove_behavioural_element={"removed": []})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        for kwargs in ({"collection": " ", "element_id": "e1"},
                       {"collection": "actions", "element_id": " "}):
            with pytest.raises(ToolError):
                await server.remove_behavioural_element(
                    server_version="0", model_id="tm-1", **kwargs)
        client.remove_behavioural_element.assert_not_awaited()
        await server.remove_behavioural_element(
            server_version="0", model_id="tm-1", collection=" state_elements ",
            element_id=" copies ")
    client.remove_behavioural_element.assert_awaited_once_with(
        "tm-1", "state_elements", "copies")


def test_the_removal_tool_is_published_with_its_rules() -> None:
    import asyncio
    tools = {t.name: " ".join((t.description or "").split())
             for t in asyncio.run(server.mcp.list_tools())}
    for word in ("``referenced``", "``unknown_element``", "withholds",
                 "``edit_behavioural_element`` withdraws the removal", "a judgment",
                 "``escalation_id``", "never to clear a question"):
        assert word in tools["remove_behavioural_element"], word


@pytest.mark.asyncio
async def test_blank_required_values_are_refused_before_the_call() -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="ir_hash"):
            await server.confirm_behavioural_model(
                server_version="0", model_id="tm-1", ir_hash=" ")
        with pytest.raises(ToolError, match="node_id"):
            await server.declare_behavioural_link(
                server_version="0", model_id="tm-1", node_id="", entity_id="A1")
        with pytest.raises(ToolError, match="proposals_hash"):
            await server.accept_behavioural_link_proposals(
                server_version="0", model_id="tm-1", proposals_hash="")
    client.confirm_behavioural_model.assert_not_awaited()
    client.declare_behavioural_link.assert_not_awaited()
    client.accept_behavioural_link_proposals.assert_not_awaited()


@pytest.mark.asyncio
async def test_submit_tool_parses_edits_and_unexpressed() -> None:
    client = _client(submit_control_delta={"status": "checked", "check_ran": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.submit_control_delta(
            server_version="0", model_id="tm-1", control_id="CTRL-1",
            edits='[{"op": "x"}]', unexpressed='[{"kind": "k", "quote": "q"}]')
        with pytest.raises(ToolError):
            await server.submit_control_delta(
                server_version="0", model_id="tm-1", control_id="CTRL-1",
                edits="nope")
    client.submit_control_delta.assert_awaited_once_with(
        "tm-1", "CTRL-1", [{"op": "x"}], [{"kind": "k", "quote": "q"}])
    assert out["check_ran"] is True


@pytest.mark.asyncio
async def test_declare_tool_previews_and_needs_the_hash_to_confirm() -> None:
    client = _client(declare_control_delta={"declaration_hash": "d1", "declarable": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.declare_control_delta(
            server_version="0", model_id="tm-1", control_id="CTRL-1",
            resolutions='[{"start": 0, "end": 4, "choice": "second"}]')
        with pytest.raises(ToolError, match="declaration_hash"):
            await server.declare_control_delta(
                server_version="0", model_id="tm-1", control_id="CTRL-1", confirm=True)
        with pytest.raises(ToolError, match="nothing_spans"):
            await server.declare_control_delta(
                server_version="0", model_id="tm-1", control_id="CTRL-1",
                nothing_spans="{}")
    client.declare_control_delta.assert_awaited_once_with(
        "tm-1", "CTRL-1", nothing_spans=[],
        resolutions=[{"start": 0, "end": 4, "choice": "second"}], placements=[],
        declaration_hash="", confirm=False)
    assert out["declaration_hash"] == "d1"


@pytest.mark.asyncio
async def test_second_reading_tool_splits_the_ids_and_estimates_by_default() -> None:
    client = _client(request_delta_second_reading={"confirmed": False})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.request_delta_second_reading(
            server_version="0", model_id="tm-1", control_ids=" CTRL-1, ,CTRL-2 ")
        with pytest.raises(ToolError, match="control_ids"):
            await server.request_delta_second_reading(
                server_version="0", model_id="tm-1", control_ids=" , ")
    client.request_delta_second_reading.assert_awaited_once_with(
        "tm-1", ["CTRL-1", "CTRL-2"], confirm_estimate=False)


@pytest.mark.asyncio
async def test_a_refusal_is_a_tool_error_naming_the_escalation() -> None:
    request = httpx.Request("POST", "http://x/confirm")
    refusal = httpx.HTTPStatusError(
        "refused", request=request,
        response=httpx.Response(
            403, json={"detail": {"escalation_id": "E-1"}}, request=request))
    client = AsyncMock()
    client.confirm_behavioural_model = AsyncMock(side_effect=refusal)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="403.*E-1"):
            await server.confirm_behavioural_model(
                server_version="0", model_id="tm-1", ir_hash="abc")


@pytest.mark.asyncio
async def test_the_reads_forward_their_ids() -> None:
    client = _client(get_behavioural_model={"status": "none"},
                     get_behavioural_links={"links": []},
                     get_behavioural_threats={"objectives": []},
                     get_control_delta={"status": "absent"})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.get_behavioural_model(server_version="0", model_id="tm-1",
                                           ctx=AsyncMock())
        await server.get_behavioural_links(server_version="0", model_id="tm-1")
        await server.get_behavioural_threats(server_version="0", model_id="tm-1")
        await server.get_control_delta(
            server_version="0", model_id="tm-1", control_id="CTRL-1")
    client.get_behavioural_model.assert_awaited_once_with("tm-1", view="full")
    client.get_behavioural_links.assert_awaited_once_with("tm-1")
    client.get_behavioural_threats.assert_awaited_once_with(
        "tm-1", co_id="", offset=0, limit=25, standing="")
    client.get_control_delta.assert_awaited_once_with("tm-1", "CTRL-1")


@pytest.mark.asyncio
async def test_the_questions_view_is_read_a_page_at_a_time() -> None:
    client = _client(get_behavioural_model={"view": "questions", "total": 120,
                                            "next_offset": 70})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_behavioural_model(
            server_version="0", model_id="tm-1", ctx=AsyncMock(), view="questions",
            offset=20, limit=50)
    client.get_behavioural_model.assert_awaited_once_with(
        "tm-1", view="questions", offset=20, limit=50)
    assert out["next_offset"] == 70


@pytest.mark.asyncio
async def test_the_regeneration_reading_view_is_read_a_page_at_a_time() -> None:
    """The latest regeneration's independent reading is paged by element, so a
    large reading is read whole however large it is."""
    client = _client(get_behavioural_model={"view": "regeneration_reading", "total": 900,
                                            "next_offset": 400, "quoted_answers": 312,
                                            "standing_answers": 2348})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_behavioural_model(
            server_version="0", model_id="tm-1", ctx=AsyncMock(),
            view="regeneration_reading", offset=200, limit=200)
    client.get_behavioural_model.assert_awaited_once_with(
        "tm-1", view="regeneration_reading", offset=200, limit=200)
    assert out["next_offset"] == 400 and out["quoted_answers"] == 312


@pytest.mark.asyncio
async def test_the_answers_view_is_read_a_page_at_a_time() -> None:
    """The stored answers are paged without the IR, so a large model's answers
    are read whole however large the model is."""
    client = _client(get_behavioural_model={"view": "answers", "total": 300,
                                            "standing_total": 280, "next_offset": 250,
                                            "truncated": False})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_behavioural_model(
            server_version="0", model_id="tm-1", ctx=AsyncMock(), view="answers",
            offset=50, limit=200)
    client.get_behavioural_model.assert_awaited_once_with(
        "tm-1", view="answers", offset=50, limit=200)
    assert out["next_offset"] == 250 and out["standing_total"] == 280


@pytest.mark.asyncio
@respx.mock
async def test_the_answers_view_sends_its_page(mock_env: None) -> None:
    read = respx.get(BASE).mock(return_value=httpx.Response(200, json={"view": "answers"}))
    await MipitiClient().get_behavioural_model("tm-1", view="answers", offset=10, limit=5)
    assert dict(read.calls.last.request.url.params) == {"view": "answers",
                                                        "offset": "10", "limit": "5"}


def test_the_published_text_offers_the_answers_view() -> None:
    text = _descriptions()["get_behavioural_model"]
    assert 'view="answers"' in text and "standing_total" in text


@pytest.mark.asyncio
@pytest.mark.parametrize("kwargs", [
    {"view": "everything"}, {"wait_seconds": 51}, {"wait_seconds": -1},
    {"view": "questions", "limit": 0}, {"view": "questions", "limit": 201},
    {"view": "questions", "offset": -1},
    {"view": "answers", "limit": 0}, {"view": "answers", "limit": 201},
    {"view": "answers", "offset": -1},
])
async def test_a_behavioural_read_outside_the_api_bounds_is_refused(kwargs) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.get_behavioural_model(
                server_version="0", model_id="tm-1", ctx=AsyncMock(), **kwargs)
    client.get_behavioural_model.assert_not_awaited()


def _status(job) -> dict:
    return {"view": "status", "status": "extracting", "extraction": {"job": job}}


def _running(pass_name: str, completed: int, started: bool = True) -> dict:
    return {"state": "running", "progress": {
        "pass": pass_name, "calls_completed": completed, "calls_expected": 5,
        "call_started_at": "2026-10-19T10:00:00+00:00" if started else "",
        "estimated_finish": None}}


@pytest.mark.asyncio
async def test_a_waiting_read_reports_the_job_until_it_moves() -> None:
    reads = [_status(_running("actions", 2)), _status(_running("actions", 2)),
             _status(_running("links", 3)), {"view": "full", "status": "extracting"}]
    client = AsyncMock()
    client.get_behavioural_model = AsyncMock(side_effect=reads)
    ctx = AsyncMock()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_behavioural_model(
            server_version="0", model_id="tm-1", ctx=ctx, wait_seconds=50)
    assert out == {"view": "full", "status": "extracting"}
    calls = client.get_behavioural_model.await_args_list
    assert calls[0].kwargs == {"view": "status"}
    assert calls[1].kwargs == {"view": "status", "wait_seconds": 10}
    assert calls[-1].kwargs == {"view": "full"}
    notes = ctx.report_progress.await_args_list
    assert [n.args for n in notes] == [(1, None), (2, None), (3, None)]
    assert notes[0].kwargs["message"] == "call 3 of 5: actions"
    assert notes[-1].kwargs["message"] == "call 4 of 5: links"


@pytest.mark.asyncio
@pytest.mark.parametrize("job", [None, {"state": "failed", "error": "ask again"}])
async def test_a_waiting_read_with_no_job_running_answers_at_once(job) -> None:
    client = AsyncMock()
    client.get_behavioural_model = AsyncMock(side_effect=[
        _status(job), {"view": "status", "status": "extracted"}])
    ctx = AsyncMock()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_behavioural_model(
            server_version="0", model_id="tm-1", ctx=ctx, view="status", wait_seconds=50)
    assert out["status"] == "extracted"
    assert client.get_behavioural_model.await_count == 2
    ctx.report_progress.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_waiting_read_stops_at_its_bound() -> None:
    job = _status(_running("state", 1, started=False))
    client = AsyncMock()
    client.get_behavioural_model = AsyncMock(return_value=job)
    clock = iter([0, 0, 40, 51])
    with patch("mipiti_mcp.server._get_client", return_value=client), \
            patch("mipiti_mcp.server.time") as fake_time:
        fake_time.monotonic = lambda: next(clock)
        await server.get_behavioural_model(
            server_version="0", model_id="tm-1", ctx=AsyncMock(), wait_seconds=50)
    waits = [c.kwargs.get("wait_seconds") for c in client.get_behavioural_model.await_args_list]
    assert waits == [None, 10, 10, None]


def test_the_job_is_named_in_words() -> None:
    assert server._job_message(None) == "extraction finished"
    assert server._job_message({"state": "queued"}) == "extraction queued"
    assert server._job_message({"state": "running", "progress": {}}) == "extraction running"
    assert server._job_message(_running("actions", 2, started=False)) == \
        "call 2 of 5: actions"
    finishing = _running("links", 3)
    finishing["progress"]["estimated_finish"] = "2026-10-19T10:20:00+00:00"
    assert server._job_message(finishing) == \
        "call 4 of 5: links, estimated finish 2026-10-19T10:20:00+00:00"
    assert server._job_message({"state": "failed", "error": "ask again"}) == \
        "extraction failed: ask again"


@pytest.mark.asyncio
async def test_the_threats_page_is_forwarded_and_bounded() -> None:
    client = _client(get_behavioural_threats={"total": 300, "next_offset": 50,
                                              "truncated": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.get_behavioural_threats(
            server_version="0", model_id="tm-1", co_id=" CO5 ", offset=25, limit=25,
            standing="possible_threat")
        for bad in ({"limit": 0}, {"limit": 201}, {"offset": -1}, {"co_id": "x" * 129},
                    {"standing": "x" * 65}):
            with pytest.raises(ToolError):
                await server.get_behavioural_threats(
                    server_version="0", model_id="tm-1", **bad)
    client.get_behavioural_threats.assert_awaited_once_with(
        "tm-1", co_id="CO5", offset=25, limit=25, standing="possible_threat")
    assert (out["total"], out["next_offset"], out["truncated"]) == (300, 50, True)


@pytest.mark.asyncio
async def test_a_dry_run_is_forwarded() -> None:
    client = _client(answer_behavioural_questions={"dry_run": True, "outcome": {}})
    answers = [{"question_id": "q1", "structured": {"actions": ["a1"]}}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers),
            dry_run=True)
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False, dry_run=True)
    assert out["dry_run"] is True


@pytest.mark.asyncio
async def test_collecting_and_replacing_are_forwarded() -> None:
    client = _client(answer_behavioural_questions={"queued": False})
    answers = [{"question_id": "q1", "text": "Only admins set secrets.",
                "replaces": ["cl-1", "cl-2"]}]
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.answer_behavioural_questions(
            server_version="0", model_id="tm-1", answers=json.dumps(answers),
            collect_only=True)
        for bad in ([{"question_id": "q1", "text": "t", "replaces": "cl-1"}],
                    [{"question_id": "q1", "text": "t", "replaces": [1]}]):
            with pytest.raises(ToolError):
                await server.answer_behavioural_questions(
                    server_version="0", model_id="tm-1", answers=json.dumps(bad))
        with pytest.raises(ToolError):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", answers=json.dumps(answers),
                collect_only=True, extract_now=True)
    client.answer_behavioural_questions.assert_awaited_once_with(
        "tm-1", answers, extract_now=False, collect_only=True)


@pytest.mark.asyncio
async def test_generating_from_the_behavioural_model_returns_the_generation() -> None:
    from mipiti_mcp.types import GenerateResult

    result = GenerateResult.model_validate({**_RESULT, "controls_status": "proposed"})
    client = _client(generate_from_behavioural_model=result)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.generate_from_behavioural_model(
            server_version="0", model_id=" tm-1 ", ctx=AsyncMock(), confirm_estimate=True)
    assert client.generate_from_behavioural_model.await_args.args == ("tm-1",)
    assert (out["model_id"], out["version"], out["controls_status"]) == \
        ("tm-1", 2, "proposed")


@pytest.mark.asyncio
async def test_a_refused_generation_from_the_behavioural_model_is_data() -> None:
    refusal = {"generated": False, "http_status": 409, "code": "not_awaiting_generation",
               "message": "m"}
    client = _client(generate_from_behavioural_model=refusal)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.generate_from_behavioural_model(
            server_version="0", model_id="tm-1", ctx=AsyncMock(), confirm_estimate=True)
        with pytest.raises(ToolError, match="model_id"):
            await server.generate_from_behavioural_model(
                server_version="0", model_id=" ", ctx=AsyncMock())
    assert out == refusal


@pytest.mark.asyncio
@respx.mock
async def test_marking_a_stored_fact_a_premise_answers_what_it_did(mock_env: None) -> None:
    whole = {"model_id": "tm-1", "model_version": 12,
             "ir": {"actions": [{"id": "a" * 20} for _ in range(500)]}}
    preview = {"model_id": "tm-1", "dry_run": True, "changed": True,
               "follow_on": {"entity_checks_at_most": 6, "credits_at_most": 46.8}}
    asked = respx.post(BASE + "/premise/preview").mock(
        return_value=httpx.Response(200, json=preview))
    route = respx.post(BASE + "/premise").mock(return_value=httpx.Response(200, json=whole))
    assert await server.mark_behavioural_premise(
        server_version="x", model_id="tm-1", answer_id="cl-1", dry_run=True) == preview
    assert _body(asked) == {"clarification_id": "cl-1", "premise": True}
    assert not route.called
    out = await server.mark_behavioural_premise(
        server_version="x", model_id="tm-1", answer_id=" cl-1 ")
    assert _body(route) == {"clarification_id": "cl-1", "premise": True}
    assert out == {"model_id": "tm-1", "model_version": 12, "answer_id": "cl-1",
                   "premise": True, "changed": True}
    route.mock(return_value=httpx.Response(200, json={**whole, "changed": False}))
    out = await server.mark_behavioural_premise(
        server_version="x", model_id="tm-1", answer_id="cl-1", premise=False)
    assert _body(route) == {"clarification_id": "cl-1", "premise": False}
    assert out["changed"] is False and out["premise"] is False


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_server_with_no_preview_marks_nothing(mock_env: None, dry_run: bool) -> None:
    respx.post(BASE + "/premise/preview").mock(
        return_value=httpx.Response(404, json={"detail": "Not Found"}))
    mark = respx.post(BASE + "/premise").mock(return_value=httpx.Response(200, json={}))
    with pytest.raises(ToolError, match="404"):
        await server.mark_behavioural_premise(
            server_version="x", model_id="tm-1", answer_id="cl-1", dry_run=dry_run)
    assert not mark.called


@pytest.mark.asyncio
@respx.mock
async def test_a_mark_the_model_refuses_names_the_parts_to_edit(mock_env: None) -> None:
    respx.post(BASE + "/premise/preview").mock(return_value=httpx.Response(422, json={"detail": {
        "code": "premise_narrows", "message": "cl-1 restricts the model (store readers)",
        "parts": [{"collection": "state_elements", "element": "store", "key": "readers"}]}}))
    with pytest.raises(ToolError, match="premise_narrows"):
        await server.mark_behavioural_premise(
            server_version="x", model_id="tm-1", answer_id="cl-1")


@pytest.mark.asyncio
async def test_a_structured_premise_is_refused_before_the_call() -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="never a premise"):
            await server.answer_behavioural_questions(
                server_version="0", model_id="tm-1", answers=json.dumps([
                    {"question_id": "q1", "structured": {"zone": "z"}, "premise": True}]))
        with pytest.raises(ToolError, match="answer_id"):
            await server.mark_behavioural_premise(
                server_version="0", model_id="tm-1", answer_id=" ")
    client.answer_behavioural_questions.assert_not_awaited()
    client.mark_behavioural_premise.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_entity_job_reports_progress_while_it_waits() -> None:
    client = AsyncMock()
    client.start_add_attacker = AsyncMock(return_value={"job_id": "j1"})
    client.get_operation = AsyncMock(side_effect=[
        {"status": "running", "poll_after_seconds": 0},
        {"status": "running", "poll_after_seconds": 0},
        {"status": "completed", "result": {"model": {"id": "tm-1"}}}])
    ctx = AsyncMock()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.add_attacker(
            server_version="0", model_id="tm-1", capability="From the network, the "
            "attacker can read requests.", ctx=ctx)
    assert out == {"model": {"id": "tm-1"}, "entities": {}}
    notes = ctx.report_progress.await_args_list
    assert [n.args for n in notes] == [(1, None), (2, None)]
    assert notes[0].kwargs["message"] == "job j1: running"


@pytest.mark.asyncio
async def test_check_tool_parses_obligations_and_scope() -> None:
    client = _client(request_model_check={"confirmed": True, "job_id": "j1"})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.request_model_check(
            server_version="0", model_id="tm-1", confirm_estimate=True,
            model_version=4, set_revision=2, obligations=" ob1, ,ob2 ",
            scope='{"domain": 1}')
    client.request_model_check.assert_awaited_once_with(
        "tm-1", confirm_estimate=True, model_version=4, set_revision=2,
        obligations=["ob1", "ob2"], scope={"domain": 1})
    assert out["job_id"] == "j1"


@pytest.mark.asyncio
async def test_check_tool_estimates_by_default() -> None:
    client = _client(request_model_check={"confirmed": False})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.request_model_check(server_version="0", model_id="tm-1")
    client.request_model_check.assert_awaited_once_with(
        "tm-1", confirm_estimate=False, model_version=None, set_revision=None,
        obligations=[], scope=None)


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["nope", "[1]"])
async def test_a_malformed_scope_is_refused_before_the_call(scope: str) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="scope"):
            await server.request_model_check(
                server_version="0", model_id="tm-1", scope=scope)
    client.request_model_check.assert_not_awaited()


@pytest.mark.asyncio
async def test_manage_model_check_dispatches_each_action() -> None:
    client = _client(pause_model_check={"paused": True},
                     resume_model_check={"resumed": True},
                     discard_model_check={"discarded": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        for action, key in (("pause", "paused"), ("resume", "resumed"),
                            ("discard", "discarded")):
            out = await server.manage_model_check(
                server_version="0", model_id="tm-1", action=action)
            assert out[key] is True, action
        with pytest.raises(ToolError, match="action"):
            await server.manage_model_check(
                server_version="0", model_id="tm-1", action="restart")
        await server.get_model_check(server_version="0", model_id="tm-1")
    for name in ("pause_model_check", "resume_model_check", "discard_model_check",
                 "get_model_check"):
        getattr(client, name).assert_awaited_once_with("tm-1")


@pytest.mark.asyncio
async def test_a_generation_stopped_on_questions_returns_them() -> None:
    from mipiti_mcp.types import ChatResponse

    questions = [{"question_id": "q1", "text": "Who may delete a record?"}]
    stopped = ChatResponse.model_validate({
        "type": "chat_response", "content": "answer these",
        "needs_answers": {"model_id": "tm-9", "version": 1, "questions": questions}})
    client = _client(generate_threat_model=stopped)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.generate_threat_model(
            server_version="0", feature_description="desc", ctx=AsyncMock(),
            confirm_estimate=True)
    next_step = out.pop("next")
    assert out == {"generated": False, "needs_answers": True, "model_id": "tm-9",
                   "version": 1, "questions": questions, "message": "answer these"}
    assert "generate_from_behavioural_model(model_id='tm-9')" in next_step
    assert "answer_behavioural_questions" in next_step


@pytest.mark.asyncio
async def test_a_model_saved_extracting_names_the_tool_that_generates_it() -> None:
    from mipiti_mcp.types import ChatResponse

    saved = ChatResponse.model_validate({
        "type": "chat_response", "content": "Saved.",
        "extracting": {"model_id": "tm-9", "version": 1, "job": {"state": "queued"}}})
    client = _client(generate_threat_model=saved)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.generate_threat_model(
            server_version="0", feature_description="desc", ctx=AsyncMock(),
            confirm_estimate=True)
    assert "view='status', wait_seconds=50" in out["next"]
    assert "generate_from_behavioural_model(model_id='tm-9')" in out["next"]


@pytest.mark.asyncio
async def test_a_model_id_with_a_description_is_refused_before_the_call() -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="resume_takes_no_description"):
            await server.generate_threat_model(
                server_version="0", feature_description="desc", ctx=AsyncMock(),
                model_id="tm-9")
        with pytest.raises(ToolError, match="feature_description"):
            await server.generate_threat_model(
                server_version="0", feature_description=" ", ctx=AsyncMock())
    client.generate_threat_model.assert_not_awaited()
    client.generate_from_behavioural_model.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_model_id_alone_generates_from_the_behavioural_model() -> None:
    from mipiti_mcp.types import ChatResponse

    prose = ChatResponse.model_validate({"type": "chat_response", "content": "c"})
    client = _client(generate_from_behavioural_model=prose, generate_threat_model=prose)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await server.generate_threat_model(
            server_version="0", feature_description="", ctx=AsyncMock(),
            model_id=" tm-9 ", confirm_estimate=True)
        await server.generate_threat_model(
            server_version="0", feature_description="desc", ctx=AsyncMock(),
            confirm_estimate=True)
    assert client.generate_from_behavioural_model.await_args.args == ("tm-9",)
    assert "model_id" not in client.generate_threat_model.await_args.kwargs
    assert out == {"generated": False, "message": "c"}


PROPOSAL = BASE + "/proposals/P-1/accept"


@pytest.mark.asyncio
@respx.mock
async def test_accepting_a_proposal_sends_the_version_and_removals(mock_env: None) -> None:
    route = respx.post(PROPOSAL).mock(return_value=httpx.Response(
        200, json={"model_id": "tm-1", "model_version": 8, "accepted": True,
                   "parts_landed": ["a1"]}))
    out = await MipitiClient().accept_behavioural_proposal(
        "tm-1", "P-1", 7, accept_removals=["copies"], note="ok")
    assert out["accepted"] is True and out["parts_landed"] == ["a1"]
    assert _body(route) == {"model_version": 7, "accept_removals": ["copies"],
                            "note": "ok"}


@pytest.mark.asyncio
@respx.mock
async def test_accepting_sends_an_empty_removal_list_by_default(mock_env: None) -> None:
    route = respx.post(PROPOSAL).mock(
        return_value=httpx.Response(200, json={"accepted": True}))
    await MipitiClient().accept_behavioural_proposal("tm-1", "P-1", 7)
    assert _body(route) == {"model_version": 7, "accept_removals": []}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "review_stale"),
                                         (409, "removal_not_accepted"),
                                         (404, "proposal_not_found")])
async def test_proposal_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(PROPOSAL).mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().accept_behavioural_proposal("tm-1", "P-1", 7)
    assert out["accepted"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
@respx.mock
async def test_a_refused_proposal_acceptance_raises_with_its_escalation(
        mock_env: None) -> None:
    respx.post(PROPOSAL).mock(return_value=httpx.Response(
        403, json={"detail": {"code": "delegation_required", "escalation_id": "E-2"}}))
    with pytest.raises(httpx.HTTPStatusError) as err:
        await MipitiClient().accept_behavioural_proposal("tm-1", "P-1", 7)
    assert "E-2" in err.value.response.text


@pytest.mark.asyncio
async def test_the_proposal_tool_parses_removals_and_forwards() -> None:
    client = _client(accept_behavioural_proposal={"accepted": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.accept_behavioural_proposal(
            server_version="0", model_id="tm-1", proposal_id=" P-1 ",
            model_version=7, accept_removals='[" copies "]')
    client.accept_behavioural_proposal.assert_awaited_once_with(
        "tm-1", "P-1", 7, accept_removals=["copies"], note="")


@pytest.mark.asyncio
@pytest.mark.parametrize("proposal_id,removals", [
    (" ", "[]"), ("P-1", "not json"), ("P-1", '{"a": 1}'), ("P-1", "[1]"),
    ("P-1", '[""]')])
async def test_the_proposal_tool_refuses_bad_input_before_the_call(
        proposal_id: str, removals: str) -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError):
            await server.accept_behavioural_proposal(
                server_version="0", model_id="tm-1", proposal_id=proposal_id,
                model_version=7, accept_removals=removals)
    client.accept_behavioural_proposal.assert_not_awaited()


DECLINE = BASE + "/proposals/P-1/decline"


@pytest.mark.asyncio
@respx.mock
async def test_declining_a_proposal_sends_the_version_and_note(mock_env: None) -> None:
    route = respx.post(DECLINE).mock(return_value=httpx.Response(
        200, json={"model_id": "tm-1", "model_version": 7, "declined": True,
                   "proposal_id": "P-1"}))
    out = await MipitiClient().decline_behavioural_proposal("tm-1", "P-1", 7, note="no")
    assert out["declined"] is True
    assert _body(route) == {"model_version": 7, "note": "no"}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "review_stale"), (404, "proposal_not_found")])
async def test_decline_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(DECLINE).mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().decline_behavioural_proposal("tm-1", "P-1", 7)
    assert out["declined"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
@respx.mock
async def test_a_refused_decline_raises_with_its_escalation(mock_env: None) -> None:
    respx.post(DECLINE).mock(return_value=httpx.Response(
        403, json={"detail": {"code": "delegation_required", "escalation_id": "E-3"}}))
    with pytest.raises(httpx.HTTPStatusError) as err:
        await MipitiClient().decline_behavioural_proposal("tm-1", "P-1", 7)
    assert "E-3" in err.value.response.text


@pytest.mark.asyncio
async def test_the_decline_tool_forwards_and_refuses_an_empty_id() -> None:
    client = _client(decline_behavioural_proposal={"declined": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.decline_behavioural_proposal(
            server_version="0", model_id="tm-1", proposal_id=" P-1 ", model_version=7,
            note="wrong")
        with pytest.raises(ToolError):
            await server.decline_behavioural_proposal(
                server_version="0", model_id="tm-1", proposal_id=" ", model_version=7)
    client.decline_behavioural_proposal.assert_awaited_once_with(
        "tm-1", "P-1", 7, note="wrong")


DUPLICATES = BASE + "/duplicates"


@pytest.mark.asyncio
@respx.mock
async def test_reading_the_duplicates(mock_env: None) -> None:
    respx.get(DUPLICATES).mock(return_value=httpx.Response(
        200, json={"model_id": "tm-1", "model_version": 7, "duplicates": [
            {"kept": "a", "duplicate": "b", "kind": "exact", "model_version": 7}]}))
    out = await MipitiClient().get_behavioural_duplicates("tm-1")
    assert out["duplicates"][0]["kind"] == "exact"


@pytest.mark.asyncio
@respx.mock
async def test_deciding_a_duplicate_sends_the_pair_the_decision_and_the_version(
        mock_env: None) -> None:
    route = respx.post(DUPLICATES + "/decide").mock(return_value=httpx.Response(
        200, json={"model_id": "tm-1", "model_version": 8, "merged": True, "kept": "a",
                   "duplicate": "b", "repointed": ["cl-1"]}))
    out = await MipitiClient().decide_behavioural_duplicate("tm-1", "a", "b", True, 7,
                                                             note="same")
    assert out["merged"] is True
    assert _body(route) == {"model_version": 7, "kept": "a", "duplicate": "b", "same": True,
                            "note": "same"}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("status,code", [(409, "review_stale"), (409, "referenced"),
                                         (404, "duplicate_not_offered")])
async def test_duplicate_refusals_come_back_as_data(
        mock_env: None, status: int, code: str) -> None:
    respx.post(DUPLICATES + "/decide").mock(return_value=httpx.Response(
        status, json={"detail": {"code": code, "message": "m"}}))
    out = await MipitiClient().decide_behavioural_duplicate("tm-1", "a", "b", False, 7)
    assert out["decided"] is False and out["http_status"] == status
    assert out["code"] == code


@pytest.mark.asyncio
async def test_the_duplicate_tools_forward_and_refuse_an_empty_pair() -> None:
    client = _client(get_behavioural_duplicates={"duplicates": []},
                     decide_behavioural_duplicate={"distinct": True})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.get_behavioural_duplicates(server_version="0", model_id="tm-1")
        await server.decide_behavioural_duplicate(
            server_version="0", model_id="tm-1", kept=" a ", duplicate="b", same=False,
            model_version=7, note="apart")
        with pytest.raises(ToolError):
            await server.decide_behavioural_duplicate(
                server_version="0", model_id="tm-1", kept=" ", duplicate="b", same=True,
                model_version=7)
    client.get_behavioural_duplicates.assert_awaited_once_with("tm-1")
    client.decide_behavioural_duplicate.assert_awaited_once_with(
        "tm-1", "a", "b", False, 7, note="apart")


def test_the_duplicate_tool_text_tells_the_flow() -> None:
    text = " ".join(_descriptions()["decide_behavioural_duplicate"].split())
    for word in ("``same: true``", "person's decision", "``escalation_id``", "do not retry",
                 "``review_stale``", "``referenced``", "``duplicate_not_offered``"):
        assert word in text, word


def test_the_proposal_tool_text_tells_the_flow() -> None:
    text = " ".join(_descriptions()["accept_behavioural_proposal"].split())
    for word in ("part changes", "never whole elements", "``accept_removals``",
                 "``removal_not_accepted``", "``review_stale``",
                 "accept the fresh proposal", "``escalation_id``", "Do not retry"):
        assert word in text, word


CHECKS = "https://test.api.mipiti.io/api/models/tm-1/inventory/judgements/request"


@pytest.mark.asyncio
@respx.mock
async def test_inventory_checks_estimate_first_then_confirm(mock_env: None) -> None:
    route = respx.post(CHECKS).mock(return_value=httpx.Response(
        200, json={"estimate": {"credits": 4.0, "platform_credits": 1.0,
                                "by_kind": {"entity_duplicates": 2, "entity_tags": 3}},
                   "confirmed": False, "queued": {}, "platform": {}}))
    out = await MipitiClient().request_inventory_checks("tm-1")
    assert out["estimate"]["by_kind"]["entity_tags"] == 3 and out["confirmed"] is False
    assert _body(route) == {"confirm_estimate": False}
    route = respx.post(CHECKS).mock(return_value=httpx.Response(
        200, json={"confirmed": True, "queued": {"entity_tags": 3}, "platform": {}}))
    out = await MipitiClient().request_inventory_checks("tm-1", confirm_estimate=True)
    assert out["confirmed"] is True
    assert _body(route) == {"confirm_estimate": True}


@pytest.mark.asyncio
@respx.mock
async def test_inventory_checks_402_is_data_and_403_raises(mock_env: None) -> None:
    respx.post(CHECKS).mock(return_value=httpx.Response(
        402, json={"detail": {"code": "insufficient_credits", "message": "m"}}))
    out = await MipitiClient().request_inventory_checks("tm-1", confirm_estimate=True)
    assert out["confirmed"] is False and out["http_status"] == 402
    assert out["code"] == "insufficient_credits"
    respx.post(CHECKS).mock(return_value=httpx.Response(
        403, json={"detail": {"code": "allowance_exceeded", "escalation_id": "E-3"}}))
    with pytest.raises(httpx.HTTPStatusError) as err:
        await MipitiClient().request_inventory_checks("tm-1", confirm_estimate=True)
    assert "E-3" in err.value.response.text


def test_inventory_checks_text_tells_the_flow() -> None:
    text = " ".join(_descriptions()["request_inventory_checks"].split())
    for word in ("``confirm_estimate``", "RELAY THE ESTIMATE TO THE PERSON",
                 "spending allowance", "``escalation_id``", "do not retry"):
        assert word in text, word


# ------------------------------------------------------------------
# Published text
# ------------------------------------------------------------------

_TOOLS = (
    "get_behavioural_model", "extract_behavioural_model", "regenerate_behavioural_model",
    "generate_from_behavioural_model",
    "answer_behavioural_questions", "edit_behavioural_element",
    "confirm_behavioural_model", "get_behavioural_links",
    "accept_behavioural_proposal",
    "declare_behavioural_link", "accept_behavioural_link_proposals",
    "get_control_delta", "submit_control_delta", "request_delta_second_reading",
    "declare_control_delta", "get_behavioural_threats",
    "request_model_check", "get_model_check", "manage_model_check",
    "get_behavioural_attackers", "answer_attacker_credentials",
    "add_proposed_attacker", "dismiss_proposed_attacker",
    "split_grouped_attacker", "keep_attacker_whole",
    "get_inventory_judgements", "request_inventory_checks",
    "decide_inventory_pair", "declare_inventory_tags",
)


def _descriptions() -> dict[str, str]:
    tools = asyncio.run(server.mcp.list_tools())
    return {t.name: t.description or "" for t in tools}


def test_every_tool_is_registered_with_the_version_pin() -> None:
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    for name in _TOOLS:
        assert name in tools, name
        assert "server_version" in tools[name].parameters["properties"], name


def test_published_text_has_no_em_dash_and_no_internal_state() -> None:
    text = "\n".join(_descriptions()[n] for n in _TOOLS)
    assert chr(0x2014) not in text
    for banned in ("dark", "feature flag", "enabled"):
        assert banned not in text.lower(), banned


def test_the_extraction_is_estimated_and_relayed_first() -> None:
    text = _descriptions()["extract_behavioural_model"]
    assert "confirm_estimate" in text and "RELAYED TO THE PERSON" in text
    assert "Never confirm on your own" in text


def test_the_regeneration_is_estimated_and_relayed_first_and_asked_for_in_batches() -> None:
    text = _descriptions()["regenerate_behavioural_model"]
    assert "confirm_estimate" in text and "RELAYED TO THE PERSON" in text
    assert "Never confirm on your own" in text
    # Once for the amendments together; small wording fixes wait.
    assert "regeneration_owed" in text and "together" in text and "Small wording" in text


def test_the_check_is_estimated_and_relayed_first() -> None:
    text = _descriptions()["request_model_check"]
    assert "confirm_estimate" in text and "RELAYED TO THE PERSON" in text
    assert "Never confirm on your own" in text


def test_a_stopped_generation_says_how_it_resumes() -> None:
    text = _descriptions()["generate_threat_model"]
    assert "needs_answers" in text and "RELAY THE QUESTIONS TO THE PERSON" in text
    assert "generation_ready" in text
    assert "``generate_from_behavioural_model``" in text
    assert "Deprecated" in text and "``resume_takes_no_description``" in text


def test_the_resume_tool_says_what_it_takes_and_how_it_is_refused() -> None:
    text = _descriptions()["generate_from_behavioural_model"]
    assert "takes no description" in text
    for code in ("not_awaiting_generation", "generation_in_progress"):
        assert f"``{code}``" in text, code


def test_the_new_reads_publish_their_bounds() -> None:
    model = _descriptions()["get_behavioural_model"]
    for term in ('``view="status"``', "``wait_seconds`` (0 to 50)", "``waiting_on``",
                 "``poll_after_seconds``", "at most 200"):
        assert term in model, term
    threats = _descriptions()["get_behavioural_threats"]
    for term in ("``total``", "``next_offset``", "``truncated``", "default 25"):
        assert term in threats, term
    assert "``dry_run=True`` records nothing" in _descriptions()[
        "answer_behavioural_questions"]


def test_judgments_name_the_refusal_and_the_no_retry_rule() -> None:
    for name in ("answer_behavioural_questions", "edit_behavioural_element",
                 "confirm_behavioural_model", "declare_behavioural_link",
                 "accept_behavioural_link_proposals", "answer_attacker_credentials",
                 "add_proposed_attacker", "dismiss_proposed_attacker",
                 "split_grouped_attacker", "keep_attacker_whole",
                 "decide_inventory_pair", "declare_inventory_tags"):
        text = _descriptions()[name]
        assert "403" in text and "escalation_id" in text, name
        assert "Do not retry" in text, name


def test_a_programs_delta_is_never_a_persons_declaration() -> None:
    assert "never replaces a delta a person declared" in _descriptions()[
        "submit_control_delta"]
    text = " ".join(_descriptions()["declare_control_delta"].split())
    assert "403" in text and "escalation_id" in text and "Do not retry" in text
    assert "whatever the workspace delegates" in text


def test_the_second_reading_is_estimated_and_relayed_first() -> None:
    text = _descriptions()["request_delta_second_reading"]
    assert "confirm_estimate" in text and "RELAYED TO THE PERSON" in text
    assert "Never confirm on your own" in text


def test_threats_are_relayed_with_their_default_questions() -> None:
    assert "default questions" in _descriptions()["get_behavioural_threats"]


def test_review_queue_names_the_new_item_types() -> None:
    text = _descriptions()["get_review_queue"]
    for item in ("behavioural_question", "behavioural_link",
                 "not_applicable_refuted", "behavioural_attacker",
                 "inventory_judgement"):
        assert item in text, item


def test_a_cross_check_finding_is_relayed_and_dismissed_by_a_person() -> None:
    """A declared control's cross-check findings are relayed to the person,
    and no tool dismisses one: dismissing is a person's act."""
    delta = " ".join(_descriptions()["get_control_delta"].split())
    assert "RELAY OPEN FINDINGS TO THE PERSON" in delta
    assert "never a program's" in delta
    # The one dismissing tool dismisses a proposed attacker, a judgment a
    # program takes under delegation; none dismisses a cross-check finding.
    assert sorted(n for n in _descriptions() if "dismiss" in n) == [
        "dismiss_proposed_attacker"]
    sufficiency = " ".join(_descriptions()["get_sufficiency"].split())
    assert "``commitments``" in sufficiency and "declaration" in sufficiency


# ------------------------------------------------------------------
# The attacker closure
# ------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_the_attacker_closure_reaches_its_routes(mock_env: None) -> None:
    client = MipitiClient()
    ok = httpx.Response(200, json={"applies": True})
    read = respx.get(BASE + "/attackers").mock(return_value=ok)
    assert (await client.get_behavioural_attackers("tm-1"))["applies"] is True
    assert read.called
    creds = respx.put(BASE + "/attackers/T3/credentials").mock(return_value=ok)
    await client.answer_attacker_credentials("tm-1", "T3", ["tenant_user"])
    assert _body(creds) == {"credential_classes": ["tenant_user"]}
    await client.answer_attacker_credentials("tm-1", "T3", [])
    assert _body(creds) == {"credential_classes": []}
    await client.answer_attacker_credentials("tm-1", "T3", ["db_reader"], zones=["db"])
    assert _body(creds) == {"credential_classes": ["db_reader"], "zones": ["db"]}
    await client.answer_attacker_credentials("tm-1", "T3", ["db_reader"], zones=[])
    assert _body(creds) == {"credential_classes": ["db_reader"], "zones": []}
    add = respx.post(BASE + "/attackers/proposals/add").mock(return_value=ok)
    await client.add_proposed_attacker("tm-1", ["db_reader"])
    assert _body(add) == {"credential_classes": ["db_reader"]}
    dismiss = respx.post(BASE + "/attackers/proposals/dismiss").mock(return_value=ok)
    await client.dismiss_proposed_attacker("tm-1", ["db_reader"], "Not deployed.")
    assert _body(dismiss) == {"credential_classes": ["db_reader"], "reason": "Not deployed."}


@pytest.mark.asyncio
async def test_the_attacker_tools_split_the_classes_and_forward_them() -> None:
    client = _client(get_behavioural_attackers={"applies": True},
                     answer_attacker_credentials={"attacker": {"id": "T3"}},
                     add_proposed_attacker={"added": "T9"},
                     dismiss_proposed_attacker={"dismissed_set": ["db_reader"]})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.get_behavioural_attackers(server_version="0", model_id="tm-1")
        await server.answer_attacker_credentials(
            server_version="0", model_id="tm-1", attacker_id=" T3 ",
            credential_classes=" tenant_user, ,admin ")
        await server.answer_attacker_credentials(
            server_version="0", model_id="tm-1", attacker_id="T4")
        await server.answer_attacker_credentials(
            server_version="0", model_id="tm-1", attacker_id="T5",
            credential_classes="db_reader", zones=" db, ops ")
        await server.answer_attacker_credentials(
            server_version="0", model_id="tm-1", attacker_id="T5", zones="")
        out = await server.add_proposed_attacker(
            server_version="0", model_id="tm-1", credential_classes="db_reader")
        await server.dismiss_proposed_attacker(
            server_version="0", model_id="tm-1", credential_classes="db_reader",
            reason=" Not deployed. ")
    client.get_behavioural_attackers.assert_awaited_once_with("tm-1")
    assert client.answer_attacker_credentials.await_args_list[0].args == (
        "tm-1", "T3", ["tenant_user", "admin"])
    assert client.answer_attacker_credentials.await_args_list[1].args == ("tm-1", "T4", [])
    # Zones are forwarded only when given; an empty string clears them.
    calls = client.answer_attacker_credentials.await_args_list
    assert calls[1].kwargs == {"zones": None}
    assert calls[2].args == ("tm-1", "T5", ["db_reader"])
    assert calls[2].kwargs == {"zones": ["db", "ops"]}
    assert calls[3].kwargs == {"zones": []}
    client.add_proposed_attacker.assert_awaited_once_with("tm-1", ["db_reader"])
    client.dismiss_proposed_attacker.assert_awaited_once_with(
        "tm-1", ["db_reader"], "Not deployed.")
    assert out["added"] == "T9"


@pytest.mark.asyncio
@respx.mock
async def test_zones_of_the_grouped_proposal_are_sent_only_when_named(mock_env: None) -> None:
    route = respx.post(BASE + "/attackers/proposals/dismiss").mock(
        return_value=httpx.Response(200, json={"applies": True}))
    client = MipitiClient()
    await client.dismiss_proposed_attacker("tm-1", [], "No attacker stands there.",
                                           zones=["backup_zone", "ci_zone"])
    assert _body(route) == {"credential_classes": [], "reason": "No attacker stands there.",
                            "zones": ["backup_zone", "ci_zone"]}
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.dismiss_proposed_attacker(
            server_version="0", model_id="tm-1", reason="r", zones=" backup_zone, , ci_zone ")
        assert _body(route)["zones"] == ["backup_zone", "ci_zone"]
        await server.dismiss_proposed_attacker(server_version="0", model_id="tm-1", reason="r")
    assert "zones" not in _body(route)


@pytest.mark.asyncio
@respx.mock
async def test_a_part_is_named_by_its_zone_only_when_given(mock_env: None) -> None:
    add = respx.post(BASE + "/attackers/proposals/add").mock(
        return_value=httpx.Response(200, json={"applies": True}))
    dismiss = respx.post(BASE + "/attackers/proposals/dismiss").mock(
        return_value=httpx.Response(200, json={"applies": True}))
    client = MipitiClient()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.add_proposed_attacker(
            server_version="0", model_id="tm-1", credential_classes="k", zone=" vendor_b ")
        assert _body(add) == {"credential_classes": ["k"], "zone": "vendor_b"}
        await server.add_proposed_attacker(server_version="0", model_id="tm-1",
                                           credential_classes="k")
        assert _body(add) == {"credential_classes": ["k"]}
        await server.dismiss_proposed_attacker(
            server_version="0", model_id="tm-1", credential_classes="k", reason="r",
            zone="vendor_b")
        assert _body(dismiss) == {"credential_classes": ["k"], "reason": "r",
                                  "zone": "vendor_b"}


@pytest.mark.asyncio
@respx.mock
async def test_a_split_names_each_part_and_keeping_whole_says_why(mock_env: None) -> None:
    split = respx.post(BASE + "/attackers/T7/split").mock(
        return_value=httpx.Response(200, json={"applies": True}))
    keep = respx.post(BASE + "/attackers/T7/split/dismiss").mock(
        return_value=httpx.Response(200, json={"applies": True}))
    client = MipitiClient()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        await server.split_grouped_attacker(
            server_version="0", model_id="tm-1", attacker_id=" T7 ",
            parts=" host ; vendor_a, vendor_c ;; partner ")
        assert _body(split) == {"parts": [["host"], ["vendor_a", "vendor_c"], ["partner"]]}
        await server.keep_attacker_whole(
            server_version="0", model_id="tm-1", attacker_id="T7", reason=" one supplier ")
        assert _body(keep) == {"reason": "one supplier"}


@pytest.mark.asyncio
async def test_a_split_missing_what_it_needs_is_refused_before_the_call() -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="parts"):
            await server.split_grouped_attacker(
                server_version="0", model_id="tm-1", attacker_id="T7", parts="host")
        with pytest.raises(ToolError, match="attacker_id"):
            await server.split_grouped_attacker(
                server_version="0", model_id="tm-1", attacker_id=" ", parts="a;b")
        with pytest.raises(ToolError, match="reason"):
            await server.keep_attacker_whole(
                server_version="0", model_id="tm-1", attacker_id="T7", reason=" ")
    client.split_grouped_attacker.assert_not_awaited()
    client.keep_attacker_whole.assert_not_awaited()


_CLOSURE = {"model_id": "tm-1", "model_version": 7, "applies": True,
            "credential_classes": ["tenant_user"],
            "proposals": [{"kind": "grouped", "zones": ["z1", "z2"],
                           "entries": [{"zone": "z1"}, {"zone": "z2"}]}],
            "dismissed": [], "dismissed_zones": [{"zone": "z3", "reason": "r"}],
            "reported": [], "questions": [{"question_id": "q1"}]}


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,method,kwargs,extra", [
    ("answer_attacker_credentials", "answer_attacker_credentials",
     {"attacker_id": "T3"}, {"attacker": {"id": "T3"}}),
    ("add_proposed_attacker", "add_proposed_attacker", {}, {"added": "T9"}),
    ("dismiss_proposed_attacker", "dismiss_proposed_attacker",
     {"reason": "r", "zones": "z3"}, {"dismissed_set": [], "dismissed_zones_now": ["z3"]}),
    ("split_grouped_attacker", "split_grouped_attacker",
     {"attacker_id": "T7", "parts": "z1;z2"}, {"split": "T7", "added": ["T8", "T9"]}),
    ("keep_attacker_whole", "keep_attacker_whole",
     {"attacker_id": "T7", "reason": "r"}, {"dismissed_split": "T7"}),
])
async def test_an_act_on_the_closure_answers_with_counts(tool, method, kwargs, extra) -> None:
    client = _client(**{method: {**_CLOSURE, **extra}})
    with patch("mipiti_mcp.server._get_client", return_value=client):
        out = await getattr(server, tool)(server_version="0", model_id="tm-1", **kwargs)
    assert out == {"model_id": "tm-1", "model_version": 7, "applies": True,
                   "credential_classes": ["tenant_user"], **extra,
                   "counts": {"proposals": 1, "dismissed": 0, "dismissed_zones": 1,
                              "reported": 0, "questions": 1}}


@pytest.mark.asyncio
async def test_an_attacker_act_missing_what_it_needs_is_refused_before_the_call() -> None:
    client = _client()
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match="attacker_id"):
            await server.answer_attacker_credentials(
                server_version="0", model_id="tm-1", attacker_id=" ")
        with pytest.raises(ToolError, match="reason"):
            await server.dismiss_proposed_attacker(
                server_version="0", model_id="tm-1", credential_classes="x", reason=" ")
    client.answer_attacker_credentials.assert_not_awaited()
    client.dismiss_proposed_attacker.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("status,code", [(409, "not_proposed"), (409, "dismissed_already"),
                                         (422, "unknown_class"), (403, "delegation_required")])
async def test_an_attacker_act_refused_names_its_code(status: int, code: str) -> None:
    request = httpx.Request("POST", "http://x/dismiss")
    refusal = httpx.HTTPStatusError(
        "refused", request=request, response=httpx.Response(
            status, json={"detail": {"code": code, "escalation_id": "E-1"}},
            request=request))
    client = AsyncMock()
    client.dismiss_proposed_attacker = AsyncMock(side_effect=refusal)
    with patch("mipiti_mcp.server._get_client", return_value=client):
        with pytest.raises(ToolError, match=f"{status}.*{code}"):
            await server.dismiss_proposed_attacker(
                server_version="0", model_id="tm-1", credential_classes="x", reason="r")


def test_the_attacker_closure_is_published() -> None:
    text = _descriptions()["answer_attacker_credentials"]
    for term in ("``unknown_class``", "``closure_not_offered``", "``no_attacker``",
                 "``privileges_from_holdings``"):
        assert term in text, term
    assert "``not_proposed``" in _descriptions()["add_proposed_attacker"]
    assert "``dismissed_already``" in _descriptions()["dismiss_proposed_attacker"]
    assert "``privileges_from_holdings``" in " ".join(
        _descriptions()["edit_attacker"].split())
    assert "``ambiguous_proposal``" in _descriptions()["add_proposed_attacker"]
    for term in ("``review_stale``", "``split_not_offered``"):
        assert term in _descriptions()["split_grouped_attacker"], term


def test_the_answer_shape_an_offer_names_is_published() -> None:
    """Every structured offer names the shape of its answer (``answer``), and
    a misnamed key is refused naming it: the tool says so, with the shape of
    a covered question's answer (the guide says it too, on the platform)."""
    tool = _descriptions()["answer_behavioural_questions"]
    assert "``answer`` is the shape to send" in tool
    assert '``{"describes": [...]}``' in tool
    assert "naming the shape" in tool


# ------------------------------------------------------------------
# edit_behavioural_element: model_version guard and dry_run
# ------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_element_edit_sends_model_version_only_when_given(mock_env: None) -> None:
    route = respx.put(BASE + "/elements").mock(
        return_value=httpx.Response(200, json={"changed": True}))
    client = MipitiClient()
    await client.edit_behavioural_element("tm-1", "actions", {"id": "a1"}, model_version=7)
    assert _body(route) == {
        "collection": "actions", "element": {"id": "a1"}, "model_version": 7}
    await client.edit_behavioural_element("tm-1", "actions", {"id": "a1"})
    assert _body(route) == {"collection": "actions", "element": {"id": "a1"}}


@pytest.mark.asyncio
@respx.mock
async def test_element_edit_dry_run_is_sent_and_its_answer_returned(mock_env: None) -> None:
    answer = {"dry_run": True, "changed": True, "closes": [{"question_id": "q1"}],
              "raises": [], "kind": "override_person", "model_id": "tm-1",
              "model_version": 7, "collection": "actions", "element_id": "a1"}
    route = respx.put(BASE + "/elements").mock(
        return_value=httpx.Response(200, json=answer))
    out = await MipitiClient().edit_behavioural_element(
        "tm-1", "actions", {"id": "a1"}, dry_run=True)
    assert _body(route)["dry_run"] is True
    assert out == answer
    await MipitiClient().edit_behavioural_element(
        "tm-1", "actions", {"id": "a1"}, dry_run=False)
    assert "dry_run" not in _body(route)


@pytest.mark.asyncio
@respx.mock
async def test_element_changed_comes_back_as_data(mock_env: None) -> None:
    detail = {"code": "element_changed", "element": {"id": "a1", "name": "now"},
              "model_version": 9}
    respx.put(BASE + "/elements").mock(
        return_value=httpx.Response(409, json={"detail": detail}))
    out = await MipitiClient().edit_behavioural_element(
        "tm-1", "actions", {"id": "a1"}, model_version=7)
    assert out == {"changed": False, "http_status": 409, **detail}
    # Another 409 is still an error.
    respx.put(BASE + "/elements").mock(
        return_value=httpx.Response(409, json={"detail": {"code": "generation_active"}}))
    with pytest.raises(httpx.HTTPStatusError):
        await MipitiClient().edit_behavioural_element("tm-1", "actions", {"id": "a1"})


@pytest.mark.asyncio
@respx.mock
async def test_element_edit_tool_returns_dry_run_and_conflict_unreshaped(
        mock_env: None) -> None:
    dry = {"dry_run": True, "changed": False, "closes": [], "raises": [],
           "kind": "answer", "model_version": 7}
    route = respx.put(BASE + "/elements").mock(return_value=httpx.Response(200, json=dry))
    out = await server.edit_behavioural_element(
        server_version="x", model_id="tm-1", collection="actions",
        element='{"id": "a1"}', ctx=_ctx(), model_version=7, dry_run=True)
    assert out == dry
    assert _body(route)["model_version"] == 7 and _body(route)["dry_run"] is True
    detail = {"code": "element_changed", "element": {"id": "a1"}, "model_version": 9}
    # A server with no job route answers the edit in one request.
    respx.post(BASE + "/elements/edit-job").mock(
        return_value=httpx.Response(405, json={"detail": "Method Not Allowed"}))
    respx.put(BASE + "/elements").mock(
        return_value=httpx.Response(409, json={"detail": detail}))
    out = await server.edit_behavioural_element(
        server_version="x", model_id="tm-1", collection="actions",
        element='{"id": "a1"}', ctx=_ctx(), model_version=7)
    assert out == {"changed": False, "http_status": 409, **detail}


# ------------------------------------------------------------------
# The code an answer cites
# ------------------------------------------------------------------


CITED = ["def check(op):", "    if op.cls != 'admin':   ", "        raise Denied()"]
#: The digest of CITED: mipiti-verify's tests assert the same value, so the
#: two packages hash the same lines the same way.
CITED_DIGEST = "042f9aed91fb5c80a1a01c4e654c4ffd74f918c63104d43543a0580b5fd7f302"


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project root holding src/auth.py (CITED at lines 3-5) and a .env."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("\n".join(["import os", ""] + CITED) + "\n")
    (tmp_path / ".env").write_text("SECRET=hunter2\n")
    set_up(tmp_path, monkeypatch)
    monkeypatch.setenv("MIPITI_PROJECT_ROOT", str(tmp_path))
    # The locally run server's own client, made anew for this environment.
    monkeypatch.setattr(server, "_default_client", None)
    from mipiti_mcp import file_access
    file_access.clear_cache()
    return tmp_path


def _opened_cites(route) -> list:
    keys = server._repository().keys()
    return [keys.open_cite(c) for c in _body(route)["answers"][0]["cites"]]


def test_the_instructions_say_describe_dont_quote_and_never_a_clear_path() -> None:
    """Agents are told to answer in their own words, never pasting code, and
    that no path goes out in clear; no example shows a cite with text."""
    instructions = build_instructions("pro", "user")
    assert "never paste code into an answer" in instructions
    assert "no file path or line number in clear" in instructions
    assert "mipiti-verify protect-json" in instructions
    for name in ("answer_behavioural_questions", "reconfirm_behavioural_answer"):
        doc = " ".join(_descriptions()[name].split())
        assert '"text": "def' not in doc and '"text": "if' not in doc
        assert "never paste code" in doc


def test_the_digest_is_the_one_mipiti_verify_computes() -> None:
    from mipiti_mcp.file_access import digest_lines
    assert digest_lines(CITED) == CITED_DIGEST


@pytest.mark.asyncio
@respx.mock
async def test_a_cite_is_hashed_and_encrypted_before_it_is_sent(mock_env: None, project) -> None:
    route = respx.post(BASE + "/answers").mock(return_value=httpx.Response(200, json={}))
    cited = {"path": "src/auth.py", "lines": "3-5", "digest": CITED_DIGEST}
    await server.answer_behavioural_questions(
        server_version="x", model_id="tm-1",
        answers=json.dumps([{"question_id": "q1", "disposition": "as_stated",
                             "cites": [{"path": "src/auth.py", "lines": "3-5"}]}]))
    assert _opened_cites(route) == [cited]
    # A reference is random text: any three characters may stand in one.
    clear = TOKEN.sub("", route.calls.last.request.content.decode())
    assert not [w for w in ("raise Denied", "auth.py", "3-5", CITED_DIGEST) if w in clear]
    # One encrypted already (`mipiti-verify cite`) is sent as it is, and one
    # that carries its digest is not read again.
    token = _body(route)["answers"][0]["cites"][0]
    other = {"path": "src/other.py", "lines": "7", "digest": "ab" * 32}
    await server.answer_behavioural_questions(
        server_version="x", model_id="tm-1",
        answers=json.dumps([{"question_id": "q1", "disposition": "as_stated",
                             "cites": [token, other]}]))
    assert _body(route)["answers"][0]["cites"][0] == token
    assert _opened_cites(route) == [cited, other]


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("bad,why", [
    ({"path": "src/auth.py", "lines": "3", "text": "def check(op):"}, "never carries the code"),
    ({"path": "src/auth.py", "lines": "3", "digest": "ab" * 32, "text": "x"},
     "never carries the code"),
    ({"path": "src/auth.py"}, "each cite is"),
    ({"path": "src/auth.py", "lines": "3", "digest": "not-hex"}, "64 hex"),
    ({"path": ".env", "lines": "1"}, "secret-file list"),
    ({"path": "src/gone.py", "lines": "1"}, "no such file"),
    ({"path": "../outside.py", "lines": "1"}, "project-root rule"),
    ("src/auth.py:3-5", "the one `mipiti-verify cite"),
    (7, "cites is a list"),
])
async def test_a_cite_that_cannot_be_sent_is_refused_before_anything_is(
        mock_env: None, project, bad, why) -> None:
    route = respx.post(BASE + "/answers").mock(return_value=httpx.Response(200, json={}))
    with pytest.raises(ToolError, match=why) as caught:
        await server.answer_behavioural_questions(
            server_version="x", model_id="tm-1",
            answers=json.dumps([{"question_id": "q1", "disposition": "as_stated",
                                 "cites": [bad]}]))
    assert "hunter2" not in str(caught.value)
    assert route.call_count == 0


@pytest.mark.asyncio
@respx.mock
async def test_the_hosted_server_takes_only_an_encrypted_citation(
        mock_env: None, project) -> None:
    route = respx.post(BASE + "/answers").mock(return_value=httpx.Response(200, json={}))
    clear = {"path": "src/auth.py", "lines": "3-5"}
    given = [server._repository().keys().seal_cite({**clear, "digest": CITED_DIGEST})]
    token = server._request_client.set(MipitiClient())
    try:
        for bad in (clear, {**clear, "digest": CITED_DIGEST}):
            with pytest.raises(ToolError, match="uvx mipiti-verify cite") as refused:
                await server.answer_behavioural_questions(
                    server_version="x", model_id="tm-1",
                    answers=json.dumps([{"question_id": "q1", "disposition": "as_stated",
                                         "cites": [bad]}]))
            assert "no install needed" in str(refused.value)
        assert route.call_count == 0
        await server.answer_behavioural_questions(
            server_version="x", model_id="tm-1",
            answers=json.dumps([{"question_id": "q1", "disposition": "as_stated",
                                 "cites": given}]))
        assert _body(route)["answers"][0]["cites"] == given
    finally:
        server._request_client.reset(token)


@pytest.mark.asyncio
@respx.mock
async def test_unconfirmed_answers_are_read_and_reconfirmed(mock_env: None, project) -> None:
    spans = {"spans": [], "unconfirmed": [{"question_id": "q1", "spans": []}]}
    respx.get(BASE + "/cited-spans").mock(return_value=httpx.Response(200, json=spans))
    assert await server.get_unconfirmed_answers(server_version="x", model_id="tm-1") == spans
    route = respx.post(BASE + "/cited-spans/reconfirm").mock(
        return_value=httpx.Response(200, json={"question_id": "q1"}))
    await server.reconfirm_behavioural_answer(
        server_version="x", model_id="tm-1", question_id="q1",
        cites='[{"path": "src/auth.py", "lines": "3-5"}]', note="moved down a line")
    sent = _body(route)
    assert [server._repository().keys().open_cite(c) for c in sent.pop("cites")] == [
        {"path": "src/auth.py", "lines": "3-5", "digest": CITED_DIGEST}]
    assert sent == {"question_id": "q1", "note": "moved down a line"}
    for bad in ("[]", '[{"path": "src/auth.py", "lines": "3", "text": "def check(op):"}]'):
        with pytest.raises(ToolError):
            await server.reconfirm_behavioural_answer(
                server_version="x", model_id="tm-1", question_id="q1", cites=bad)
    assert route.call_count == 1
