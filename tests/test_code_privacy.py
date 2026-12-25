"""Nothing the locally run package sends names a place in the code in clear,
and what comes back is written out for the agent; the hosted server holds no
key and passes both on as they are."""

from __future__ import annotations

import base64
import json
import subprocess

import httpx
import pytest
import respx
from fastmcp import Client
from fastmcp.exceptions import ToolError

from mipiti_mcp import server
from mipiti_mcp.approvals import Approver, problem, tie_problem
from mipiti_mcp.assertion_types import ASSERTION_TYPES, validate_param_formats
from mipiti_mcp.client import CLIENT_HEADER, MipitiClient
from mipiti_mcp.code_refs import TOKEN, PathKey, PathKeys, is_token
from mipiti_mcp.protect import CHECK_TYPES

from .repository_keys import APPROVAL_PUBLIC, KEYS, set_up

API = "https://test.api.mipiti.io/api/models"
APPROVERS = [Approver("dev", APPROVAL_PUBLIC)]
SECRET_WORDS = ("auth.py", "src/", "3-5", "billing")


@pytest.fixture
def repo(tmp_path, monkeypatch, mock_env):
    """A git repository with a path key, on a machine that holds it."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n")
    set_up(tmp_path, monkeypatch)
    for args in (["init", "-q"], ["remote", "add", "origin", "git@github.com:Acme/App.git"],
                 ["add", "-A"]):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True)
    monkeypatch.setenv("MIPITI_PROJECT_ROOT", str(tmp_path / "src"))
    monkeypatch.setattr(server, "_default_client", None)
    return tmp_path


def _sent(route) -> dict:
    raw = route.calls.last.request.content.decode()
    # A reference is random text: any three characters may stand in one.
    clear = TOKEN.sub("", raw)
    assert not [w for w in SECRET_WORDS if w in clear], raw
    return json.loads(raw)


@pytest.mark.asyncio
@respx.mock
async def test_assertions_leave_encrypted_and_approved(repo) -> None:
    route = respx.post(f"{API}/m1/controls/CTRL-01/assertions").mock(
        return_value=httpx.Response(200, json={"assertions": []}))
    respx.get(f"{API}/m1/controls/CTRL-01").mock(return_value=httpx.Response(
        200, json={"model_id": "m1", "model_version": 1, "control": {
            "id": "CTRL-01", "description": "Logins check the password."}}))
    await server.submit_assertions(
        server_version="x", model_id="m1", control_id="CTRL-01",
        assertions_json=json.dumps([{
            "type": "function_exists", "params": {"file": "src/auth.py", "name": "login"},
            "description": "Login checks the password.", "repo": "acme/app"}]))
    [sent] = _sent(route)["assertions"]
    assert KEYS.open_params(sent["type"], sent["params"]) == {
        "file": "src/auth.py", "name": "login"}
    assert problem(sent["approval"], APPROVERS, "m1", sent["type"], sent["params"],
                   sent["description"]) == ""
    # The approval covers the control it was submitted for and its text now.
    assert tie_problem(sent["approval"], "CTRL-01", "Logins check the password.") == ""
    assert set(_sent(route)) == {"assertions"}
    assert route.calls.last.request.headers[CLIENT_HEADER].startswith("mipiti-mcp/")


@pytest.mark.asyncio
@respx.mock
async def test_a_machine_the_repository_does_not_list_submits_nothing(repo) -> None:
    """CI would run nothing it approved, so nothing is sent, and the agent is
    told how the machine is listed."""
    (repo / ".mipiti" / "approvers").write_text("# nobody yet\n")
    route = respx.post(f"{API}/m1/controls/CTRL-01/assertions")
    respx.get(f"{API}/m1/controls/CTRL-01").mock(return_value=httpx.Response(
        200, json={"model_id": "m1", "model_version": 1, "control": {
            "id": "CTRL-01", "description": "Logins check the password."}}))
    with pytest.raises(ToolError, match="does not list this machine's key.*mipiti-verify init"):
        await server.submit_assertions(
            server_version="x", model_id="m1", control_id="CTRL-01",
            assertions_json=json.dumps([{
                "type": "function_exists", "params": {"file": "src/auth.py", "name": "login"},
                "description": "Login checks the password.", "repo": "acme/app"}]))
    assert not route.called


@pytest.mark.asyncio
@respx.mock
async def test_findings_components_tests_and_evidence_leave_encrypted(repo) -> None:
    findings = respx.post(f"{API}/m1/findings").mock(
        return_value=httpx.Response(200, json=[]))
    await server.submit_findings(
        server_version="x", model_id="m1", findings_json=json.dumps([{
            "control_id": "CTRL-01", "title": "No limiter",
            "checked_locations": [{"file": "src/auth.py", "start_line": 3, "end_line": 5}]}]))
    [place] = _sent(findings)["findings"][0]["checked_locations"]
    assert KEYS.open_path(place["file"]) == "src/auth.py"
    assert KEYS.open_text(place["lines"], "line") == "3-5"

    component = respx.post(f"{API}/m1/components").mock(
        return_value=httpx.Response(200, json={"id": "m1"}))
    await server.add_component(server_version="x", model_id="m1", name="Payments",
                               path="services/billing")
    assert KEYS.open_path(_sent(component)["path"]) == "services/billing"

    recon = respx.post(f"{API}/m1/reconcile").mock(
        return_value=httpx.Response(200, json={"model_id": "m1"}))
    await server.reconcile_model(
        server_version="x", model_id="m1", observations=json.dumps([
            {"kind": "mechanism_named", "subject_id": "CTRL-01",
             "evidence": {"paths": ["src/auth.py"]}}]))
    [path] = _sent(recon)["observations"][0]["evidence"]["paths"]
    assert KEYS.open_path(path) == "src/auth.py"


def _judged(citation: dict):
    return server.update_finding(server_version="x", model_id="m1", finding_id="F1",
                                 status="acknowledged", evidence=json.dumps([citation]))


@pytest.mark.asyncio
@pytest.mark.parametrize("field,call", [
    ("checked_locations", lambda: server.submit_findings(
        server_version="x", model_id="m1", findings_json=json.dumps([{
            "control_id": "CTRL-01", "title": "t",
            "checked_locations": ["src/auth.py:3-5"]}]))),
    ("cite", lambda: _judged({"kind": "code", "cite": "src/auth.py:3-5"})),
    ("file", lambda: _judged({"kind": "code", "file": "src/auth.py", "lines": "3-5"})),
    ("paths", lambda: server.reconcile_model(
        server_version="x", model_id="m1", observations=json.dumps([
            {"kind": "component_present", "evidence": {"paths": {"0": "src/auth.py"}}}]))),
])
@respx.mock
async def test_a_place_given_in_another_shape_is_refused_and_nothing_is_sent(
        repo, field, call) -> None:
    route = respx.route(method__in=["POST", "PATCH", "PUT"]).mock(
        return_value=httpx.Response(200, json={}))
    with pytest.raises(ToolError, match=f"{field}.*Nothing was sent") as e:
        await call()
    assert not route.called and "auth.py" not in str(e.value)


@pytest.mark.asyncio
@respx.mock
async def test_the_side_chosen_for_a_field_called_path_is_sent_as_chosen(repo) -> None:
    route = respx.post(f"{API}/m1/composition/lift").mock(
        return_value=httpx.Response(200, json={"lift_id": "L1"}))
    chosen = {"path": "keep_b", "repo_url": "keep_a"}
    await server.lift_composition_entity(
        server_version="x", model_id="m1", kind="components", local_id_a="C1", local_id_b="C2",
        descendant_a_id="a", descendant_b_id="b", lca_model_id="m1", field_resolutions=chosen)
    assert json.loads(route.calls.last.request.content)["field_resolutions"] == chosen


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong,why", [
    ({"type": "test_attested", "params": {"test": "test_x"},
      "mechanism": "src/auth.py::login"}, "goes in params"),
    ({"type": "test_exist", "params": {"pattern": "src/auth.py"}}, "none this version knows"),
    ({"type": "test_attested", "params": {"test": "::src/auth.py"}}, "or by its name alone"),
])
@respx.mock
async def test_an_assertion_nothing_would_encrypt_whole_is_not_sent(repo, wrong, why) -> None:
    route = respx.post(f"{API}/m1/controls/CTRL-01/assertions")
    respx.get(f"{API}/m1/controls/CTRL-01").mock(return_value=httpx.Response(
        200, json={"model_id": "m1", "model_version": 1, "control": {
            "id": "CTRL-01", "description": "Logins check the password."}}))
    with pytest.raises(ToolError, match=f"{why}.*Nothing was sent") as e:
        await server.submit_assertions(
            server_version="x", model_id="m1", control_id="CTRL-01", assertions_json=json.dumps(
                [{"description": "d", "repo": "acme/app", **wrong}]))
    assert not route.called and "auth.py" not in str(e.value)


def test_the_types_known_are_the_catalogues() -> None:
    assert CHECK_TYPES == {t.name for t in ASSERTION_TYPES}


def test_the_instructions_say_that_text_is_sent_as_it_is_written() -> None:
    """Nothing looks for a path in free text, so the rule is told to whoever
    writes it, on the hosted server and run locally."""
    said = server.build_instructions()
    assert "Free text is sent as you write it" in said
    assert "never name a file in free text" in said and "never paste code" in said


@pytest.mark.asyncio
@respx.mock
async def test_the_reason_of_a_removal_is_sent_in_the_body(repo) -> None:
    route = respx.delete(f"{API}/m1/controls/CTRL-01").mock(
        return_value=httpx.Response(200, json={"deleted": True, "control_id": "CTRL-01"}))
    await server.delete_control(server_version="x", model_id="m1", control_id="CTRL-01",
                                reason="Covered by the sign-in check now.")
    assert _sent(route) == {"reason": "Covered by the sign-in check now."}
    assert not route.calls.last.request.url.query


@pytest.mark.asyncio
@respx.mock
async def test_a_reference_cut_short_is_refused_with_why(repo) -> None:
    route = respx.post(f"{API}/m1/components")
    token = KEYS.seal_path("src/auth.py")
    for cut in (token[:-n] for n in range(1, 5)):
        with pytest.raises(ToolError, match="Nothing was sent"):
            await server.add_component(server_version="x", model_id="m1", name="A", path=cut)
    assert not route.called


@pytest.mark.asyncio
@respx.mock
async def test_a_repository_without_a_key_sends_no_path_and_says_what_to_run(repo) -> None:
    (repo / ".mipiti" / "path-key").unlink()
    route = respx.post(f"{API}/m1/components").mock(
        return_value=httpx.Response(200, json={"id": "m1"}))
    with pytest.raises(ToolError, match="mipiti-verify init.*Nothing was sent"):
        await server.add_component(server_version="x", model_id="m1", name="A", path="src")
    assert not route.called
    # A request that names no place needs none.
    await server.add_component(server_version="x", model_id="m1", name="A")
    assert route.called


@pytest.mark.asyncio
@respx.mock
async def test_a_machine_the_path_key_is_not_given_sends_no_path(repo, monkeypatch) -> None:
    monkeypatch.setenv("MIPITI_MACHINE_KEY", base64.b64encode(b"\x07" * 64).decode())
    route = respx.post(f"{API}/m1/components")
    with pytest.raises(ToolError, match="does not list this machine.*Nothing was sent"):
        await server.add_component(server_version="x", model_id="m1", name="A", path="src")
    assert not route.called


@pytest.mark.asyncio
@respx.mock
async def test_an_archive_is_sent_as_the_platform_wrote_it(repo) -> None:
    route = respx.post("https://test.api.mipiti.io/api/models/import").mock(
        return_value=httpx.Response(200, json={"model_id": "m2"}))
    client = server._get_client()
    envelope = {"assertions": [{"type": "file_exists", "params": {"file": "x"},
                                "description": ""}]}
    await client.import_model_full(envelope, "ws")
    assert json.loads(route.calls.last.request.content)["envelope"] == envelope


@pytest.mark.asyncio
@respx.mock
async def test_results_are_written_out_locally_and_left_as_they_are_when_hosted(repo) -> None:
    foreign = PathKeys((PathKey(b"x" * 64),)).seal_path("other/place.py")
    spans = {"spans": [{"cite": KEYS.seal_cite(
        {"path": "src/auth.py", "lines": "3-5", "digest": "ab" * 32}), "found": foreign}],
        "note": f"moved from {KEYS.seal_path('src/old.py')}"}
    respx.get(f"{API}/m1/behavioural-model/cited-spans").mock(
        return_value=httpx.Response(200, json=spans))
    args = {"server_version": server._SERVER_VERSION, "model_id": "m1"}
    async with Client(server.mcp) as client:
        got = await client.call_tool("get_unconfirmed_answers", args)
    want = {"spans": [{"cite": {"path": "src/auth.py", "lines": "3-5", "digest": "ab" * 32},
                       "found": foreign}], "note": spans["note"]}
    assert got.structured_content == want
    assert json.loads(got.content[0].text) == want

    token = server._request_client.set(MipitiClient())
    try:
        async with Client(server.mcp) as client:
            got = await client.call_tool("get_unconfirmed_answers", args)
    finally:
        server._request_client.reset(token)
    assert got.structured_content == spans


def test_every_types_encrypted_parameters_pass_its_declared_formats() -> None:
    """The platform checks the formats on what it receives, which is
    encrypted: every type's own example must pass both ways."""
    for t in ASSERTION_TYPES:
        params = {}
        for p in t.params:
            params[p.name] = json.loads(p.example) if p.structure == "array" and p.example \
                else p.example or "x"
        assert validate_param_formats(t.name, params) == [], t.name
        sealed = KEYS.seal_params(t.name, params)
        assert validate_param_formats(t.name, sealed) == [], t.name
        assert KEYS.open_params(t.name, sealed) == params, t.name
        for name in ("file", "scope_file", "manifest"):
            assert name not in sealed or is_token(sealed[name]), (t.name, name)


@pytest.mark.asyncio
@respx.mock
async def test_a_decision_is_taken_again_on_the_code_read_and_its_citation_leaves_encrypted(
        repo) -> None:
    route = respx.post(f"{API}/m1/decisions/D-1/reconfirm").mock(
        return_value=httpx.Response(200, json={"model_id": "m1", "decision_id": "D-2",
                                               "reconfirms": "D-1"}))
    got = await server.reconfirm_decision(
        server_version="x", model_id="m1", decision_id="D-1",
        rationale="The limiter moved and still guards every sign-in.",
        evidence=json.dumps([{"kind": "code", "path": "src/auth.py", "lines": "1"}]))
    assert got["decision_id"] == "D-2"
    sent = _sent(route)
    [cited] = sent["citations"]
    assert KEYS.open_cite(cited["cite"])["path"] == "src/auth.py"
    assert cited["kind"] == "code" and "auth.py" not in json.dumps(sent)
    assert sent["rationale"].startswith("The limiter moved") and sent["holds"] is True


@pytest.mark.asyncio
@respx.mock
async def test_a_decision_whose_reason_is_gone_is_ended(repo) -> None:
    route = respx.post(f"{API}/m1/decisions/D-1/reconfirm").mock(
        return_value=httpx.Response(200, json={"model_id": "m1", "decision_id": "D-2",
                                               "ends": "D-1", "code": {"status": "ended"}}))
    got = await server.reconfirm_decision(
        server_version="x", model_id="m1", decision_id="D-1", holds=False,
        rationale="Sign-in is no longer limited.",
        evidence=json.dumps([{"kind": "code", "path": "src/auth.py", "lines": "1"}]))
    assert (got["ends"], got["code"]["status"]) == ("D-1", "ended")
    sent = _sent(route)
    assert sent["holds"] is False and "auth.py" not in json.dumps(sent)


@pytest.mark.asyncio
@respx.mock
async def test_a_reconfirmation_kept_for_a_person_says_so(repo) -> None:
    respx.post(f"{API}/m1/decisions/D-1/reconfirm").mock(
        return_value=httpx.Response(403, json={"detail": {
            "code": "needs_person", "message": "a person reconfirms it"}}))
    with pytest.raises(ToolError, match="needs_person|a person reconfirms it"):
        await server.reconfirm_decision(server_version="x", model_id="m1", decision_id="D-1",
                                        rationale="Still holds.")
