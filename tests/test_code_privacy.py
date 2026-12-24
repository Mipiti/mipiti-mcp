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


@pytest.mark.asyncio
@respx.mock
async def test_text_naming_a_file_is_refused_and_nothing_is_sent(repo) -> None:
    route = respx.post(f"{API}/m1/findings")
    for text in ("Missing in src/auth.py.",
                 "See https://github.com/acme/app/blob/main/src/auth.py#L3"):
        with pytest.raises(ToolError, match="names a file of the repository"):
            await server.submit_findings(
                server_version="x", model_id="m1", findings_json=json.dumps([
                    {"control_id": "CTRL-01", "title": "Gap", "description": text}]))
    assert not route.called


@pytest.mark.asyncio
@respx.mock
async def test_the_reason_of_a_removal_is_checked_as_any_text_is(repo) -> None:
    route = respx.delete(f"{API}/m1/controls/CTRL-01").mock(
        return_value=httpx.Response(200, json={"deleted": True, "control_id": "CTRL-01"}))
    with pytest.raises(ToolError, match="names a file of the repository.*Nothing was sent"):
        await server.delete_control(server_version="x", model_id="m1", control_id="CTRL-01",
                                    reason="Covered by src/auth.py now.")
    assert not route.called
    await server.delete_control(server_version="x", model_id="m1", control_id="CTRL-01",
                                reason="Covered by the sign-in check now.")
    assert _sent(route) == {"reason": "Covered by the sign-in check now."}
    with pytest.raises(ValueError, match="names a file of the repository"):
        await server._get_client()._delete("/api/models/m1/controls/CTRL-01",
                                           params={"reason": "Covered by src/auth.py now."})
    assert route.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_a_file_is_told_however_it_is_written_and_while_it_is_new(repo) -> None:
    """A path from the disk's root, one a line or a revision is joined to, a
    file git does not hold yet, and one of a submodule."""
    inner = repo.parent / "inner"
    inner.mkdir()
    (inner / "lib").mkdir()
    (inner / "lib" / "held.py").write_text("h = 1\n")
    git = ("git", "-c", "user.name=t", "-c", "user.email=t@example.com",
           "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always")
    for args in (["-C", str(inner), "init", "-q"], ["-C", str(inner), "add", "-A"],
                 ["-C", str(inner), "commit", "-qm", "i"],
                 ["-C", str(repo), "submodule", "add", "-q", str(inner), "vendor/inner"]):
        subprocess.run([*git, *args], check=True)
    (repo / "src" / "fresh.py").write_text("f = 1\n")
    route = respx.post(f"{API}/m1/findings")
    for named in (str(repo / "src" / "auth.py"), "src/auth.py:12:5", "HEAD:src/auth.py",
                  "src/fresh.py", "vendor/inner/lib/held.py"):
        with pytest.raises(ToolError, match="names a file of the repository"):
            await server.submit_findings(
                server_version="x", model_id="m1", findings_json=json.dumps([
                    {"control_id": "CTRL-01", "title": "Gap", "description": f"In {named}."}]))
    assert not route.called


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
async def test_no_field_of_an_assertion_sends_a_path(repo) -> None:
    route = respx.post(f"{API}/m1/controls/CTRL-01/assertions")
    respx.get(f"{API}/m1/controls/CTRL-01").mock(return_value=httpx.Response(
        200, json={"model_id": "m1", "model_version": 1, "control": {
            "id": "CTRL-01", "description": "Logins check the password."}}))
    held = {"type": "file_contains", "description": "It checks.", "repo": "acme/app",
            "params": {"file": "src/auth.py", "pattern": "check"}}
    for more in ({"note": "see src/auth.py"},
                 {"params": {**held["params"], "pattern": r"python src/auth\.py$"}}):
        with pytest.raises(ToolError, match="src/auth.py"):
            await server.submit_assertions(
                server_version="x", model_id="m1", control_id="CTRL-01",
                assertions_json=json.dumps([{**held, **more}]))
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
