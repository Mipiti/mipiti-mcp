"""Async HTTP client for the Mipiti API."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import json
import os
import re
import time
import uuid
from importlib import metadata
from typing import Any, Awaitable, Callable, Iterator, Optional
from urllib.parse import quote, unquote

import httpx
from httpx_sse import aconnect_sse

# Transient error retry policy for mutating requests. Each retry reuses the
# same Idempotency-Key so the server's idempotency cache deduplicates them
# safely (Stripe-style pattern).
_RETRY_BACKOFFS = (0.5, 1.0, 2.0)
_TRANSIENT_STATUS_CODES = frozenset({502, 503, 504})
_TRANSIENT_EXCEPTIONS = (
    httpx.ConnectError,
    httpx.ReadError,
    httpx.RemoteProtocolError,
    httpx.WriteError,
    httpx.PoolTimeout,
)

# A write may be answered as a job. Every write asks for it (``Prefer:
# respond-async``); a route that can outlast a request answers 202 with
# ``Preference-Applied: respond-async`` and ``{"job_id"}``, and the client
# polls the job to its end and hands the method the job's answer as the route
# would have sent it. A route, or an API, that does not run the write as a job
# answers it in the request, as before.
PREFER_HEADER = "Prefer"
RESPOND_ASYNC = "respond-async"
APPLIED_HEADER = "Preference-Applied"
#: How long the client's own waiter polls a write's job before it stops
#: waiting (the job goes on). The hosted and stdio servers install a waiter of
#: their own that reports progress (``job_waiter``).
JOB_WAIT_SECONDS = 600.0

JobWaiter = Callable[[str], Awaitable[Any]]
"""``job_id -> result``: polls a write's job to its end and returns its
result; raises where the job failed or the wait ended first."""


class JobNotFinished(RuntimeError):
    """A write's job outlasted the wait: it goes on, and may still land."""


class StreamStopped(RuntimeError):
    """A generation's, refinement's or question's stream ended with an error
    event. ``event`` is the event whole: ``code``, ``message`` and, for a run
    stopped at its payer's balance or its approved figure, ``job_id``,
    ``spent``, ``figures`` and ``resume`` (``{resume_job}``) where it can be
    resumed; for a refinement over the spending allowance,
    ``escalation_id``."""

    def __init__(self, event: dict):
        super().__init__(event.get("message") or "Unknown error")
        self.event = event

from .code_refs import RefError
from .protect import EVIDENCE_FOR, Repository, seal_request
from .types import (
    ChatResponse,
    ComplianceFramework,
    ComplianceReport,
    Control,
    ControlEvidence,
    ControlObjectivesResponse,
    ControlsResponse,
    ControlSummariesResponse,
    DeleteControlResult,
    EvidenceActionResult,
    Finding,
    FindingsRisksReport,
    GenerateResult,
    ImportConfirmResult,
    ModelRiskView,
    ModelSummary,
    RemediationApplyResult,
    RenameResult,
    ReviewQueueResponse,
    ScanPromptResult,
    SelectFrameworksResult,
    SubmitAssertionsResult,
    ThreatModel,
    VerificationReport,
    _Base,
)

DEFAULT_API_URL = "https://api.mipiti.io"

# ----------------------------------------------------------------------
# What a request carries about the agent's work beside its body
# ----------------------------------------------------------------------
#
# The evidence a judgment rests on travels in its request body, under
# ``citations`` (a list of citations); the review run a call belongs to in the
# ``Mipiti-Review-Run`` header. A judgment tool binds its evidence for the call
# (``evidence_bound``) and every write made meanwhile carries it in its body.
# Every write to a model carries the caller's open review run, held per
# credential and model across clients (a hosted server makes one client per
# request), and looked up from the platform only when a write is sent and none
# is held.

CITATIONS_FIELD = "citations"
REVIEW_RUN_HEADER = "Mipiti-Review-Run"
#: Names the package and version a request comes from, so the platform can
#: tell one too old for it which to install.
CLIENT_HEADER = "X-Mipiti-Client"


def _client_name() -> str:
    try:
        return f"mipiti-mcp/{metadata.version('mipiti-mcp')}"
    except metadata.PackageNotFoundError:  # run from a source tree
        return "mipiti-mcp/0"

_evidence: contextvars.ContextVar[Optional[list]] = contextvars.ContextVar(
    "mipiti_evidence", default=None)

#: ``(credential digest, model id) -> run id`` of the caller's open run.
_RUNS: dict[tuple[str, str], str] = {}
#: ``(credential digest, model id) -> monotonic time`` a lookup found none:
#: not asked again for ``_NO_RUN_SECONDS``.
_NO_RUN: dict[tuple[str, str], float] = {}
_NO_RUN_SECONDS = 60.0
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MODEL_PATH = re.compile(r"/api/models/([^/?#]+)(/[^?#]*)?$")


@contextlib.contextmanager
def evidence_bound(evidence: list | None) -> Iterator[None]:
    """Send ``evidence`` (a list of citations) in the body of every write made
    inside the block, under ``citations``; nothing when it is empty."""
    token = _evidence.set(list(evidence) if evidence else None)
    try:
        yield
    finally:
        _evidence.reset(token)


class UnsafePath(ValueError):
    """A request path with a dot segment: an id that would move the request
    to another endpoint."""


class _GuardedClient(httpx.AsyncClient):
    """An ``httpx.AsyncClient`` that sends a request only to the path it was
    written for. Ids reach paths encoded (``_seg``); this is the backstop for
    any path, a future one included. Two checks:

    - resolve and compare: httpx builds the request, resolving the path as it
      will send it, and the request is refused unless that path is the path as
      written (both read with percent-encoding undone, so an encoded id reads
      the same). Whatever httpx would drop or climb is caught by definition,
      without a list of the forms it reads as dots.
    - the dot forms httpx leaves alone (``%2e``, a tab inside, ``is_dot_segment``)
      are refused too: a proxy on the way may resolve them.

    A guarded path resolves to itself: ``tests/test_path_guard.py`` drives this
    guard against httpx's own resolution."""

    def build_request(self, method, url, *args, **kwargs):
        written = _written_path(str(url))
        if any(is_dot_segment(seg) for seg in written.split("/")):
            raise UnsafePath(f"refused a request path with a dot segment: {written!r}")
        request = super().build_request(method, url, *args, **kwargs)
        sent = request.url.raw_path.decode("ascii").split("?", 1)[0]
        if not _is_absolute(str(url)):
            written = self.base_url.raw_path.decode("ascii").rstrip("/") + written
        if unquote(sent) != unquote(written):
            raise UnsafePath(f"refused a request path the resolver moves: {written!r} "
                             f"would be sent as {sent!r}")
        return request


def _is_absolute(url: str) -> bool:
    return re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) is not None


def _written_path(url: str) -> str:
    """The path of ``url`` as written: no scheme, authority, query or
    fragment."""
    rest = url.split("#", 1)[0].split("?", 1)[0]
    if _is_absolute(rest):
        rest = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*", "", rest)
    return rest


def is_dot_segment(seg: str) -> bool:
    """Whether a path segment is a dot segment in any form a URL resolver
    reads as one: ``.`` or ``..``, with either dot written ``%2e`` (either
    case), and with any tab or newline deleted, as the WHATWG URL standard
    reads it (httpx does neither, but a proxy on the way may)."""
    read = seg.replace("\t", "").replace("\n", "").replace("\r", "")
    return read.lower().replace("%2e", ".") in (".", "..")


def _seg(value: Any) -> str:
    """``value`` as exactly one path segment: percent-encoded so nothing in it
    acts as structure (``/``, ``\\``, ``?``, ``#``, ``%``, controls), and
    refused when empty or a dot segment, which no encoding stops a resolver
    reading (``is_dot_segment``). Every id a request path carries goes through
    here (``tests/test_path_guard.py`` fails a path that interpolates anything
    else)."""
    text = str(value)
    if not text or is_dot_segment(text):
        raise UnsafePath(f"refused {text!r} as a path segment")
    return quote(text, safe="")


def _answered_as_job(resp: httpx.Response) -> bool:
    """Whether the API answered a write as a job: 202 with
    ``Preference-Applied: respond-async``, or the same said in the body
    (``"preference_applied": "respond-async"``), which a replay of the answer
    to a repeated request carries though it carries no other header. A 202
    saying neither is a route's own answer, read as it always was."""
    if resp.status_code != 202:
        return False
    if RESPOND_ASYNC in resp.headers.get(APPLIED_HEADER, "").lower():
        return True
    try:
        body = resp.json()
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("preference_applied") == RESPOND_ASYNC


def forget_runs() -> None:
    """Drop every held run (tests)."""
    _RUNS.clear()
    _NO_RUN.clear()


ProgressCallback = Callable[[float, float, str], Awaitable[None]]
"""Signature: (progress, total, message) -> None.

progress/total represent completed work (0/6 = starting, 5.6/6 = 93%).
step_start: progress = step - 1 (previous step completed).
step_progress: progress = step - 1 + (sub_step - 1)/sub_total (fractional, sub_step is 1-indexed).
"""


class MipitiClient:
    """Thin async client that wraps the Mipiti REST + SSE API."""

    def __init__(
        self,
        api_key: str | None = None,
        api_url: str | None = None,
        auth_headers: dict[str, str] | None = None,
    ) -> None:
        self.api_key = api_key or os.environ.get("MIPITI_API_KEY", "")
        self.api_url = (
            api_url or os.environ.get("MIPITI_API_URL", DEFAULT_API_URL)
        ).rstrip("/")
        self._auth_headers = auth_headers
        if not self.api_key and not self._auth_headers:
            raise ValueError(
                "MIPITI_API_KEY is required. Set it as an environment variable "
                "or pass api_key to MipitiClient."
            )
        self._client: httpx.AsyncClient | None = None
        #: Polls a write the API answered as a job (``_settle_job``); the
        #: client's own (``_poll_job``) where the server installs none.
        self.job_waiter: JobWaiter | None = None
        #: The repository the requests are about, read anew for each: where it
        #: is set, no request leaves with a clear path in it (``_sealed``).
        #: Never set on the hosted server, which holds no key and reads no
        #: files: what its callers send is encrypted already.
        self.repository: Callable[[], Repository] | None = None
        #: Names the credential's held runs without keeping the credential.
        credential = json.dumps(sorted((auth_headers or {"X-API-Key": self.api_key}).items()))
        self._credential = hashlib.sha256(credential.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------
    # The review run a write belongs to
    # ------------------------------------------------------------------

    def held_run(self, model_id: str) -> str:
        """The run this credential holds open on ``model_id`` ("" if none)."""
        return _RUNS.get((self._credential, model_id), "")

    def hold_run(self, model_id: str, run_id: str) -> None:
        """Send ``run_id`` with every write to ``model_id`` from now on."""
        key = (self._credential, model_id)
        _NO_RUN.pop(key, None)
        if run_id:
            _RUNS[key] = run_id
        else:
            _RUNS.pop(key, None)

    async def _run_for_write(self, model_id: str) -> str:
        """The run a write to ``model_id`` belongs to: the one held, else the
        caller's open run on the platform (``current``), held from then on."""
        key = (self._credential, model_id)
        held = _RUNS.get(key)
        if held:
            return held
        if time.monotonic() - _NO_RUN.get(key, -_NO_RUN_SECONDS) < _NO_RUN_SECONDS:
            return ""
        run = await self.current_review_run(model_id)
        if run and run.get("id"):
            _RUNS[key] = run["id"]
            return run["id"]
        _NO_RUN[key] = time.monotonic()
        return ""

    async def _on_request(self, request: httpx.Request) -> None:
        """Attach the caller's review run to every write to a model, except
        the write that opens one; and refuse a write that would drop the bound
        evidence (one not sent through ``_request_with_idempotency``, which
        puts it in the body)."""
        if request.method not in _WRITE_METHODS:
            return
        if _evidence.get() and f'"{CITATIONS_FIELD}"'.encode() not in request.content:
            raise RuntimeError(
                f"{request.method} {request.url.path} would drop the judgment's evidence: "
                "send it through _request_with_idempotency")
        if REVIEW_RUN_HEADER in request.headers:
            return
        m = _MODEL_PATH.search(request.url.path)
        if m is None or (m.group(2) or "").rstrip("/") == "/review-runs":
            return
        run = await self._run_for_write(m.group(1))
        if run:
            request.headers[REVIEW_RUN_HEADER] = run

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = dict(self._auth_headers) if self._auth_headers else {"X-API-Key": self.api_key}
            # Tag every request as MCP-originated. The API reads this on the
            # create/generate path to attribute new models to the MCP surface
            # (source_system="mcp") instead of defaulting to "web". Uses
            # setdefault so an explicit caller-supplied value is preserved.
            headers.setdefault("X-Mipiti-Source-System", "mcp")
            headers.setdefault(CLIENT_HEADER, _client_name())
            self._client = _GuardedClient(
                base_url=self.api_url,
                headers=headers,
                timeout=httpx.Timeout(
                    connect=10.0, read=120.0, write=10.0, pool=10.0
                ),
                event_hooks={"request": [self._on_request]},
            )
        return self._client

    async def _sealed(self, body: Any, path: str) -> Any:
        """``body`` as it may leave this machine: every place in the code
        encrypted with the repository's key, every assertion approved with
        this machine's. ``ValueError`` where one cannot be."""
        if self.repository is None or body is None:
            return body
        m = _MODEL_PATH.search(path)

        def seal() -> Any:
            repository = self.repository()
            try:
                return seal_request(body, repository, unquote(m.group(1)) if m else "")
            except ValueError as e:
                raise ValueError(
                    f"{e}. Nothing was sent. (The repository is {repository.root}; "
                    "MIPITI_PROJECT_ROOT names another.)") from e
        return await asyncio.to_thread(seal)

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    # ------------------------------------------------------------------
    # Internal helpers (return raw data)
    # ------------------------------------------------------------------

    async def _get(self, path: str, **kwargs: Any) -> Any:
        resp = await self._get_client().get(path, **kwargs)
        resp.raise_for_status()
        return resp.json()

    async def _request_with_idempotency(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Any = None,
        as_is: bool = False,
    ) -> httpx.Response:
        """Send a mutating HTTP request with an Idempotency-Key header and
        automatic retry on transient errors.

        The body and the query leave encrypted (``_sealed``), unless they are
        ``as_is``: an archive the platform itself wrote.

        A fresh UUID is generated once per logical call. All retry attempts
        within this call reuse the same key so the server-side idempotency
        cache safely deduplicates them. Retries fire on connect errors, read
        errors, write errors, pool timeouts, and 502/503/504 status codes,
        with backoff intervals 0.5s / 1s / 2s. A read timeout is never
        retried: the write may still land.

        Every write asks to be answered as a job (``Prefer: respond-async``);
        one the API answers so is polled to its end (``_settle_job``) and the
        response returned is the job's answer as the route would have sent it.

        The `json` keyword matches httpx's own API so this helper feels like
        the thin wrapper that it is.
        """
        idem_key = str(uuid.uuid4())
        headers = {"Idempotency-Key": idem_key, PREFER_HEADER: RESPOND_ASYNC}
        cited = _evidence.get()
        if cited:
            if json is None:
                json = {}
            if not isinstance(json, dict) or method == "DELETE":
                raise ValueError(f"{method} {path} has no JSON object body to carry evidence in")
            json = {**json, CITATIONS_FIELD: cited}
        if not as_is:
            json = await self._sealed(json, path)
            params = await self._sealed(params or None, path)
        client = self._get_client()
        last_exc: Exception | None = None
        for attempt in range(len(_RETRY_BACKOFFS) + 1):
            try:
                if method == "POST":
                    resp = await client.post(path, json=json, params=params, headers=headers)
                elif method == "PATCH":
                    resp = await client.patch(path, json=json, params=params, headers=headers)
                elif method == "PUT":
                    resp = await client.put(path, json=json, params=params, headers=headers)
                elif method == "DELETE":
                    # httpx's ``delete`` takes no body.
                    resp = await client.request("DELETE", path, json=json, params=params,
                                                headers=headers)
                else:
                    raise ValueError(f"Unsupported method for idempotent retry: {method}")
            except _TRANSIENT_EXCEPTIONS as exc:
                last_exc = exc
                if attempt >= len(_RETRY_BACKOFFS):
                    raise
                await asyncio.sleep(_RETRY_BACKOFFS[attempt])
                continue
            # Retry transient server errors
            if resp.status_code in _TRANSIENT_STATUS_CODES and attempt < len(_RETRY_BACKOFFS):
                await asyncio.sleep(_RETRY_BACKOFFS[attempt])
                continue
            if _answered_as_job(resp):
                return await self._settle_job(resp)
            return resp
        # Unreachable: either we returned, raised, or exhausted retries above
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("Idempotent request retry exhausted without resolution")

    async def _settle_job(self, accepted: httpx.Response) -> httpx.Response:
        """The answer of the write ``accepted`` started as a job, as the route
        would have sent it in the request: the job's result with status 200,
        or, where the write was refused, the refusal's status and detail
        (``{"refused": true, "http_status", "detail"}``), so each method reads
        it as it reads the route's own answer. Raises where the job failed or
        the wait ended first (``JobNotFinished``)."""
        job_id = str((accepted.json() or {}).get("job_id") or "")
        if not job_id:
            raise RuntimeError(f"{accepted.request.method} {accepted.request.url.path} "
                               "was answered as a job with no job_id")
        result = await (self.job_waiter or self._poll_job)(job_id)
        if isinstance(result, dict) and result.get("refused") is True:
            return httpx.Response(int(result.get("http_status") or 500),
                                  json={"detail": result.get("detail")},
                                  request=accepted.request)
        return httpx.Response(200, json=result, request=accepted.request)

    async def _poll_job(self, job_id: str) -> Any:
        """The client's own waiter: polls ``job_id`` to its end, its result;
        raises where it failed, ``JobNotFinished`` past ``JOB_WAIT_SECONDS``."""
        deadline = time.monotonic() + JOB_WAIT_SECONDS
        while True:
            data = await self.get_operation(job_id)
            status = data.get("status")
            if status == "completed":
                return data.get("result", {})
            if status == "failed":
                raise RuntimeError(data.get("error") or f"job {job_id} failed")
            if time.monotonic() > deadline:
                raise JobNotFinished(
                    f"job {job_id} was still running after {JOB_WAIT_SECONDS:.0f}s; it goes "
                    "on and may still land. Read the model before sending the write again.")
            await asyncio.sleep(float(data.get("poll_after_seconds", 3)))

    async def _post(self, path: str, body: dict | None = None, **kwargs: Any) -> Any:
        params = kwargs.pop("params", None)
        as_is = kwargs.pop("as_is", False)
        if kwargs:
            raise TypeError(f"Unexpected kwargs for _post: {list(kwargs)}")
        resp = await self._request_with_idempotency("POST", path, json=body, params=params,
                                                    as_is=as_is)
        resp.raise_for_status()
        return resp.json()

    async def _patch(self, path: str, body: dict | None = None, **kwargs: Any) -> Any:
        params = kwargs.pop("params", None)
        if kwargs:
            raise TypeError(f"Unexpected kwargs for _patch: {list(kwargs)}")
        resp = await self._request_with_idempotency("PATCH", path, json=body, params=params)
        resp.raise_for_status()
        return resp.json()

    async def _put(self, path: str, body: dict, **kwargs: Any) -> Any:
        params = kwargs.pop("params", None)
        if kwargs:
            raise TypeError(f"Unexpected kwargs for _put: {list(kwargs)}")
        resp = await self._request_with_idempotency("PUT", path, json=body, params=params)
        resp.raise_for_status()
        return resp.json()

    async def _delete(self, path: str, body: dict | None = None, **kwargs: Any) -> Any:
        params = kwargs.pop("params", None)
        if kwargs:
            raise TypeError(f"Unexpected kwargs for _delete: {list(kwargs)}")
        resp = await self._request_with_idempotency("DELETE", path, json=body, params=params)
        resp.raise_for_status()
        if resp.status_code == 204:
            return None
        return resp.json()

    # ------------------------------------------------------------------
    # SSE stream consumer (generate / refine / query)
    # ------------------------------------------------------------------

    async def _stream_model(
        self,
        messages: list[dict[str, str]],
        model_id: str | None = None,
        force_generate: bool = False,
        parent_id: str | None = None,
        on_progress: ProgressCallback | None = None,
        provenance: dict[str, Any] | None = None,
        intent: str | None = None,
        resume: bool = False,
        resume_job: str | None = None,
    ) -> dict[str, Any]:
        """POST /api/model/stream, consume SSE events, return final payload.

        ``intent`` (``generate`` / ``refine`` / ``query``) names what the
        caller asks for, so it is never classified from the message.
        ``resume`` asks to generate the model ``model_id`` names from its
        behavioural model; the API refuses it, never reading it as a new
        generation, when that model does not await its first generation.
        ``resume_job`` resumes the run of that job, which stopped at its
        payer's balance or its approved figure: the request must be the one
        that stopped, and the calls it made are not paid for again.

        An ``error`` event raises :class:`StreamStopped` carrying the event
        whole, so a stop's job, figures and resume are not lost.

        A refusal before the stream starts (the API answers with an error
        status, not an event stream) raises ``httpx.HTTPStatusError`` with
        the API's detail.

        Return shape is one of:
        - the ``result`` event (``"type": "result"``): a model was written
        - the ``chat_response`` event (``"type": "chat_response"``): the
          answer is prose and nothing was written, as for a question, or a
          targeted refine that could not apply
        - ``{"similar_models": [...]}`` when the backend short-circuits
          generation because the feature description matches existing
          models in the workspace. Caller can retry with
          ``force_generate=True`` or pick a candidate to refine
          instead.
        """
        body: dict[str, Any] = {"messages": messages}
        if intent:
            body["intent"] = intent
        if model_id:
            body["model_id"] = model_id
        if force_generate:
            body["force_generate"] = True
        if parent_id:
            body["parent_id"] = parent_id
        if provenance:
            body["provenance"] = provenance
        if resume:
            body["resume"] = True
        if resume_job:
            body["resume_job"] = resume_job
        body = await self._sealed(body, "")

        # Generate a fresh Idempotency-Key for this stream request. The
        # streaming endpoint handles caching directly (the global middleware
        # excludes /api/model/stream). On retry within the cache TTL, the
        # server replays the captured SSE bytes verbatim.
        idem_key = str(uuid.uuid4())

        client = self._get_client()
        result_data: dict[str, Any] | None = None
        chat_data: dict[str, Any] | None = None
        similar_data: dict[str, Any] | None = None

        async with aconnect_sse(
            client, "POST", "/api/model/stream", json=body,
            headers={"Idempotency-Key": idem_key},
        ) as event_source:
            response = event_source.response
            if response.status_code >= 400:
                # Refused before any event: the body is the API's detail.
                await response.aread()
                response.raise_for_status()
            async for sse in event_source.aiter_sse():
                event_type = sse.event
                if event_type == "step_start":
                    if on_progress:
                        data = json.loads(sse.data)
                        step = data.get("step", 0)
                        total = data.get("total_steps", 5)
                        title = data.get("title", "")
                        await on_progress(step - 1, total, title)
                elif event_type == "step_progress":
                    if on_progress:
                        data = json.loads(sse.data)
                        step = data.get("step", 0)
                        total = data.get("total_steps", 5)
                        sub = data.get("sub_step", 0)
                        sub_total = data.get("sub_total", 1)
                        detail = data.get("detail", "")
                        await on_progress(
                            step - 1 + (sub - 1) / sub_total, total, detail,
                        )
                elif event_type == "result":
                    result_data = json.loads(sse.data)
                elif event_type == "chat_response":
                    chat_data = json.loads(sse.data)
                elif event_type == "similar_models":
                    # Backend short-circuited: the feature description
                    # overlaps existing model(s) in the workspace.
                    # Caller retries with force_generate=True or
                    # refines a candidate. Stream closes after this
                    # event — there is no subsequent `result`.
                    similar_data = json.loads(sse.data)
                elif event_type == "error":
                    data = json.loads(sse.data)
                    raise StreamStopped(data if isinstance(data, dict) else {})

        if chat_data:
            return chat_data
        if similar_data:
            # Normalize: tool callers look for this key.
            models = similar_data.get("models") or []
            return {"similar_models": list(models)}
        if result_data:
            return result_data
        raise RuntimeError("Stream ended without a result or response event")

    # ------------------------------------------------------------------
    # Threat Model CRUD
    # ------------------------------------------------------------------

    async def generate_threat_model(
        self,
        feature_description: str,
        force_generate: bool = False,
        parent_id: str | None = None,
        on_progress: ProgressCallback | None = None,
        provenance: dict[str, Any] | None = None,
        resume_job: str | None = None,
    ) -> GenerateResult | ChatResponse | dict:
        """``resume_job``: resume the generation of that job, stopped at its
        payer's balance or its approved figure, sent with the same
        description and settings.

        Returns a ``GenerateResult`` on normal generation, OR a raw
        ``{"similar_models": [{id, title, reason}, ...]}`` dict when
        the backend short-circuited because similar models already
        exist in the workspace. Pass ``force_generate=True`` to skip
        the similarity check and force a new generation. A
        ``ChatResponse`` is a generation that wrote no inventory: one
        carrying ``needs_answers`` (``{model_id, version, questions}``)
        stopped on questions only the description's owner can answer and
        saved the model holding the description, one carrying
        ``extracting`` saved the model and extracts its behaviour in the
        background; any other means the backend answered in prose and wrote
        nothing (a backend that does not take the named intent can). Such a
        model is generated later with ``generate_from_behavioural_model``.

        When ``parent_id`` is provided, the backend wires the new model
        under that parent on the recursive composition tree, so it
        inherits topology and participates in delta / inherited-credit
        composition.

        When ``provenance`` is provided it is sent as the ``provenance``
        key of the request body (``{kind, repo_url, commit_sha, ref,
        source_ref, source_url}``) so the model records where its
        description came from at creation time. ``None`` omits the key.
        """
        data = await self._stream_model(
            [{"role": "user", "content": feature_description}],
            force_generate=force_generate,
            parent_id=parent_id,
            on_progress=on_progress,
            provenance=provenance,
            intent="generate",
            resume_job=resume_job,
        )
        if isinstance(data, dict) and "similar_models" in data:
            return data
        return self._stream_answer(data)

    async def generate_from_behavioural_model(
        self,
        model_id: str,
        on_progress: ProgressCallback | None = None,
        resume_job: str | None = None,
    ) -> GenerateResult | ChatResponse | dict:
        """Generate the threat model of ``model_id``, a model awaiting its
        first generation, from its stored description and the answers to its
        behavioural model's questions: POST /api/model/stream with
        ``intent: "generate"``, ``model_id`` and ``resume: true``. It takes no
        description. Saves the model's next version and returns a
        ``GenerateResult``; a ``ChatResponse`` carrying ``needs_answers`` when
        it stopped on questions. ``resume_job``: resume the generation of that
        job, stopped at its payer's balance or its approved figure.

        A refusal is an answer, not an error: 409 (the model does not await
        its first generation, ``not_awaiting_generation``, or another
        generation of it is in flight, ``generation_in_progress``) comes back
        as ``{"generated": False, "http_status": 409, **detail}``. Any other
        failure raises, the 404 of a model that is not there included."""
        # The API's replay cache keys a stream request by its last message,
        # its workspace, its parent and the model it names, so a resume never
        # replays another model's, while a retry of this one replays its own.
        # The message names the model too, so the request reads the same in
        # any record of it.
        try:
            data = await self._stream_model(
                [{"role": "user", "content": self._resume_message(model_id)}],
                model_id=model_id,
                on_progress=on_progress,
                intent="generate",
                resume=True,
                resume_job=resume_job,
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 409:
                return {"generated": False, "http_status": 409,
                        **self._refusal(exc.response)}
            raise
        return self._stream_answer(data)

    @staticmethod
    def _resume_message(model_id: str) -> str:
        return f"Generate the threat model of model {model_id} from its behavioural model."

    async def estimate_generation(
        self,
        feature_description: str = "",
        *,
        model_id: str = "",
        force_generate: bool = False,
        parent_id: str | None = None,
    ) -> dict:
        """What a generation would cost, and the figures the run would be held
        to: POST /api/model/stream with ``estimate_only=true``, of a new model
        from ``feature_description``, or of ``model_id``, a model awaiting its
        first generation. Nothing is called or written. A 409 comes back as
        :meth:`generate_from_behavioural_model` returns one."""
        body: dict[str, Any] = {
            "messages": [{"role": "user", "content": (
                self._resume_message(model_id) if model_id else feature_description)}],
            "intent": "generate",
        }
        if model_id:
            body.update(model_id=model_id, resume=True)
        if force_generate:
            body["force_generate"] = True
        if parent_id:
            body["parent_id"] = parent_id
        try:
            return await self._post("/api/model/stream", body,
                                    params={"estimate_only": "true"})
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 409:
                return {"generated": False, "http_status": 409,
                        **self._refusal(exc.response)}
            raise

    async def refine_threat_model(
        self,
        model_id: str,
        instruction: str,
        on_progress: ProgressCallback | None = None,
        resume_job: str | None = None,
    ) -> GenerateResult | ChatResponse:
        """A ``GenerateResult`` when the refine wrote a version; a
        ``ChatResponse`` when it answered in prose and wrote nothing (a
        targeted change naming an entity the model does not have).
        ``resume_job``: resume the refine of that job, stopped at its payer's
        balance or its approved figure, sent with the same instruction."""
        data = await self._stream_model(
            [{"role": "user", "content": instruction}],
            model_id=model_id,
            on_progress=on_progress,
            intent="refine",
            resume_job=resume_job,
        )
        return self._stream_answer(data)

    async def estimate_refine(self, model_id: str, instruction: str) -> dict:
        """What refining ``model_id`` by ``instruction`` would cost, and the
        figures the run would be held to: POST /api/model/stream with
        ``estimate_only=true``. Nothing is called or written."""
        return await self._post(
            "/api/model/stream",
            {"messages": [{"role": "user", "content": instruction}],
             "model_id": model_id, "intent": "refine"},
            params={"estimate_only": "true"},
        )

    async def list_held_runs(self) -> dict:
        """The runs the caller pays for that stopped at the figure approved
        for them: GET /api/held-runs."""
        return await self._get("/api/held-runs")

    async def extend_held_run(self, job_id: str, credits: float | None = None,
                              estimate_only: bool = False) -> dict:
        """Approve ``credits`` more (the proposed amount when None) for the
        held run ``job_id``: POST /api/held-runs/{job_id}/extend.
        ``estimate_only`` answers what would be approved and changes
        nothing."""
        return await self._post(
            f"/api/held-runs/{_seg(job_id)}/extend",
            {} if credits is None else {"credits": credits},
            params={"estimate_only": "true"} if estimate_only else None,
        )

    async def query_threat_model(
        self, model_id: str, question: str,
    ) -> ChatResponse | GenerateResult:
        """A ``ChatResponse``. A ``GenerateResult`` means the backend did not
        take the named intent and changed the model instead."""
        data = await self._stream_model(
            [{"role": "user", "content": question}],
            model_id=model_id,
            intent="query",
        )
        return self._stream_answer(data)

    @staticmethod
    def _stream_answer(data: dict) -> GenerateResult | ChatResponse:
        """The stream's final event, typed by what it is."""
        if isinstance(data, dict) and data.get("type") == "chat_response":
            return ChatResponse.model_validate(data)
        return GenerateResult.model_validate(data)

    async def list_models(
        self, source: str = "", include: str = "",
    ) -> list[ModelSummary]:
        params: dict[str, Any] = {}
        if source:
            params["source"] = source
        if include:
            params["include"] = include
        data = await self._get("/api/models", params=params)
        return [ModelSummary.model_validate(m) for m in data]

    async def get_model(
        self, model_id: str, version: int | None = None, include: str = "",
    ) -> ThreatModel:
        """The model, or one version of it. ``include`` names extra fields
        the latest read inlines (``inventory_completeness``); a version read
        takes none, so the two are not combined."""
        if version is not None:
            if include:
                raise ValueError("include applies to the latest version only")
            data = await self._get(f"/api/models/{_seg(model_id)}/versions/{_seg(version)}")
        else:
            params = {"include": include} if include else None
            data = await self._get(f"/api/models/{_seg(model_id)}", params=params)
        return ThreatModel.model_validate(data)

    async def rename_model(self, model_id: str, name: str) -> RenameResult:
        data = await self._patch(f"/api/models/{_seg(model_id)}", {"title": name})
        return RenameResult.model_validate(data)

    async def set_parent(
        self, model_id: str, parent_id: str | None,
    ) -> dict:
        """Set (or clear) a model's parent on the recursive composition tree.

        Calls ``PUT /api/models/{model_id}/parent``. ``parent_id=None``
        clears the parent. The backend rejects a cycle (409) and an
        over-deep chain (400). The parent edge is relationship metadata, so
        the model keeps its version. Returns ``{model_id, parent_id,
        children}``.
        """
        return await self._put(
            f"/api/models/{_seg(model_id)}/parent",
            {"parent_id": parent_id},
        )

    async def delete_model(self, model_id: str) -> None:
        await self._delete(f"/api/models/{_seg(model_id)}")

    # --- Reliance / delegation (Foundation primitive) ---

    async def declare_foundation(
        self,
        model_id: str,
        provides: list[dict],
        visibility: str = "workspace",
    ) -> dict:
        """Mark a model as a shared foundation advertising providable controls.

        Calls ``PUT /api/models/{model_id}/foundation``.
        """
        return await self._put(
            f"/api/models/{_seg(model_id)}/foundation",
            {"provides": provides, "visibility": visibility},
        )

    async def list_reliance(self, model_id: str) -> dict:
        """List cross-model dependency edges for a model (as consumer + provider)."""
        return await self._get(f"/api/models/{_seg(model_id)}/reliance")

    async def create_reliance(
        self,
        model_id: str,
        provider_model_id: str,
        provider_control_id: str,
        mode: str,
        source_objective_id: str = "",
        source_control_id: str = "",
    ) -> dict:
        """Declare a cross-model dependency on a provider control.

        Calls ``POST /api/models/{model_id}/reliance``.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/reliance",
            {
                "provider_model_id": provider_model_id,
                "provider_control_id": provider_control_id,
                "mode": mode,
                "source_objective_id": source_objective_id,
                "source_control_id": source_control_id,
            },
        )

    async def confirm_reliance(
        self, edge_id: str, accept_partial_as_relied_upon: bool = False,
    ) -> dict:
        """Promote a draft reliance edge to active (post-validation gate)."""
        return await self._post(
            f"/api/reliance/{_seg(edge_id)}/confirm",
            {"accept_partial_as_relied_upon": accept_partial_as_relied_upon},
        )

    async def delete_reliance(self, edge_id: str) -> None:
        await self._delete(f"/api/reliance/{_seg(edge_id)}")

    async def propose_attach_foundation(
        self, model_id: str, foundation_model_id: str,
    ) -> dict:
        """Propose delegations from a consumer to a foundation (read-only)."""
        return await self._get(
            f"/api/models/{_seg(model_id)}/attach-foundation/{_seg(foundation_model_id)}/proposals",
        )

    async def attach_foundation(
        self, model_id: str, foundation_model_id: str, selections: list[dict],
    ) -> dict:
        """Create draft delegation edges for the selected (objective, control) pairs."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/attach-foundation",
            {"foundation_model_id": foundation_model_id, "selections": selections},
        )

    # --- Tags (Affiliation primitive — overlapping model grouping) ---

    async def list_tags(self) -> dict:
        """List the workspace's tags."""
        return await self._get("/api/tags")

    async def get_tag(self, tag_id: str) -> dict:
        """One tag with its member model ids."""
        return await self._get(f"/api/tags/{_seg(tag_id)}")

    async def create_tag(
        self, name: str, description: str = "", model_ids: list[str] | None = None,
    ) -> dict:
        """Create a tag, optionally seeding it with member models."""
        return await self._post(
            "/api/tags",
            {"name": name, "description": description, "model_ids": model_ids or []},
        )

    async def delete_tag(self, tag_id: str) -> None:
        await self._delete(f"/api/tags/{_seg(tag_id)}")

    async def add_model_to_tag(self, tag_id: str, model_id: str) -> dict:
        return await self._post(
            f"/api/tags/{_seg(tag_id)}/models", {"model_id": model_id},
        )

    async def remove_model_from_tag(self, tag_id: str, model_id: str) -> None:
        await self._delete(f"/api/tags/{_seg(tag_id)}/models/{_seg(model_id)}")

    async def list_model_tags(self, model_id: str) -> dict:
        """List every tag a model belongs to (overlapping)."""
        return await self._get(f"/api/models/{_seg(model_id)}/tags")

    async def get_tag_risk_view(self, tag_id: str) -> dict:
        """Aggregate per-CO risk rows across a tag's member models."""
        return await self._get(f"/api/tags/{_seg(tag_id)}/risk-view")

    async def get_tag_dependencies(self, tag_id: str) -> dict:
        """The reliance edges among a tag's member models."""
        return await self._get(f"/api/tags/{_seg(tag_id)}/dependencies")

    async def select_tag_compliance_frameworks(
        self, tag_id: str, framework_ids: list[str],
    ) -> dict:
        """Select compliance frameworks for a tag, propagating them to its members."""
        return await self._post(
            f"/api/tags/{_seg(tag_id)}/compliance/frameworks",
            {"framework_ids": framework_ids},
        )

    async def get_tag_compliance_report(
        self, tag_id: str, framework_id: str, level: int = 0,
    ) -> dict:
        """Cross-model compliance report scoped to a tag's members."""
        return await self._get(
            f"/api/tags/{_seg(tag_id)}/compliance/{_seg(framework_id)}/report",
            params={"level": level},
        )

    async def export_tag(self, tag_id: str, fmt: str = "html") -> str:
        """Fetch the signed auditor report (HTML) for a tag. Returns the body text."""
        resp = await self._get_client().get(
            f"/api/tags/{_seg(tag_id)}/export", params={"format": fmt},
        )
        resp.raise_for_status()
        return resp.text

    async def start_export_model(self, model_id: str, fmt: str = "csv") -> str:
        """Kick off an async export job and return its job_id.

        The backend returns ``{"job_id": ...}`` immediately; callers poll
        ``get_operation(job_id)`` and fetch bytes via
        ``fetch_operation_result(job_id)`` once status is "completed".
        """
        data = await self._get(
            f"/api/models/{_seg(model_id)}/export", params={"format": fmt},
        )
        return str(data["job_id"])

    async def start_export_model_full(self, model_id: str) -> str:
        """Kick off an async full-archive export job; return job_id."""
        data = await self._get(f"/api/models/{_seg(model_id)}/export/full")
        return str(data["job_id"])

    async def fetch_operation_result(self, job_id: str) -> bytes:
        """Fetch the file bytes of a completed background job.

        The server's ``/api/operations/{job_id}/result`` endpoint decodes
        the base64-encoded payload from ``job.result`` and streams it
        with the original Content-Type. Callers are expected to have
        already polled ``get_operation`` until status="completed".
        """
        resp = await self._get_client().get(f"/api/operations/{_seg(job_id)}/result")
        resp.raise_for_status()
        return resp.content

    async def import_model_full(self, envelope: dict, workspace_id: str) -> dict:
        """Import an audit archive envelope into the target workspace.

        Returns ``{"model_id": "<new id>", "judgement": {...}}``: the
        estimate of judging the imported model, which the import does not
        queue. The caller must have write access to the target workspace;
        title collisions auto-suffix on the server.
        """
        return await self._post(
            "/api/models/import",
            {"envelope": envelope, "workspace_id": workspace_id}, as_is=True,
        )

    async def get_import_place(self) -> dict:
        """The platform's place for a person to import an audit archive in
        the app (``GET /api/models/import``): ``{"where": <words for the
        person>, "url": <a link that opens the app there>}``.

        Raises ``ValueError`` when the answer holds no such place: an empty
        one would leave the agent nothing to give the person."""
        answer = await self._get("/api/models/import")
        place = answer.get("import_in_app") if isinstance(answer, dict) else None
        if not (isinstance(place, dict)
                and all(isinstance(place.get(k), str) and place[k].strip()
                        for k in ("where", "url"))):
            raise ValueError(f"The platform named no import place: {answer!r}")
        return {"where": place["where"], "url": place["url"]}

    # ------------------------------------------------------------------
    # Controls
    # ------------------------------------------------------------------

    async def get_controls(
        self, model_id: str, include_deleted: bool = False,
        include_orphaned: bool = False,
        control_id: str = "", status: str = "", co_id: str = "",
        component_id: str = "",
        offset: int = 0, limit: int = 0, summary_only: bool = False,
        include_need: bool = False,
    ) -> ControlsResponse | ControlSummariesResponse:
        params: dict[str, Any] = {}
        if include_need:
            params["include_need"] = "true"
        if include_deleted:
            params["include_deleted"] = "true"
        if include_orphaned:
            params["include_orphaned"] = "true"
        if summary_only:
            params["summary_only"] = "true"
        if control_id:
            params["control_id"] = control_id
        if status:
            params["status"] = status
        if co_id:
            params["co_id"] = co_id
        if component_id:
            params["component_id"] = component_id
        if offset:
            params["offset"] = offset
        if limit:
            params["limit"] = limit
        data = await self._get(f"/api/models/{_seg(model_id)}/controls", params=params)
        if summary_only:
            return ControlSummariesResponse.model_validate(data)
        return ControlsResponse.model_validate(data)

    async def get_control_generation_status(self, model_id: str) -> dict:
        """Async control-generation status for a model — the poll target after
        generate/refine returns ``controls_status`` other than complete."""
        return await self._get(f"/api/models/{_seg(model_id)}/controls/status")

    async def pause_control_generation(self, model_id: str) -> dict:
        """Pause the model's background control generation.

        ``409 not_running`` (nothing to pause) is an answer, not an error: it
        comes back as ``{"paused": False, "http_status": 409, **detail}`` so a
        caller can relay it. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/pause")
        if resp.status_code == 409:
            try:
                detail = resp.json().get("detail", {})
            except ValueError:
                detail = {}
            if not isinstance(detail, dict):
                detail = {"message": str(detail)}
            return {"paused": False, "http_status": 409, **detail}
        resp.raise_for_status()
        return {"paused": True, **resp.json()}

    async def resume_control_generation(self, model_id: str) -> dict:
        """Resume control generation that was paused, or retry one a service
        outage stopped.

        A refusal is an answer, not an error: 503 (the service is still
        unavailable) and 409 (a retry was just tried, or nothing is paused)
        come back as ``{"resumed": False, "http_status": ..., **detail}`` so a
        caller can relay them. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/resume")
        if resp.status_code in (409, 503):
            try:
                detail = resp.json().get("detail", {})
            except ValueError:
                detail = {}
            if not isinstance(detail, dict):
                detail = {"message": str(detail)}
            return {"resumed": False, "http_status": resp.status_code, **detail}
        resp.raise_for_status()
        return resp.json()

    @staticmethod
    def _refusal(resp: httpx.Response) -> dict:
        """The ``detail`` of a refusal, as a dict a caller can relay."""
        try:
            detail = resp.json().get("detail", {})
        except ValueError:
            detail = {}
        if not isinstance(detail, dict):
            detail = {"message": str(detail)}
        return detail

    async def strengthen_controls(
        self,
        model_id: str,
        co_ids: list[str] | None = None,
        confirm_estimate: bool = False,
        model_version: int | None = None,
        set_revision: int | None = None,
    ) -> dict:
        """Estimate, and with ``confirm_estimate`` start, a strengthening of
        the model's controls. A confirmation names the ``model_version`` and
        ``set_revision`` the estimate answer reported; each is sent only when
        given.

        A refusal is an answer, not an error: 409 (a build holds the model, or
        the model changed since the estimate) and 402 (the balance cannot
        cover the estimate) come back as ``{"started": False, "http_status":
        ..., **detail}`` so a caller can relay them. Any other failure
        raises."""
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if co_ids:
            body["co_ids"] = list(co_ids)
        if model_version is not None:
            body["model_version"] = int(model_version)
        if set_revision is not None:
            body["set_revision"] = int(set_revision)
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/strengthen", json=body)
        if resp.status_code in (402, 409):
            return {"started": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        data = resp.json()
        return {"started": bool(data.get("confirmed")), **data}

    async def start_control_build(
        self,
        model_id: str,
        model_version: int | None = None,
        set_revision: int | None = None,
        confirm_estimate: bool = False,
        scope_revision: str | None = None,
        objective_ids: list[str] | None = None,
        strengthen: bool = False,
        accept_provisional_scope: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/controls/build.

        Without ``confirm_estimate`` the proposed build and a fresh estimate
        come back and nothing starts. With it the build starts when
        ``model_version``, ``set_revision`` and ``scope_revision`` name the
        model, its controls and the objectives the build would author as they
        stand. ``objective_ids`` starts only those of the objectives the
        proposal would build. Each is sent only when given. ``strengthen``
        (sent only when true) builds and strengthens in one start: the
        estimate is the combined one, its strengthening part the cap the build
        never passes. ``accept_provisional_scope`` (sent only when true)
        starts a build its review refuses with 409 ``confirm_first``.

        A refusal is an answer, not an error: 400 (an objective named that the
        proposal would not build, or a build started whole), 404 (nothing
        proposed), 409 (the model changed since the review, or a build holds
        it) and 402 (the balance cannot cover the estimate) come back as
        ``{"started": False, "http_status": ..., **detail}``. Any other
        failure raises."""
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if model_version is not None:
            body["model_version"] = int(model_version)
        if set_revision is not None:
            body["set_revision"] = int(set_revision)
        if scope_revision is not None:
            body["scope_revision"] = str(scope_revision)
        if objective_ids is not None:
            body["objective_ids"] = [str(i) for i in objective_ids]
        if strengthen:
            body["strengthen"] = True
        if accept_provisional_scope:
            body["accept_provisional_scope"] = True
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/build", json=body)
        if resp.status_code in (400, 402, 404, 409):
            return {"started": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def discard_control_build(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/controls/discard.

        A refusal is an answer, not an error: 409 (the build is running, or
        nothing is held) comes back as ``{"discarded": False, "http_status":
        409, **detail}``. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/discard")
        if resp.status_code == 409:
            return {"discarded": False, "http_status": 409, **self._refusal(resp)}
        resp.raise_for_status()
        return {"discarded": True, **resp.json()}

    async def list_control_revisions(self, model_id: str, version: int = 0) -> dict:
        """GET /api/models/{model_id}/controls/revisions[?version=]."""
        params = {"version": version} if version else None
        return await self._get(
            f"/api/models/{_seg(model_id)}/controls/revisions", params=params)

    async def undo_control_change(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/controls/undo.

        A refusal is an answer, not an error: 409 (a build holds the model,
        nothing is left to undo, or a control the change touched has changed
        since) comes back as ``{"applied": False, "http_status": 409,
        **detail}``. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/undo")
        if resp.status_code == 409:
            return {"applied": False, "http_status": 409, **self._refusal(resp)}
        resp.raise_for_status()
        return {"applied": True, **resp.json()}

    async def revert_model_version(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/revert.

        A refusal is an answer, not an error: 409 (a build holds the model,
        or there is no earlier version) comes back as ``{"applied": False,
        "http_status": 409, **detail}``. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/revert")
        if resp.status_code == 409:
            return {"applied": False, "http_status": 409, **self._refusal(resp)}
        resp.raise_for_status()
        return {"applied": True, **resp.json()}

    async def judge_imported_controls(
        self, model_id: str, confirm_estimate: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/controls/imported/judge.

        Estimate, and with ``confirm_estimate`` queue, the judgement of the
        imported controls awaiting one. A refusal is an answer, not an error:
        402, 409 and 503 come back as ``{"confirmed": False, "queued": 0,
        "http_status": ..., **detail}``. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/controls/imported/judge",
            json={"confirm_estimate": bool(confirm_estimate)})
        if resp.status_code in (402, 409, 503):
            return {"confirmed": False, "queued": 0,
                    "http_status": resp.status_code, **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def regenerate_controls(
        self,
        model_id: str,
        mode: str = "batch",
        batch_size: int = 0,
        co_ids: list[str] | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/controls/regenerate.

        Proposes a regeneration and starts nothing: the answer carries the
        proposal (``status: "proposed"``). A 409 while a build holds the model
        raises."""
        body: dict = {"mode": mode}
        if batch_size > 0:
            body["batch_size"] = batch_size
        if co_ids is not None:
            body["co_ids"] = co_ids
        return await self._post(f"/api/models/{_seg(model_id)}/controls/regenerate", body)

    async def update_control_status(
        self,
        model_id: str,
        control_id: str,
        status: str,
        implementation_notes: str = "",
    ) -> Control:
        """PATCH /api/controls/{control_id}. Returns the updated control."""
        body: dict[str, Any] = {
            "status": status,
            "implementation_notes": implementation_notes,
        }
        data = await self._patch(
            f"/api/controls/{_seg(control_id)}",
            body,
            params={"model_id": model_id},
        )
        return Control.model_validate(data)

    async def start_refine_control(
        self,
        model_id: str,
        control_id: str,
        description: str,
        justification: str,
        codebase_findings: str = "",
    ) -> dict:
        """Kick off the AI-gated control refinement as a background job.

        The refinement re-evaluates whether every mapped control objective is
        still satisfied (a strong-LLM call that scales with the control's CO
        fan-out), so it runs as a job — POSTs the ``-job`` endpoint and returns
        ``{"job_id": ...}`` to poll rather than holding a synchronous request the
        MCP transport would drop. The job result is the response envelope
        (accepted refinement, or ``{accepted: false, reason, per_co}`` on
        semantic rejection).
        """
        body: dict[str, str] = {"justification": justification}
        if description:
            body["description"] = description
        if codebase_findings:
            body["codebase_findings"] = codebase_findings
        return await self._post(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/refine-job", body,
        )

    async def remap_control(
        self,
        model_id: str,
        control_id: str,
        co_ids: list[str],
        change_reason: str,
    ) -> dict:
        """Mechanical (non-AI-gated) remap of a control's CO mappings.

        Distinct from refine_control (AI-gated description edit).
        Rejects target co_ids that are tombstoned (removed=True) or
        do not exist on the model.
        """
        body: dict[str, Any] = {
            "co_ids": list(co_ids),
            "change_reason": change_reason,
        }
        resp = await self._request_with_idempotency(
            "PATCH",
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/co-mapping",
            json=body,
        )
        resp.raise_for_status()
        return resp.json()

    async def apply_control_changeset(
        self,
        model_id: str,
        ops: list[dict],
        change_reason: str,
    ) -> dict:
        """Apply a batch of control operations atomically as one transaction.

        Ops (remap / delete / add / set_groups) all commit together or not at
        all. Mapping-only — never re-authors a control's description, so kept or
        reused controls keep their status, evidence, and assertions. The orphan
        guard is evaluated on the final post-changeset state, so a delete paired
        with a covering remap/add in the same batch is allowed.
        """
        body: dict[str, Any] = {
            "ops": list(ops),
            "change_reason": change_reason,
        }
        resp = await self._request_with_idempotency(
            "POST",
            f"/api/models/{_seg(model_id)}/controls/changeset",
            json=body,
        )
        resp.raise_for_status()
        return resp.json()

    async def assign_control_to_components(
        self,
        model_id: str,
        control_id: str,
        component_ids: list[str],
        change_reason: str,
    ) -> dict:
        """Replace the control's component scope with the supplied list.

        Empty list → unscoped (visible to every coding agent regardless
        of repo). Single-element list → standard per-component scope.
        Multi-element list → cross-cutting control spanning multiple
        components.

        Validates that every supplied component_id exists on the model.
        """
        body: dict[str, Any] = {
            "component_ids": list(component_ids),
            "change_reason": change_reason,
        }
        resp = await self._request_with_idempotency(
            "PATCH",
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/components",
            json=body,
        )
        resp.raise_for_status()
        return resp.json()

    async def assign_asset_to_components(
        self,
        model_id: str,
        asset_id: str,
        component_ids: list[str],
        change_reason: str,
    ) -> dict:
        """Replace an asset's component scope with the supplied list.

        Mirror of ``assign_control_to_components`` for assets. Empty
        list → unscoped (no explicit code-ownership binding); single
        element → standard case; multi-element → multi-instance asset
        flowing through several components (e.g., a session token on
        client + cache + DB).

        Validates that every supplied component_id exists on the
        model. Mechanical, non-AI-gated.
        """
        body: dict[str, Any] = {
            "component_ids": list(component_ids),
            "change_reason": change_reason,
        }
        resp = await self._request_with_idempotency(
            "PATCH",
            f"/api/models/{_seg(model_id)}/assets/{_seg(asset_id)}/components",
            json=body,
        )
        resp.raise_for_status()
        return resp.json()

    async def model_coherence_report(
        self, model_id: str, co_id: str = "",
    ) -> dict:
        """Static-analysis report on coherence between the model's
        component declarations and the code-binding strings on its
        controls and assertions.

        Returns ``{model_id, model_version, components_count, findings,
        summary}``. ``findings`` is a list of warning records, each with
        ``type``, ``severity``, and a human-readable ``message``.

        When ``co_id`` is set, the server filters findings to those
        carrying that CO id and returns 404 if the CO doesn't exist.
        """
        params = {"co_id": co_id} if co_id else None
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/coherence", params=params,
        )
        resp.raise_for_status()
        return resp.json()

    async def model_reachability_verdicts(
        self, model_id: str, co_id: str = "",
    ) -> dict:
        """Composer verdicts for every live CO on the model.

        Pure derivation from the model's structural primitives; not
        persisted on the CO. Returns ``{model_id, model_version,
        verdicts}`` where each verdict carries ``co_id``, ``kind``
        ("reachable" | "unreachable" | "indeterminate"), ``reason``
        (structural label), ``narration``, and (when applicable)
        ``boundary_id`` / ``assumption_id``.

        When ``co_id`` is set, the server returns a single verdict
        (the composer is per-CO; the cross-CO loop is skipped). 404
        if the CO doesn't exist or is tombstoned.
        """
        params = {"co_id": co_id} if co_id else None
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/reachability", params=params,
        )
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Composition (recursive-tree effective model) — read-only.
    # Available only where the deployment enables composition. Where it
    # does not, each endpoint returns a stable empty body with
    # ``flag_enabled: false`` so callers can render a disabled state
    # without a separate code path.
    # ------------------------------------------------------------------

    async def composition_index(self, model_id: str) -> dict:
        """Composition index — counts + tree metadata + structural warnings.

        Cheapest fetch (~1-2KB). Returns ``{model_id, model_version,
        flag_enabled, tree: {parent_id, ancestor_chain, depth, child_ids},
        counts: {entities, control_objectives, reconciliation_candidates},
        warnings}``.
        """
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition",
        )
        resp.raise_for_status()
        return resp.json()

    async def composition_entities(
        self,
        model_id: str,
        page: int = 1,
        page_size: int = 100,
        kind: str | None = None,
    ) -> dict:
        """Effective entity set (own ⊕ inherited) keyed by kind.

        Returns ``{model_id, flag_enabled, kinds: {trust_boundaries: [...],
        components: [...], assets: [...], attackers: [...], ...}, total,
        page, page_size}``. Each entry carries ``{kind, qualified_id,
        owner_model_id, owner_title, origin, entity}``.

        ``page`` / ``page_size`` paginate the entries (defaults
        ``page=1, page_size=100``). ``kind`` restricts to a single entity
        kind (e.g. ``"attackers"``).
        """
        params: dict[str, Any] = {"page": page, "page_size": page_size}
        if kind:
            params["kind"] = kind
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/entities",
            params=params,
        )
        resp.raise_for_status()
        return resp.json()

    async def composition_control_objectives(self, model_id: str) -> dict:
        """Effective control objectives with origin classification.

        Returns ``{model_id, flag_enabled, control_objectives: [{co_qid,
        asset_qid, attacker_qid, security_properties, origin}, ...]}``.
        """
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/control-objectives",
        )
        resp.raise_for_status()
        return resp.json()

    async def composition_coverage(
        self,
        model_id: str,
        page: int = 1,
        page_size: int = 100,
        origin: str | None = None,
    ) -> dict:
        """Effective coverage rollup with credited inheritance.

        Per CO: ``{co_qid, is_covered, own_credit, inherited_credit,
        contributing_controls: [{control_id, owner_model_id, origin,
        is_verified, mitigation_group}, ...]}``.

        ``page`` / ``page_size`` paginate the coverage rows (defaults
        ``page=1, page_size=100``). ``origin`` filters by contributing-
        control origin — one of ``"own" | "cross" | "inherited"``.
        """
        params: dict[str, Any] = {"page": page, "page_size": page_size}
        if origin:
            params["origin"] = origin
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/coverage",
            params=params,
        )
        resp.raise_for_status()
        return resp.json()

    async def composition_reachability(
        self,
        model_id: str,
        page: int = 1,
        page_size: int = 100,
        kind_filter: str | None = None,
    ) -> dict:
        """Per-CO reachability verdicts over the composed effective topology.

        Returns ``{model_id, flag_enabled, verdicts: [{co_qid, asset_qid,
        attacker_qid, kind, reason}, ...]}``.

        ``page`` / ``page_size`` paginate the verdicts (defaults
        ``page=1, page_size=100``). ``kind_filter`` restricts the result
        to one verdict kind — one of
        ``"reachable" | "unreachable" | "indeterminate"``. Named
        ``kind_filter`` (not ``kind``) to disambiguate from the verdict's
        own ``kind`` field.
        """
        params: dict[str, Any] = {"page": page, "page_size": page_size}
        if kind_filter:
            params["kind_filter"] = kind_filter
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/reachability",
            params=params,
        )
        resp.raise_for_status()
        return resp.json()

    async def composition_attack_paths(self, model_id: str) -> dict:
        """Effective AttackPath set + lifted suggestion compute.

        Returns ``{model_id, flag_enabled, effective_paths, lattice_positions,
        authored_paths, suggestions: {missing_path, dangling_path}}``.
        """
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/attack-paths",
        )
        resp.raise_for_status()
        return resp.json()

    async def composition_reconciliation(
        self, model_id: str, page: int = 1, page_size: int = 50,
    ) -> dict:
        """Reconciliation candidates with origin/heuristic tiers.

        Paginated. Returns ``{model_id, flag_enabled, total, tiers:
        {certain, heuristic}, page, page_size, candidates: [{kind, own_qid,
        inherited_qid, tier, reasons}, ...]}``.
        """
        params = {"page": page, "page_size": page_size}
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/reconciliation",
            params=params,
        )
        resp.raise_for_status()
        return resp.json()

    async def apply_certain_reconciliation_match(
        self,
        model_id: str,
        kind: str,
        own_qid: str,
        inherited_qid: str,
        confirm_heuristic: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/composition/reconciliation/apply-match.

        Mutating. Records that the descendant's own entity is the
        inherited one: the own entity stays in the model and the composed
        view leaves it out, so the inherited entity is canonical. The
        server re-validates the candidate against current live state.

        By default heuristic-tier matches are refused; pass
        ``confirm_heuristic=True`` to acknowledge the structural
        divergence and apply a heuristic-tier candidate anyway.

        Returns the post-mutation model envelope:
        ``{"model": <ThreatModel>, "controls_carried": int,
        "controls_orphaned": int, "orphaned_control_ids": [str, ...]}``.

        Errors: 400 if the candidate is stale, or heuristic-tier
        without ``confirm_heuristic``; 404 if the model is missing;
        503 if composition is disabled.
        """
        body: dict[str, Any] = {
            "kind": kind,
            "own_qid": own_qid,
            "inherited_qid": inherited_qid,
        }
        if confirm_heuristic:
            body["confirm_heuristic"] = True
        return await self._post(
            f"/api/models/{_seg(model_id)}/composition/reconciliation/apply-match",
            body,
        )

    async def reject_reconciliation_candidate(
        self,
        model_id: str,
        kind: str,
        own_qid: str,
        inherited_qid: str,
    ) -> dict:
        """POST /api/models/{model_id}/composition/reconciliation/reject.

        Records the operator's "these are NOT duplicates" decision at
        org scope. Idempotent on the natural key ``(model_id, kind,
        own_qid, inherited_qid)`` — re-rejecting an existing pair
        returns the same row. The candidate detector consults this
        store on subsequent reads, so the decision is durable across
        sessions and teammates.

        Does NOT bump model version (rejection is org state, not model
        state).

        Returns the persisted record::

            {"id": str, "model_id": str, "kind": str, "own_qid": str,
             "inherited_qid": str, "rejected_by": str,
             "rejected_at": <ISO-8601>}

        Errors: 400 if the body is missing fields; 404 if the model is
        missing; 503 if composition is disabled or the rejection store
        is not configured.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/composition/reconciliation/reject",
            {
                "kind": kind,
                "own_qid": own_qid,
                "inherited_qid": inherited_qid,
            },
        )

    async def unreject_reconciliation_candidate(
        self,
        model_id: str,
        rejection_id: str,
    ) -> dict:
        """DELETE /api/models/{model_id}/composition/reconciliation/reject/{rejection_id}.

        Removes a previously-persisted rejection by its surrogate id.
        The pair becomes eligible to surface in the active candidate
        queue again on the next read. Does NOT bump model version.

        Returns ``{"ok": True}`` on success.

        Errors: 404 if no rejection with that id exists on the model;
        503 if composition is disabled or the rejection store is not
        configured.
        """
        return await self._delete(
            f"/api/models/{_seg(model_id)}/composition/reconciliation/reject/{_seg(rejection_id)}",
        )

    async def list_reconciliation_rejections(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/composition/reconciliation/rejections.

        Lists persisted rejections for a model in ``rejected_at``
        ascending order. Used to render the "Rejected" section of the
        triage view and to surface unreject affordances.

        Returns ``{"model_id": str, "flag_enabled": bool, "rejections":
        [<rejection>, ...]}``. ``flag_enabled: false`` (with an empty
        list) where composition is not enabled; the same empty
        shape is returned with ``flag_enabled: true`` when the
        rejection store is not configured.
        """
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/reconciliation/rejections",
        )
        resp.raise_for_status()
        return resp.json()

    async def lift_composition_entity(
        self,
        model_id: str,
        kind: str,
        local_id_a: str,
        local_id_b: str,
        descendant_a_id: str,
        descendant_b_id: str,
        lca_model_id: str,
        *,
        lca_descendant_ids: list[str] | None = None,
        acknowledged_third_party_subtrees: list[str] | None = None,
        field_resolutions: dict[str, str] | None = None,
        attached_state_resolutions: dict[str, str] | None = None,
        skip_overapplication_gate: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/composition/lift.

        Promote a shared-anchor entity from two sibling descendants to
        their lowest common ancestor. The route's ``model_id`` is the
        operator's context model (the model whose composition view
        surfaced the candidate) — it doesn't have to be the LCA.

        The server re-detects conflicts against current live state and
        refuses if new conflicts surfaced that aren't covered by the
        operator's ``field_resolutions`` / ``attached_state_resolutions``.
        It also re-runs the over-application gate against the LCA's
        descendant set; pass ``skip_overapplication_gate=True`` after
        explicit operator acknowledgement.

        Returns ``{"lift_id": str, "lca_model": <ThreatModel>,
        "descendant_a_model": <ThreatModel>,
        "descendant_b_model": <ThreatModel>,
        "applied_migrations": [...], "lift_event": {...}}``. The
        ``lift_event`` block matches the structured activity payload the
        audit pack surfaces under ``lift_history``.

        Errors: 400 if required fields are missing, the kind isn't in
        ``{assets, attackers, components}``, no LCA exists, conflict
        resolutions are stale, or the lift itself is structurally
        refused; 404 if the route model or either source descendant is
        missing; 503 where composition is not enabled.
        """
        body: dict = {
            "kind": kind,
            "local_id_a": local_id_a,
            "local_id_b": local_id_b,
            "descendant_a_id": descendant_a_id,
            "descendant_b_id": descendant_b_id,
            "lca_model_id": lca_model_id,
        }
        if lca_descendant_ids is not None:
            body["lca_descendant_ids"] = list(lca_descendant_ids)
        if acknowledged_third_party_subtrees is not None:
            body["acknowledged_third_party_subtrees"] = list(
                acknowledged_third_party_subtrees,
            )
        if field_resolutions is not None:
            body["field_resolutions"] = dict(field_resolutions)
        if attached_state_resolutions is not None:
            body["attached_state_resolutions"] = dict(attached_state_resolutions)
        if skip_overapplication_gate:
            body["skip_overapplication_gate"] = True
        return await self._post(
            f"/api/models/{_seg(model_id)}/composition/lift",
            body,
        )

    async def split_composition_entity(
        self,
        model_id: str,
        kind: str,
        ancestor_local_id: str,
        target_descendants: list[str],
    ) -> dict:
        """POST /api/models/{model_id}/composition/split.

        Push an ancestor-owned entity to one or more descendants,
        soft-deleting the ancestor's copy. The route's ``model_id`` IS
        the ancestor (the entity being split lives on it).

        Each affected model (ancestor + every target descendant) bumps
        version and emits a generic ``model_refined`` activity event;
        the structured ``split_event`` block is emitted on the ancestor
        only.

        Returns ``{"split_id": str, "ancestor_model": <ThreatModel>,
        "descendant_models": [<ThreatModel>, ...],
        "applied_duplications": [...], "split_event": {...}}``. The
        ``split_event`` block matches the structured activity payload
        the audit pack surfaces under ``split_history``.

        Errors: 400 if required fields are missing, the kind isn't in
        ``{assets, attackers, components}``, or the split itself is
        structurally refused; 404 if the ancestor or any target
        descendant is missing; 503 where composition is not
        enabled.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/composition/split",
            {
                "kind": kind,
                "ancestor_local_id": ancestor_local_id,
                "target_descendants": list(target_descendants),
            },
        )

    async def preview_lift_undo(self, model_id: str, lift_id: str) -> dict:
        """GET /api/models/{model_id}/composition/lift/{lift_id}/undo/preview.

        Compute + return the inverse-plan summary OR the divergence
        refusal for a prior ``lift_applied`` event WITHOUT applying.
        Used by the confirmation flow so the operator sees what an
        undo would do before committing.

        Body shape: ``{"plan": <UndoPlan> | null, "refusal":
        <UndoRefusal> | null}`` — exactly one is non-null. The plan
        block carries the inverse state operations (tombstone /
        restore / CO rewrites) the apply step would commit; the
        refusal block carries the enumerated divergence reasons when
        state has materially evolved.

        Errors: 404 if the cited event doesn't exist or belongs to a
        different model; 503 where composition is not enabled.
        """
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/lift/{_seg(lift_id)}/undo/preview",
        )
        resp.raise_for_status()
        return resp.json()

    async def undo_lift(self, model_id: str, lift_id: str) -> dict:
        """POST /api/models/{model_id}/composition/lift/{lift_id}/undo.

        Apply the inverse of a previous ``lift_applied`` event. Runs
        the divergence detector immediately before applying; refuses
        loudly when state has materially evolved.

        Returns ``{"undone_event_id": str, "original_event_id": str,
        "applied_state_ops": [...], "models": {"lca_model":
        <ThreatModel>, "source_descendant_models": [<ThreatModel>,
        ...]}}`` on success. The ``undone_event_id`` matches the
        ``lift_undone`` structured activity event the audit pack
        chains back to the original lift via ``original_event_id``.

        Errors: 409 with ``detail = {message, refusal: {reasons:
        [...]}}`` when the divergence detector refuses; 404 if the
        cited event doesn't exist or belongs to a different model;
        400 on payload / event-type mismatch; 503 where
        composition is not enabled.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/composition/lift/{_seg(lift_id)}/undo",
        )

    async def preview_split_undo(self, model_id: str, split_id: str) -> dict:
        """GET /api/models/{model_id}/composition/split/{split_id}/undo/preview.

        Preview counterpart for split undo. Same ``{plan, refusal}``
        shape as ``preview_lift_undo``; the plan block carries the
        split-specific inverse operations (restore at ancestor,
        tombstone target copies) instead of the lift mirrors.
        """
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/composition/split/{_seg(split_id)}/undo/preview",
        )
        resp.raise_for_status()
        return resp.json()

    async def undo_split(self, model_id: str, split_id: str) -> dict:
        """POST /api/models/{model_id}/composition/split/{split_id}/undo.

        Apply the inverse of a previous ``split_applied`` event.

        Returns ``{"undone_event_id": str, "original_event_id": str,
        "applied_state_ops": [...], "models": {"ancestor_model":
        <ThreatModel>, "descendant_models": [<ThreatModel>, ...]}}``
        on success.

        Errors: same shape as ``undo_lift`` — 409 on divergence
        refusal, 404 on missing event, 400 on type mismatch, 503 on
        flag off.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/composition/split/{_seg(split_id)}/undo",
        )

    async def get_control_objective(self, model_id: str, co_id: str) -> dict:
        """Get a single control objective with its composer verdict."""
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/control-objectives/{_seg(co_id)}",
        )
        resp.raise_for_status()
        return resp.json()

    async def get_asset(self, model_id: str, asset_id: str) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/assets/{_seg(asset_id)}",
        )
        resp.raise_for_status()
        return resp.json()

    async def get_attacker(self, model_id: str, attacker_id: str) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/attackers/{_seg(attacker_id)}",
        )
        resp.raise_for_status()
        return resp.json()

    async def get_component(self, model_id: str, component_id: str) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/components/{_seg(component_id)}",
        )
        resp.raise_for_status()
        return resp.json()

    async def get_trust_boundary(self, model_id: str, tb_id: str) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/trust-boundaries/{_seg(tb_id)}",
        )
        resp.raise_for_status()
        return resp.json()

    async def get_assumption(self, model_id: str, assumption_id: str) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/assumptions/{_seg(assumption_id)}",
        )
        resp.raise_for_status()
        return resp.json()

    async def get_control(
        self, model_id: str, control_id: str, version: int = 0,
    ) -> dict:
        params = {"version": version} if version else None
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}", params=params,
        )
        resp.raise_for_status()
        return resp.json()

    # Each restore returns the entity-change envelope, as every other entity
    # write does: ``{"model": <ThreatModel>, "controls_carried",
    # "controls_orphaned", "orphaned_control_ids", ...}``.

    async def restore_asset(self, model_id: str, asset_id: str) -> dict:
        """Un-soft-delete an asset. Tombstoned COs for that asset's
        pairs are revived at save-time with their original IDs."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/assets/{_seg(asset_id)}/restore", {},
        )

    async def restore_attacker(self, model_id: str, attacker_id: str) -> dict:
        """Un-soft-delete an attacker. Tombstoned COs for that
        attacker's pairs are revived with their original IDs."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/attackers/{_seg(attacker_id)}/restore", {},
        )

    async def restore_assumption(self, model_id: str, as_id: str) -> dict:
        """Un-soft-delete an assumption. It returns to active status;
        re-attestation is required before it mitigates COs again."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/assumptions/{_seg(as_id)}/restore", {},
        )

    async def restore_component(self, model_id: str, component_id: str) -> dict:
        """Un-soft-delete a component. Reinstates it under its original ID,
        restoring its trust-boundary contribution to asset reachability."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/components/{_seg(component_id)}/restore", {},
        )

    async def restore_trust_boundary(self, model_id: str, tb_id: str) -> dict:
        """Un-soft-delete a trust boundary. Reinstates the boundary; the
        reachability it filtered re-narrows and its seal/isolation claim is
        restored."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/trust-boundaries/{_seg(tb_id)}/restore", {},
        )

    async def get_mitigation_groups(
        self, model_id: str, co_id: str,
    ) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/control-objectives/{_seg(co_id)}/mitigation-groups",
        )
        resp.raise_for_status()
        return resp.json()

    async def start_set_mitigation_groups(
        self,
        model_id: str,
        co_id: str,
        groups: dict,
        defense_in_depth: list[str],
        justification: str,
    ) -> dict:
        """Kick off the AI-gated mitigation-group authoring as a background job.

        The platform evaluates whether the proposed group structure satisfies
        the CO (a strong-LLM call), so it runs as a job — POSTs the ``-job``
        endpoint and returns ``{"job_id": ...}`` to poll rather than holding a
        synchronous request the MCP transport would drop. The job result is the
        response envelope.
        """
        body = {
            "groups": groups,
            "defense_in_depth": defense_in_depth,
            "justification": justification,
        }
        return await self._post(
            f"/api/models/{_seg(model_id)}/control-objectives/{_seg(co_id)}/mitigation-groups-job",
            body,
        )

    async def get_control_assumption_groups(
        self, model_id: str, control_id: str,
    ) -> dict:
        resp = await self._get_client().get(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/assumption-groups",
        )
        resp.raise_for_status()
        return resp.json()

    async def start_set_control_assumption_groups(
        self,
        model_id: str,
        control_id: str,
        groups: dict,
        justification: str,
    ) -> dict:
        """Kick off the AI-gated assumption-group authoring as a background job.

        Each non-empty proposed group is evaluated for relevance to the control
        (a strong-LLM call per group), so it runs as a job — POSTs the ``-job``
        endpoint and returns ``{"job_id": ...}`` to poll rather than holding a
        synchronous request the MCP transport would drop. The job result is the
        response envelope.
        """
        body = {
            "groups": groups,
            "justification": justification,
        }
        return await self._post(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/assumption-groups-job",
            body,
        )

    async def add_evidence(
        self,
        model_id: str,
        control_id: str,
        type: str = "code",
        label: str = "",
        url: str = "",
    ) -> EvidenceActionResult:
        data = await self._post(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/evidence",
            {"type": type, "label": label, "url": url},
        )
        return EvidenceActionResult.model_validate(data)

    async def remove_evidence(
        self, model_id: str, control_id: str, evidence_index: int,
    ) -> EvidenceActionResult:
        data = await self._delete(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/evidence/{_seg(evidence_index)}"
        )
        return EvidenceActionResult.model_validate(data)

    async def start_import_preview(
        self,
        model_id: str,
        controls_json: str = "",
        free_text: str = "",
        source_label: str = "",
        auto_map: bool = True,
    ) -> dict:
        """Kick off the import preview (parse / auto-map / dedup) as a background
        job. Returns ``{"job_id": ...}`` to poll. The LLM work runs off the
        backend event loop, and polling keeps the transport warm instead of a
        10-30s silent request the MCP transport would time out."""
        body: dict[str, Any] = {"auto_map": auto_map}
        if controls_json:
            body["controls"] = json.loads(controls_json)
        if free_text:
            body["free_text"] = free_text
        if source_label:
            body["source_label"] = source_label
        return await self._post(
            f"/api/models/{_seg(model_id)}/controls/import/preview-job", body
        )

    @staticmethod
    def build_import_controls(preview: dict) -> list[dict[str, Any]]:
        """Turn a preview result into the confirm payload: the parsed +
        auto-mapped controls, dropping any the preview flagged as duplicates of
        existing controls."""
        parsed = preview.get("parsed") or []
        duplicate_idxs = {d["import_idx"] for d in (preview.get("duplicates") or [])}
        mitigation_group_by_idx = {
            m["control_idx"]: m.get("mitigation_group")
            for m in (preview.get("mappings") or [])
        }
        return [
            {
                "description": item["description"],
                "co_ids": item.get("co_ids", []),
                "mitigation_group": mitigation_group_by_idx.get(idx),
                "status": item.get("status", "not_implemented"),
                "implementation_notes": item.get("implementation_notes", ""),
                "framework_refs": item.get("framework_refs", []),
            }
            for idx, item in enumerate(parsed)
            if idx not in duplicate_idxs
        ]

    async def import_confirm(
        self,
        model_id: str,
        controls: list[dict[str, Any]],
        source_label: str = "",
    ) -> ImportConfirmResult:
        """Persist the reviewed controls — the fast, stateless confirm step."""
        data = await self._post(
            f"/api/models/{_seg(model_id)}/controls/import/confirm",
            {"controls": controls, "source_label": source_label},
        )
        return ImportConfirmResult.model_validate(data)

    async def delete_control(
        self, model_id: str, control_id: str, reason: str = "",
    ) -> DeleteControlResult:
        data = await self._delete(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}",
            {"reason": reason} if reason else None,
        )
        return DeleteControlResult.model_validate(data)

    async def check_control_gaps(self, model_id: str) -> dict:
        return await self._post(f"/api/models/{_seg(model_id)}/controls/check-gaps")

    async def get_scan_prompt(
        self, model_id: str, control_id: str = "",
    ) -> ScanPromptResult:
        params = {}
        if control_id:
            params["control_id"] = control_id
        data = await self._get(
            f"/api/models/{_seg(model_id)}/controls/scan-prompt", params=params,
        )
        return ScanPromptResult.model_validate(data)

    # ------------------------------------------------------------------
    # Control Objectives
    # ------------------------------------------------------------------

    async def get_control_objectives(
        self, model_id: str, offset: int = 0, limit: int = 0,
    ) -> ControlObjectivesResponse:
        params: dict[str, Any] = {}
        if offset:
            params["offset"] = offset
        if limit:
            params["limit"] = limit
        data = await self._get(f"/api/models/{_seg(model_id)}/control-objectives", params=params)
        return ControlObjectivesResponse.model_validate(data)

    async def get_objective_grouping(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/objectives/grouping.

        What grouping the model's objectives by asset groups would do: the
        groups it would form and the objectives formed now and after. Writes
        nothing.
        """
        return await self._get(f"/api/models/{_seg(model_id)}/objectives/grouping")

    async def get_objective_scope(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/objectives/scope.

        Why each live objective is in scope or not, read from the stored
        analysis. Writes, analyses and queues nothing.
        """
        return await self._get(f"/api/models/{_seg(model_id)}/objectives/scope")

    async def set_objective_grouping(
        self, model_id: str, enabled: bool, model_version: int,
    ) -> dict:
        """POST /api/models/{model_id}/objectives/grouping.

        Groups the model's objectives (``enabled``) or stops grouping them,
        naming the version reviewed. Creates a model version.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/objectives/grouping",
            {"enabled": enabled, "model_version": model_version},
        )

    # ------------------------------------------------------------------
    # Assets & Attackers
    # ------------------------------------------------------------------

    async def start_add_asset(self, model_id: str, **kwargs: Any) -> dict:
        """Kick off an asset add as a background job; returns ``{"job_id": ...}``.

        The add is LLM-gated (restore-candidate + factor reasoning), so it runs
        as a job to keep the work off the backend event loop and the MCP
        transport warm. The job result is the same envelope the synchronous add
        returned — one of three shapes:

        1. Normal create:
           ``{"model": ThreatModel, "controls_carried": N, ...}``
        2. Auto-restore (LLM classified as ``same``):
           ``{"model": ThreatModel, "auto_restored": True,
              "restored_asset_id": "A-N", "reason": "...",
              "discarded_fields": [{"field", "proposed_value",
              "preserved_value", "reason", "identity_bearing"}, ...]}``
        3. Similar-verdict rejection:
           ``{"accepted": False, "classification": "similar",
              "candidate_restore_id": "A-N", "reason": "...",
              "suggestion": "..."}``

        HTTP 503 (evaluator unreachable) and 502 (evaluator returned
        malformed output) surface as a failed job; 503 means
        retry-with-backoff, 502 means retry-now.
        """
        return await self._post(f"/api/models/{_seg(model_id)}/assets/add-job", kwargs)

    async def start_edit_asset(self, model_id: str, asset_id: str, **kwargs: Any) -> dict:
        """Kick off an asset edit as a background job; returns ``{"job_id": ...}``.

        Runs the LLM-gated edit as a job; the job result is the same envelope
        the synchronous edit returned — one of two shapes:

        1. Accepted edit (or non-identity edit skipped the AI gate):
           ``{"model": ThreatModel, "controls_carried": N, ...}``
        2. Semantic-preservation rejection:
           ``{"accepted": False, "classification": "replace"|"ambiguous",
              "reason": "...", "per_field": {...}, "suggestion": "..."}``

        HTTP 503 (evaluator unreachable) or 502 (evaluator returned
        malformed output) surface as a failed job with distinct signals.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/assets/{_seg(asset_id)}/edit-job", kwargs,
        )

    async def remove_asset(self, model_id: str, asset_id: str) -> dict:
        """DELETE /assets/{id} soft-deletes. Returns the
        ``{"model": ThreatModel, ...}`` envelope; the asset stays in
        ``model.assets`` with ``deleted=True``.
        """
        return await self._delete(f"/api/models/{_seg(model_id)}/assets/{_seg(asset_id)}")

    async def start_add_attacker(self, model_id: str, **kwargs: Any) -> dict:
        """Kick off an attacker add as a background job; returns
        ``{"job_id": ...}``. Same three-shape job result as
        ``start_add_asset`` (normal create / auto-restore /
        similar-rejection) plus 503 on LLM outage."""
        return await self._post(f"/api/models/{_seg(model_id)}/attackers/add-job", kwargs)

    async def start_remove_entity(
        self, model_id: str, entity_type: str, entity_id: str,
    ) -> dict:
        """Kick off the soft-delete of one entity as a background job: POST
        /api/models/{model_id}/entities/{entity_type}/{entity_id}/remove-job,
        ``entity_type`` one of ``asset``, ``attacker``, ``component``,
        ``trust_boundary``, ``assumption``. Returns ``{"job_id": ...}`` to
        poll; the job result is the entity-change envelope a removal
        returns. An unknown type (400) and a missing model (404) are refused
        before any job starts; a removal the API refuses (the entity not
        found or already deleted, the last live asset or attacker) fails the
        job with its message."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/entities/{_seg(entity_type)}/{_seg(entity_id)}/remove-job", {},
        )

    async def start_edit_attacker(self, model_id: str, attacker_id: str, **kwargs: Any) -> dict:
        """Kick off an attacker edit as a background job; returns
        ``{"job_id": ...}``. Same two-shape job result as
        ``start_edit_asset`` (accepted edit / semantic rejection) plus 503
        on LLM outage."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/attackers/{_seg(attacker_id)}/edit-job", kwargs,
        )

    async def remove_attacker(self, model_id: str, attacker_id: str) -> dict:
        """DELETE /attackers/{id} soft-deletes. Returns the envelope
        with the attacker now marked ``deleted=True`` in the model."""
        return await self._delete(f"/api/models/{_seg(model_id)}/attackers/{_seg(attacker_id)}")

    async def start_reevaluate_factors(
        self,
        model_id: str,
        change_reason: Optional[str] = None,
        entity_ids: list[str] | None = None,
        unrated_only: bool = False,
        stale_only: bool = False,
    ) -> dict:
        """Kick off the bulk factor re-evaluation as a background job.

        Re-runs the LLM factor judgment on the live assets and attackers in
        scope: every one by default, those ``entity_ids`` names, and of those
        only the ones nobody rated when ``unrated_only``, or only those rated
        for another description when ``stale_only`` (both: either). A
        person's rating is never replaced: an answer over it is held pending
        beside it. An id that names no
        live asset or attacker is refused (400) before any call. It scales
        with entity count, so it runs as a job (returns ``{"job_id": ...}`` to
        poll) rather than a long synchronous request the MCP transport would
        time out. The job result is the response envelope: ``{"model_id",
        "in_scope", "assets_reevaluated", "attackers_reevaluated", "deltas":
        {"assets": [...], "attackers": [...]}, "failed_entities": [...]}`` —
        per-entity soft-fail (a single LLM error surfaces in
        ``failed_entities`` and successful revisions still persist); the job
        fails only when every entity in scope failed. Body optional; an
        omitted ``change_reason`` defaults to ``"LLM factor re-evaluation"``.
        ``entity_ids``, ``unrated_only`` and ``stale_only`` are sent only when
        given. Soft-deleted entities are skipped.
        """
        body: dict[str, Any] = {}
        if change_reason is not None:
            body["change_reason"] = change_reason
        if entity_ids is not None:
            body["entity_ids"] = list(entity_ids)
        if unrated_only:
            body["unrated_only"] = True
        if stale_only:
            body["stale_only"] = True
        return await self._post(
            f"/api/models/{_seg(model_id)}/factors/reevaluate-job", body,
        )

    async def revalidate_entities(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/revalidate-entities.

        Re-runs quality validation over the model's live assets and attackers
        as if they were freshly generated: a fast first-pass check on every
        entity, with a deeper review of only the ones it flags (which confirms
        them, sharpens their wording, or flags them for review). Stale quality
        warnings are cleared first so previously-flagged entities are re-judged.

        Non-destructive: an entity that should be removed is left in place with
        a quality warning rather than deleted, so no control objective loses its
        asset/attacker anchor. It creates no model version: the re-validation is
        queued and runs in the background, and the refreshed warnings appear on
        the next read. May consume credits for the entities that need the
        deeper review.

        Returns ``{"accepted": true, "queued": int, "model": {...}}``, the
        model as it stands before the re-validation lands.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/revalidate-entities", {},
        )

    async def get_verdict_divergence(
        self,
        model_id: str,
        kind: str | None = None,
        include_dismissed: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> dict:
        """GET /api/models/{model_id}/verdict-divergence.

        Divergences between the LLM's verdicts and the model's authored /
        structural state. Coverage rows carry ``p_covers`` (the LLM's
        probability the control covers the CO): a ``missing_mapping`` row has a
        high ``p_covers`` (should be mapped), a ``spurious_mapping`` row a low
        one (mapped but the LLM disputes it).
        """
        params: dict[str, Any] = {
            "limit": limit,
            "offset": offset,
            "include_dismissed": include_dismissed,
        }
        if kind:
            params["kind"] = kind
        return await self._get(
            f"/api/models/{_seg(model_id)}/verdict-divergence", params=params,
        )

    async def accept_coverage_divergences(
        self,
        model_id: str,
        items: list[dict],
        change_reason: str,
    ) -> dict:
        """POST /api/models/{model_id}/verdict-divergence/coverage/accept-batch.

        Accept a set of coverage divergences as mapping changes
        (``missing_mapping`` adds the CO to the control; ``spurious_mapping``
        removes it), grouped into one version per affected control. Each item is
        validated independently; the response separates ``applied`` from
        ``skipped`` (stale / would-orphan / already-in-that-state).
        """
        body: dict[str, Any] = {
            "items": list(items),
            "change_reason": change_reason,
        }
        return await self._post(
            f"/api/models/{_seg(model_id)}/verdict-divergence/coverage/accept-batch",
            body,
        )

    async def dismiss_verdict_divergences(
        self,
        model_id: str,
        items: list[dict],
        reason: str,
    ) -> dict:
        """POST /api/models/{model_id}/verdict-divergence/dismiss.

        Mark a set of divergences reviewed-and-not-valid WITHOUT changing the
        model. A dismissal is keyed to the divergence's current verdict input
        hash, so it auto-clears (the row reappears) once the underlying control
        or objective changes.
        """
        body: dict[str, Any] = {"items": list(items), "reason": reason}
        return await self._post(
            f"/api/models/{_seg(model_id)}/verdict-divergence/dismiss", body,
        )

    async def recompute_verdicts(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/verdict-divergence/recompute.

        Force-enqueue a fresh evaluation of every control's coverage verdict
        and every live CO's group-sufficiency verdict, bypassing the normal
        quiet-period batching. Evaluation runs in the background.

        Returns ``{"model_id", "model_version", "enqueued_coverage",
        "enqueued_group_sufficiency", "total_enqueued", "estimated_credits",
        "quote", "governor"}``. Raises the backend's 503 when verdict
        observability is unavailable on the deployment.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/verdict-divergence/recompute", {},
        )

    async def get_recompute_quote(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/verdict-divergence/recompute/quote.

        Informational pre-flight cost estimate for ``recompute_verdicts``.
        Nothing is charged from the estimate — actual usage is metered as the
        evaluation runs. Returns ``{"estimated_credits", "computed_at",
        "rate_version", "informational", "total_enqueueable",
        "already_evaluated", "governor"}``.
        """
        return await self._get(
            f"/api/models/{_seg(model_id)}/verdict-divergence/recompute/quote",
        )

    async def retry_verdicts(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/verdicts/retry.

        Re-trigger the model's parked/errored verdict re-evals — every kind —
        by clearing the failure budget on only the failed/backing-off slots so
        the worker re-runs them on the next tick. Non-destructive: no
        assertions, controls, or verdict content change.

        Returns ``{"model_id", "model_version", "retried_slots", "governor"}``.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/verdicts/retry", {},
        )

    async def judge_objective(self, model_id: str, co_id: str) -> dict:
        """POST /api/models/{model_id}/control-objectives/{co_id}/judge.

        Queue the group-sufficiency judgement for ONE control objective. The
        per-objective counterpart to ``recompute_verdicts``, which sweeps
        every control and every live objective on the model.

        A refusal is an answer, not an error: 409 (controls are still being
        generated), 503 (judging is unavailable on this deployment) and 402
        (the balance cannot cover the judgement) come back as
        ``{"queued": False, "http_status": ..., **detail}`` so a caller can
        relay them. Any other failure raises — including the 404 an older
        backend returns for the route itself.
        """
        resp = await self._request_with_idempotency(
            "POST",
            f"/api/models/{_seg(model_id)}/control-objectives/{_seg(co_id)}/judge",
        )
        if resp.status_code in (402, 409, 503):
            try:
                detail = resp.json().get("detail", {})
            except ValueError:
                detail = {}
            if not isinstance(detail, dict):
                detail = {"message": str(detail)}
            return {"queued": False, "http_status": resp.status_code, **detail}
        resp.raise_for_status()
        return resp.json()

    async def judge_objectives(
        self,
        model_id: str,
        co_ids: list[str] | None = None,
        confirm_estimate: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/control-objectives/judge.

        Estimate, and with ``confirm_estimate`` queue, the group-sufficiency
        judgement of every objective that has no judgement for its current
        controls and none queued. Without ``confirm_estimate`` nothing is
        queued or charged.

        A refusal is an answer, not an error: 409 (controls are still being
        generated), 503 (judging is unavailable on this deployment) and 402
        (the balance cannot cover the estimate) come back as
        ``{"confirmed": False, "queued": 0, "http_status": ..., **detail}`` so
        a caller can relay them. Any other failure raises, including the 400
        for an unknown objective."""
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if co_ids:
            body["co_ids"] = list(co_ids)
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/control-objectives/judge", json=body)
        if resp.status_code in (402, 409, 503):
            try:
                detail = resp.json().get("detail", {})
            except ValueError:
                detail = {}
            if not isinstance(detail, dict):
                detail = {"message": str(detail)}
            return {"confirmed": False, "queued": 0,
                    "http_status": resp.status_code, **detail}
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Assurance
    # ------------------------------------------------------------------

    async def assess_model(
        self, model_id: str, summary_only: bool = False,
        status: str = "", offset: int = 0, limit: int = 0, snapshot: str = "",
    ) -> _Base:
        """The model's assessment, or a page of it. A paged read with pages
        left names a ``snapshot`` of the whole assessment; ``snapshot`` passes
        it back, so a later page is served from it, as of its
        ``evaluated_at``, and is sent only when given.

        A snapshot not found (expired, replaced by newer ones of the model, or
        not this model's) is an answer, not an error: the 410 comes back as
        ``{"http_status": 410, "code": "snapshot_not_found", "message"}`` so a
        caller reads again without it.
        Any other failure raises."""
        params: dict[str, Any] = {}
        if summary_only:
            params["summary_only"] = "true"
        if status:
            params["status"] = status
        if offset:
            params["offset"] = offset
        if limit:
            params["limit"] = limit
        if snapshot:
            params["snapshot"] = snapshot
        resp = await self._request_with_idempotency(
            "POST", f"/api/models/{_seg(model_id)}/assess", params=params)
        if resp.status_code == 410:
            return _Base.model_validate(
                {"http_status": resp.status_code, **self._refusal(resp)})
        resp.raise_for_status()
        return _Base.model_validate(resp.json())

    async def get_review_queue(self) -> ReviewQueueResponse:
        data = await self._get("/api/review-queue")
        # API returns a raw list; wrap it
        if isinstance(data, list):
            return ReviewQueueResponse(items=data)
        return ReviewQueueResponse.model_validate(data)

    # ------------------------------------------------------------------
    # Compliance
    # ------------------------------------------------------------------

    async def list_compliance_frameworks(self) -> list[ComplianceFramework]:
        data = await self._get("/api/compliance/frameworks")
        return [ComplianceFramework.model_validate(f) for f in data]

    async def import_compliance_framework(self, framework: dict) -> dict:
        """Import a custom compliance framework (JSON body).

        The backend accepts ``application/json`` directly — no multipart
        needed for agent-driven imports. The dict must follow the schema:
        ``{"name": str, "version": str?, "description": str?,
        "level_definitions": {int: {name, description, source}}?,
        "requirements": [{"id", "description", "level"?,
        "level_specific_text"?, "chapter_id"?, ...}]}``.
        """
        return await self._post(
            "/api/compliance/frameworks/import", framework,
        )

    async def select_compliance_frameworks(
        self, model_id: str, framework_ids: list[str],
    ) -> SelectFrameworksResult:
        data = await self._post(
            f"/api/models/{_seg(model_id)}/compliance/frameworks",
            {"framework_ids": framework_ids},
        )
        return SelectFrameworksResult.model_validate(data)

    async def get_compliance_report(
        self,
        model_id: str,
        framework_id: str,
        level: int | None = None,
        status: str = "",
        offset: int = 0,
        limit: int = 0,
    ) -> ComplianceReport:
        params: dict[str, Any] = {}
        if level is not None:
            params["level"] = level
        if status:
            params["status"] = status
        if offset:
            params["offset"] = offset
        if limit:
            params["limit"] = limit
        data = await self._get(
            f"/api/models/{_seg(model_id)}/compliance/{_seg(framework_id)}/report",
            params=params,
        )
        return ComplianceReport.model_validate(data)

    async def map_control_to_requirement(
        self,
        model_id: str,
        framework_id: str,
        requirement_id: str,
        control_id: str,
        confidence: str = "manual",
        notes: str = "",
    ) -> _Base:
        data = await self._post(
            f"/api/models/{_seg(model_id)}/compliance/{_seg(framework_id)}/mappings",
            {
                "requirement_id": requirement_id,
                "control_id": control_id,
                "confidence": confidence,
                "notes": notes,
            },
        )
        return _Base.model_validate(data)

    async def auto_map_controls(
        self,
        model_id: str,
        framework_id: str,
        control_id: str = "",
    ) -> dict:
        body: dict[str, Any] = {}
        if control_id:
            body["control_id"] = control_id
        return await self._post(
            f"/api/models/{_seg(model_id)}/compliance/{_seg(framework_id)}/auto-map", body,
        )

    async def suggest_compliance_remediation(
        self, model_id: str, framework_id: str,
    ) -> dict:
        return await self._post(
            f"/api/models/{_seg(model_id)}/compliance/{_seg(framework_id)}/remediate",
        )

    async def apply_compliance_remediation(
        self,
        model_id: str,
        framework_id: str,
        suggestions: list[dict] | None = None,
    ) -> RemediationApplyResult:
        body: dict[str, Any] = {}
        if suggestions:
            body["suggestions"] = suggestions
        data = await self._post(
            f"/api/models/{_seg(model_id)}/compliance/{_seg(framework_id)}/remediate/apply",
            body,
        )
        return RemediationApplyResult.model_validate(data)

    async def auto_remediate(
        self,
        model_id: str,
        framework_id: str,
    ) -> dict:
        """Trigger auto-remediation for a compliance framework."""
        data = await self._post(
            f"/api/models/{_seg(model_id)}/compliance/{_seg(framework_id)}/auto-remediate",
            {},
        )
        return data

    # ------------------------------------------------------------------
    # Operations (job polling)
    # ------------------------------------------------------------------

    async def get_operation(self, job_id: str) -> dict:
        return await self._get(f"/api/operations/{_seg(job_id)}")

    # ------------------------------------------------------------------
    # Components
    # ------------------------------------------------------------------

    async def add_component(self, model_id: str, name: str, repo_url: str = "", path: str = "", trust_boundary_ids: list[str] | None = None) -> dict:
        body: dict = {"name": name, "repo_url": repo_url, "path": path}
        if trust_boundary_ids:
            body["trust_boundary_ids"] = trust_boundary_ids
        return await self._post(f"/api/models/{_seg(model_id)}/components", body)

    async def edit_component(self, model_id: str, component_id: str, **fields) -> dict:
        return await self._put(f"/api/models/{_seg(model_id)}/components/{_seg(component_id)}", fields)

    async def remove_component(self, model_id: str, component_id: str) -> dict:
        return await self._delete(f"/api/models/{_seg(model_id)}/components/{_seg(component_id)}")

    async def discover_components(self, repo_url: str) -> dict:
        return await self._get("/api/components/discover", params={"repo_url": repo_url})

    # ------------------------------------------------------------------
    # Per-CO ISO/SAE 21434 Cybersecurity Assurance Level
    # ------------------------------------------------------------------

    async def set_co_cal(
        self, model_id: str, co_id: str, cal: Optional[int],
    ) -> dict:
        """PATCH the per-CO ISO/SAE 21434 CAL on the identity side-table.

        ``cal=None`` clears the value. No new model version is created.
        """
        return await self._patch(
            f"/api/models/{_seg(model_id)}/control-objectives/{_seg(co_id)}",
            {"cal": cal},
        )

    # ------------------------------------------------------------------
    # Organization level grades (IEC 62443-4-1 ML / NIST CSF Tier)
    # ------------------------------------------------------------------

    async def update_organization(
        self,
        org_id: str,
        *,
        target_ml: Optional[int] = None,
        csf_tier: Optional[int] = None,
        clear_target_ml: bool = False,
        clear_csf_tier: bool = False,
    ) -> dict:
        """PUT per-organization level grades.

        ``target_ml`` is the IEC 62443-4-1 Maturity Level (1-5).
        ``csf_tier`` is the NIST CSF Tier (1-4).

        ``None`` on the wire is indistinguishable from "field omitted",
        so callers must pass ``clear_target_ml=True`` /
        ``clear_csf_tier=True`` to explicitly reset to NULL.
        """
        body: dict = {}
        if target_ml is not None:
            body["target_ml"] = target_ml
        if csf_tier is not None:
            body["csf_tier"] = csf_tier
        if clear_target_ml:
            body["clear_target_ml"] = True
        if clear_csf_tier:
            body["clear_csf_tier"] = True
        return await self._put(f"/api/organizations/{_seg(org_id)}", body)

    # ------------------------------------------------------------------
    # Assertions & Verification
    # ------------------------------------------------------------------

    async def _evidence(
        self, assertions: list[dict], subject: str, read: Callable[[], Awaitable[dict]],
    ) -> dict:
        """The body submitting ``assertions`` as evidence for ``subject``.
        Where this machine approves them, it says what they are evidence for
        and the text of that now, which the approval covers and which is not
        sent (``protect.EVIDENCE_FOR``)."""
        body: dict[str, Any] = {"assertions": assertions}
        if self.repository is not None:
            held = await read()
            # A control and an assumption are read beside their model's version.
            held = held.get("control") or held.get("assumption") or held
            if not held.get("description"):
                raise RefError(f"The text of {subject} could not be read, so nothing was "
                               "approved as evidence for it. Try again.")
            body[EVIDENCE_FOR] = {"id": subject, "text": str(held["description"])}
        return body

    async def submit_assertions(
        self, model_id: str, assertions: list[dict],
        control_id: str = "", assumption_id: str = "",
    ) -> SubmitAssertionsResult:
        if control_id and assumption_id:
            raise ValueError("Provide control_id or assumption_id, not both")
        if not control_id and not assumption_id:
            raise ValueError("One of control_id or assumption_id is required")
        if assumption_id:
            url = f"/api/models/{_seg(model_id)}/assumptions/{_seg(assumption_id)}/assertions"
        else:
            url = f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/assertions"
        data = await self._post(url, await self._evidence(
            assertions, control_id or assumption_id,
            lambda: self.get_assumption(model_id, assumption_id) if assumption_id
            else self.get_control(model_id, control_id)))
        if isinstance(data, list):
            return SubmitAssertionsResult(assertions=data)
        return SubmitAssertionsResult.model_validate(data)

    async def list_assertions(
        self, model_id: str, control_id: str = "", assumption_id: str = "",
    ) -> list[_Base]:
        if assumption_id:
            url = f"/api/models/{_seg(model_id)}/assumptions/{_seg(assumption_id)}/assertions"
        else:
            url = f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/assertions"
        data = await self._get(url)
        # The assertion listing endpoints return either a flat list or an
        # ``{"own": [...], "inherited": [...]}`` wrapper, depending on whether
        # the model participates in cross-model inheritance. Flatten both arms
        # into this method's flat-list contract, tagging every assertion with
        # an additive ``origin`` field ("own" | "inherited"); a flat list is
        # entirely "own".
        if isinstance(data, dict) and ("own" in data or "inherited" in data):
            tagged = [
                *(("own", a) for a in data.get("own") or []),
                *(("inherited", a) for a in data.get("inherited") or []),
            ]
        elif isinstance(data, list):
            tagged = [("own", a) for a in data]
        else:
            raise ValueError(
                "Unexpected assertion listing response: expected a list of "
                "assertions or an own/inherited grouping, got "
                f"{type(data).__name__}"
            )
        out: list[_Base] = []
        for origin, item in tagged:
            if not isinstance(item, dict):
                raise ValueError(
                    "Unexpected assertion listing response: expected assertion "
                    f"objects, got {type(item).__name__}"
                )
            out.append(_Base.model_validate({**item, "origin": origin}))
        return out

    async def delete_assertion(
        self, model_id: str, assertion_id: str,
        control_id: str = "", assumption_id: str = "",
    ) -> None:
        # Backend delete endpoint uses assertion_id only (control_id in path is
        # cosmetic). Route assumption assertions through the control path with
        # the assumption_id as placeholder — backend ignores the path segment.
        path_id = control_id or assumption_id or "_"
        await self._delete(
            f"/api/models/{_seg(model_id)}/controls/{_seg(path_id)}/assertions/{_seg(assertion_id)}",
        )

    async def get_verification_report(
        self,
        model_id: str,
        status: str = "",
        summary_only: bool = False,
        offset: int = 0,
        limit: int = 0,
    ) -> VerificationReport:
        params: dict[str, str] = {}
        if status:
            params["status"] = status
        if summary_only:
            params["summary_only"] = "true"
        if offset:
            params["offset"] = str(offset)
        if limit:
            params["limit"] = str(limit)
        data = await self._get(f"/api/models/{_seg(model_id)}/verification/report",
                               params=params or None)
        return VerificationReport.model_validate(data)

    async def get_sufficiency(self, model_id: str, control_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/sufficiency")

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    async def submit_findings(self, model_id: str, findings: list[dict]) -> list[Finding]:
        data = await self._post(
            f"/api/models/{_seg(model_id)}/findings",
            {"findings": findings},
        )
        return [Finding.model_validate(f) for f in data]

    async def list_findings(
        self, model_id: str, control_id: str = "", status: str = "",
    ) -> list[Finding]:
        params: dict[str, Any] = {}
        if control_id:
            params["control_id"] = control_id
        if status:
            params["status"] = status
        data = await self._get(f"/api/models/{_seg(model_id)}/findings", params=params)
        # The findings endpoint returns either a flat list or a
        # ``{"own": [...], "inherited": [...]}`` wrapper, depending on whether
        # the model participates in cross-model inheritance. Flatten both arms
        # into this tool's flat-list contract; inherited rows are full Finding
        # payloads with additive ``origin`` / ``inherited_from_*`` keys handled
        # by ``extra="allow"``.
        if isinstance(data, dict):
            data = list(data.get("own", [])) + list(data.get("inherited", []))
        return [Finding.model_validate(f) for f in data]

    async def update_finding(
        self,
        model_id: str,
        finding_id: str,
        status: str,
        notes: str = "",
        reason: str = "",
        remediation_assertion_ids: str = "",
    ) -> Finding:
        body: dict[str, Any] = {"status": status}
        if notes:
            body["notes"] = notes
        if reason:
            body["reason"] = reason
        if remediation_assertion_ids:
            # The tool accepts a comma-separated string (agent-friendly), but the
            # API expects a JSON list — split here so the documented format works
            # instead of 422-ing on a raw string.
            body["remediation_assertion_ids"] = [
                a.strip() for a in remediation_assertion_ids.split(",") if a.strip()
            ]
        data = await self._patch(f"/api/models/{_seg(model_id)}/findings/{_seg(finding_id)}", body)
        return Finding.model_validate(data)

    async def preview_finding_remediation(self, finding_id: str) -> dict:
        """GET /api/findings/{finding_id}/remediation/preview.

        Read-only. Returns a structured diff describing what an
        ``apply_finding_remediation`` call would do. The exact shape of
        the diff depends on the finding's ``kind``; the server returns
        the envelope verbatim so newly added remediation handlers
        surface automatically without a client change.

        404 if the finding doesn't exist; 422 if the finding's kind has
        no automatic remediation handler — both surface as
        ``HTTPStatusError`` and are wrapped by the tool layer's
        ``_api_error`` helper.
        """
        return await self._get(f"/api/findings/{_seg(finding_id)}/remediation/preview")

    async def start_apply_finding_remediation(
        self, finding_id: str, justification: str,
    ) -> dict:
        """POST /api/findings/{finding_id}/remediation/apply-job.

        Mutating. Commits the remediation that
        ``preview_finding_remediation`` showed as a background job — the
        remediation handler runs a strong-LLM step that scales with the
        finding's blast radius, so it returns ``{"job_id": ...}`` to poll
        rather than holding a synchronous request the MCP transport would
        drop. ``justification`` is recorded on the audit trail so future
        reviewers can see why the cleanup was run; the server enforces
        non-empty.

        The job result is the server envelope verbatim. 404 if the finding
        doesn't exist; 409 if it is already remediated or dismissed; 400 if
        justification is empty; 422 if the finding's kind has no automatic
        remediation handler.
        """
        return await self._post(
            f"/api/findings/{_seg(finding_id)}/remediation/apply-job",
            {"justification": justification},
        )

    # ------------------------------------------------------------------
    # Findings / Risk aggregates
    # ------------------------------------------------------------------

    async def get_findings_risks(self) -> FindingsRisksReport:
        """Workspace-scoped triage dashboard combining open findings,
        active risk acceptances, and at-risk Control Objectives across
        every model in the caller's workspace.

        One round-trip returns all three categories with per-model
        context and risk dimensions. The endpoint is workspace-scoped
        — no filters are supplied; the server selects every model the
        caller can access.
        """
        data = await self._get("/api/findings-risks")
        return FindingsRisksReport.model_validate(data)

    async def get_model_risk_view(self, model_id: str) -> ModelRiskView:
        """Per-model Prioritized Risk View: one row per live Control
        Objective with derived risk tier, asset impact, attacker
        likelihood, control coverage counts, and open-finding count.
        """
        data = await self._get(f"/api/models/{_seg(model_id)}/risk-view")
        return ModelRiskView.model_validate(data)

    async def get_remediation_leverage(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/remediation.

        Read-only remediation-leverage plan for a model: how the model's
        many control objectives collapse onto far fewer not-yet-satisfied
        controls, each control ranked by how many objectives it closes,
        plus a greedy minimal fix order. Returns the server envelope
        verbatim (``summary``, ``ranked``, ``greedy_plan``) so newly
        added fields surface automatically.
        """
        return await self._get(f"/api/models/{_seg(model_id)}/remediation")

    async def list_risk_acceptances(self, model_id: str) -> list[dict[str, Any]]:
        """List all risk acceptances on a specific threat model.

        Returns a bare list of risk-acceptance dicts (id, model_id,
        control_objective_id, owner, justification, status,
        accepted_at, review_by). Server-side shape; passed through
        unchanged so newly added fields surface automatically.
        """
        data = await self._get(f"/api/models/{_seg(model_id)}/risk-acceptances")
        return list(data) if isinstance(data, list) else data

    async def create_risk_acceptance(
        self, model_id: str, *, control_objective_id: str,
        owner: str, justification: str, review_by: str,
        kind: str = "risk_accepted",
    ) -> dict[str, Any]:
        """Record an explicit disposition for a control objective.

        ``kind`` selects what is being claimed: ``risk_accepted`` (the
        exposure is real and is being carried) or ``not_applicable`` (the
        objective does not apply to this system). Both are signed, owned,
        justified and expiring; they share one record and one lifecycle.

        Returns the created dict (server-side shape, passed through
        unchanged).
        """
        body = {
            "control_objective_id": control_objective_id,
            "owner": owner,
            "justification": justification,
            "review_by": review_by,
            "kind": kind,
        }
        return await self._post(f"/api/models/{_seg(model_id)}/risk-acceptances", body)

    async def list_co_dispositions(
        self, model_id: str, *, kind: str = "",
    ) -> list[dict[str, Any]]:
        """List the dispositions recorded on a threat model.

        ``kind`` is ``risk_accepted``, ``not_applicable`` or ``all``; omitted,
        the API returns risk acceptances only. Server-side shape; passed
        through unchanged so newly added fields surface automatically.
        """
        data = await self._get(f"/api/models/{_seg(model_id)}/risk-acceptances",
                               params={"kind": kind} if kind else None)
        return list(data) if isinstance(data, list) else data

    async def revoke_co_disposition(self, model_id: str, disposition_id: str) -> dict[str, Any]:
        """Revoke a disposition (either kind) recorded on ``model_id``.

        Returns the revoked record (server-side shape, passed through
        unchanged)."""
        return await self._patch(f"/api/risk-acceptances/{_seg(disposition_id)}",
                                 params={"model_id": model_id})

    # ------------------------------------------------------------------
    # Onboarding
    # ------------------------------------------------------------------

    async def complete_setup_step(self, step_id: str) -> dict:
        return await self._patch("/api/onboarding", {"check": step_id})

    async def get_setup_status(self) -> dict:
        return await self._get("/api/onboarding")

    # --- Trust boundary CRUD ---

    async def add_trust_boundary(
        self,
        model_id: str,
        description: str,
        crosses: list[str] | None = None,
        passes: list[str] | None = None,
        sealed: bool | None = None,
    ) -> dict:
        body: dict = {"description": description}
        if crosses:
            body["crosses"] = crosses
        if passes is not None:
            body["passes"] = passes
        if sealed is not None:
            body["sealed"] = sealed
        return await self._post(f"/api/models/{_seg(model_id)}/trust-boundaries", body)

    async def edit_trust_boundary(self, model_id: str, tb_id: str, **kwargs) -> dict:
        return await self._put(f"/api/models/{_seg(model_id)}/trust-boundaries/{_seg(tb_id)}", kwargs)

    async def remove_trust_boundary(self, model_id: str, tb_id: str) -> dict:
        return await self._delete(f"/api/models/{_seg(model_id)}/trust-boundaries/{_seg(tb_id)}")

    # --- Assumption CRUD ---

    async def add_assumption(
        self,
        model_id: str,
        description: str,
        linked_co_ids: list[str] | None = None,
        *,
        assumption_type: str = "external",
        exclusion: dict | None = None,
        taxonomy_primitive: str | None = None,
        taxonomy_property: str | None = None,
        entity_ids: list[str] | None = None,
    ) -> dict:
        body: dict = {"description": description}
        if linked_co_ids:
            body["linked_co_ids"] = linked_co_ids
        if assumption_type != "external":
            body["assumption_type"] = assumption_type
        if exclusion is not None:
            body["exclusion"] = exclusion
        if taxonomy_primitive:
            body["taxonomy_primitive"] = taxonomy_primitive
        if taxonomy_property:
            body["taxonomy_property"] = taxonomy_property
        if entity_ids:
            body["entity_ids"] = list(entity_ids)
        return await self._post(f"/api/models/{_seg(model_id)}/assumptions", body)

    async def edit_assumption(self, model_id: str, as_id: str, **kwargs) -> dict:
        return await self._put(f"/api/models/{_seg(model_id)}/assumptions/{_seg(as_id)}", kwargs)

    async def remove_assumption(self, model_id: str, as_id: str) -> dict:
        return await self._delete(f"/api/models/{_seg(model_id)}/assumptions/{_seg(as_id)}")

    # --- Attestation ---

    async def submit_attestation(
        self, model_id: str, assumption_id: str,
        attested_by: str = "", statement: str = "",
        expires_at: str = "", evidence_url: str = "",
    ) -> dict:
        body: dict = {}
        if attested_by:
            body["attested_by"] = attested_by
        if statement:
            body["statement"] = statement
        if expires_at:
            body["expires_at"] = expires_at
        if evidence_url:
            body["evidence_url"] = evidence_url
        return await self._post(f"/api/models/{_seg(model_id)}/assumptions/{_seg(assumption_id)}/attest", body)

    async def list_attestations(self, model_id: str, assumption_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/assumptions/{_seg(assumption_id)}/attestations")

    async def convert_assumption_to_controls(self, model_id: str, assumption_id: str) -> dict:
        return await self._post(f"/api/models/{_seg(model_id)}/assumptions/{_seg(assumption_id)}/convert-to-controls", {})

    # ------------------------------------------------------------------
    # Functional conformance (Capability × Condition)
    # ------------------------------------------------------------------

    async def generate_functional(self, model_id: str, refresh: bool = False) -> dict:
        params = {"refresh": "true"} if refresh else None
        return await self._post(
            f"/api/models/{_seg(model_id)}/functional/generate", {}, params=params,
        )

    async def list_capabilities(self, model_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/capabilities")

    async def get_capability(self, model_id: str, cap_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/capabilities/{_seg(cap_id)}")

    async def list_functional_objectives(self, model_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/functional-objectives")

    async def get_functional_objective(self, model_id: str, fo_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/functional-objectives/{_seg(fo_id)}")

    async def get_functional_coverage(self, model_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/functional/coverage")

    async def get_functional_gaps(self, model_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/functional/gaps")

    async def get_functional_scan_prompt(self, model_id: str) -> dict:
        return await self._get(f"/api/models/{_seg(model_id)}/functional/scan-prompt")

    async def add_functional_test(
        self, model_id: str, description: str,
        functional_objective_ids: list[str], status: str = "not_implemented",
        component_ids: list[str] | None = None,
    ) -> dict:
        return await self._post(
            f"/api/models/{_seg(model_id)}/functional-tests",
            {
                "description": description,
                "functional_objective_ids": functional_objective_ids,
                "status": status,
                "component_ids": component_ids or [],
            },
        )

    async def import_functional_tests(
        self, model_id: str, tests: list[dict],
    ) -> dict:
        return await self._post(
            f"/api/models/{_seg(model_id)}/functional/import-tests",
            {"tests": tests},
        )

    async def submit_functional_tests(
        self, model_id: str, functional_test_id: str, assertions: list[dict],
    ) -> dict:
        return await self._post(
            f"/api/models/{_seg(model_id)}/functional-tests/{_seg(functional_test_id)}/assertions",
            await self._evidence(assertions, functional_test_id, lambda: self._get(
                f"/api/models/{_seg(model_id)}/functional-tests/{_seg(functional_test_id)}")),
        )

    async def suggest_functional_test_mappings(
        self, model_id: str, test_ids: list[str],
    ) -> dict:
        return await self._post(
            f"/api/models/{_seg(model_id)}/functional/suggest-test-mappings",
            {"test_ids": test_ids},
        )

    async def associate_functional_test(
        self, model_id: str, functional_test_id: str,
        functional_objective_ids: list[str],
    ) -> dict:
        return await self._post(
            f"/api/models/{_seg(model_id)}/functional-tests/{_seg(functional_test_id)}/associate",
            {"functional_objective_ids": functional_objective_ids},
        )

    async def get_functional_satisfaction_groups(
        self, model_id: str, functional_objective_id: str,
    ) -> dict:
        return await self._get(
            f"/api/models/{_seg(model_id)}/functional-objectives/{_seg(functional_objective_id)}"
            "/satisfaction-groups"
        )

    async def set_functional_satisfaction_groups(
        self, model_id: str, functional_objective_id: str,
        groups: dict, ungrouped: list[str],
    ) -> dict:
        return await self._put(
            f"/api/models/{_seg(model_id)}/functional-objectives/{_seg(functional_objective_id)}"
            "/satisfaction-groups",
            {"groups": groups, "ungrouped": ungrouped},
        )

    async def get_functional_test_sufficiency(
        self, model_id: str, functional_test_id: str,
    ) -> dict:
        return await self._get(
            f"/api/models/{_seg(model_id)}/functional-tests/{_seg(functional_test_id)}/sufficiency"
        )

    async def get_cwe_catalog(self) -> dict:
        """Platform CWE reference catalog status: current MITRE version +
        entry count. Reports ``enabled: false`` when the instance doesn't
        have CWE classification turned on."""
        return await self._get("/api/cwe/catalog")

    async def get_model_cwe_tags(self, model_id: str) -> dict:
        """CWE tags for a model's live control objectives, with a staleness
        marker for tags whose catalog entry has since been deprecated,
        redefined, or removed."""
        return await self._get(f"/api/models/{_seg(model_id)}/cwe")

    async def classify_model_cwe(self, model_id: str, force: bool = False) -> dict:
        """Trigger grounded CO->CWE classification for a model's live COs.

        Calls ``POST /api/models/{model_id}/cwe/classify``.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/cwe/classify", params={"force": force},
        )


    # ------------------------------------------------------------------
    # Agent work orders, reconcile, proposals, design leverage, provenance
    # ------------------------------------------------------------------

    async def get_control_work_order(self, model_id: str, control_id: str) -> dict:
        """GET /api/models/{model_id}/controls/{control_id}/work-order.

        Read-only ticket for implementing one control: scan brief, the
        assertion contract (what counts as proof), acceptance criteria,
        steps, reconcile rules, the delegation the calling agent holds,
        open proposals on the control, and the model's provenance.
        Returned verbatim.
        """
        return await self._get(
            f"/api/models/{_seg(model_id)}/controls/{_seg(control_id)}/work-order"
        )

    async def reconcile_model(
        self,
        model_id: str,
        changed: dict | None = None,
        repo_url: str = "",
        observations: list[dict] | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/reconcile.

        Sends how many files changed in each component since a commit
        (``mipiti-verify changed``) plus the agent's observations about the
        code; the server sorts the observations into buckets and returns the
        outcome envelope verbatim.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/reconcile",
            {
                "changed": changed,
                "repo_url": repo_url,
                "observations": list(observations or []),
            },
        )

    async def create_proposal(
        self,
        model_id: str,
        kind: str,
        payload: dict,
        rationale: str,
        evidence: dict | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/proposals.

        Raises a proposal of the given kind (``add_component``,
        ``remove_component``, ``design_change``, ``assumption``). Returns
        ``{proposal, created}``.
        """
        return await self._post(
            f"/api/models/{_seg(model_id)}/proposals",
            {
                "kind": kind,
                "payload": payload,
                "rationale": rationale,
                "evidence": evidence or {},
            },
        )

    async def list_proposals(self, model_id: str, status: str = "") -> dict:
        """GET /api/models/{model_id}/proposals[?status=].

        Read-only. Returns ``{model_id, model_version, items, count}``.
        """
        params = {"status": status} if status else None
        return await self._get(f"/api/models/{_seg(model_id)}/proposals", params=params)

    # --- The review playbook and review runs --------------------------------

    async def get_generic_review_playbook(self, section: str = "") -> dict:
        """GET /api/review-playbook[?section=]. Read-only: the playbook
        before any model (the procedure, the steps that find the model of the
        system being changed, the workspace's models, the caller's authority
        and the index of the guide), or with ``section`` that section of the
        guide."""
        params = {"section": section} if section else None
        return await self._get("/api/review-playbook", params=params)

    async def get_review_playbook(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/review-playbook. Read-only: the
        procedure, the open items, the caller's authority, the paid acts and
        the report's shape."""
        return await self._get(f"/api/models/{_seg(model_id)}/review-playbook")

    async def open_review_run(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/review-runs: open a run, held for
        every later write to the model."""
        run = await self._post(f"/api/models/{_seg(model_id)}/review-runs", {})
        self.hold_run(model_id, run.get("id", ""))
        return run

    async def current_review_run(self, model_id: str) -> dict | None:
        """GET /api/models/{model_id}/review-runs/current: the caller's open
        run, or None (404)."""
        resp = await self._get_client().get(f"/api/models/{_seg(model_id)}/review-runs/current")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json()

    async def close_review_run(self, model_id: str, run_id: str, notes: str = "") -> dict:
        """POST /api/models/{model_id}/review-runs/{run_id}/close: record the
        run's end and notes; answers its digest. The run is no longer held."""
        digest = await self._post(f"/api/models/{_seg(model_id)}/review-runs/{_seg(run_id)}/close",
                                  {"notes": notes})
        if self.held_run(model_id) == run_id:
            self.hold_run(model_id, "")
        return digest

    async def get_review_run(self, model_id: str, run_id: str) -> dict:
        """GET /api/models/{model_id}/review-runs/{run_id}: the run's digest."""
        return await self._get(f"/api/models/{_seg(model_id)}/review-runs/{_seg(run_id)}")

    async def list_review_runs(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/review-runs: the model's runs, newest
        first."""
        return await self._get(f"/api/models/{_seg(model_id)}/review-runs")

    async def decide_proposal(
        self, model_id: str, proposal_id: str, decision: str, note: str = "",
        expires_at: str = "", record_only: bool = False, amended_text: str = "",
        model_version: int = 0, accept_removals: list[str] | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/proposals/{proposal_id}/decide.

        Accept, reject, or reconsider a rejected proposal. ``expires_at``
        (ISO 8601) is when an accepted assumption lapses; it is sent only
        when given. ``record_only`` accepts parked answers without starting
        the extraction they complete; sent only when set. ``amended_text``
        is the wording an accepted assumption takes; sent only when given.
        Returns ``{proposal, effect}``; a refusal surfaces as an HTTP 403
        whose detail carries ``escalation_id``.
        """
        body: dict[str, Any] = {"decision": decision, "note": note}
        if model_version:
            body["model_version"] = model_version
        if accept_removals:
            body["accept_removals"] = list(accept_removals)
        if expires_at:
            body["expires_at"] = expires_at
        if record_only:
            body["record_only"] = True
        if amended_text:
            body["amended_text"] = amended_text
        return await self._post(
            f"/api/models/{_seg(model_id)}/proposals/{_seg(proposal_id)}/decide", body,
        )

    async def decide_proposals(
        self, model_id: str, decisions: list[dict], *, note: str = "",
        expires_at: str = "", record_only: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/proposals/decide: up to 200 decisions
        of one model, each ``{proposal_id, decision}``, each in its own
        transaction. Returns ``{model_id, results, decided, refused}``."""
        body: dict[str, Any] = {"decisions": [dict(d) for d in decisions], "note": note}
        if expires_at:
            body["expires_at"] = expires_at
        if record_only:
            body["record_only"] = True
        return await self._post(f"/api/models/{_seg(model_id)}/proposals/decide", body)

    async def start_decide_proposals(
        self, model_id: str, decisions: list[dict], *, note: str = "",
        expires_at: str = "", record_only: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/proposals/decide-job: the same decisions
        as a background job; answers ``{job_id}``, polled at
        ``/api/operations/{job_id}``, whose result is the decisions' answer."""
        body: dict[str, Any] = {"decisions": [dict(d) for d in decisions], "note": note}
        if expires_at:
            body["expires_at"] = expires_at
        if record_only:
            body["record_only"] = True
        return await self._post(f"/api/models/{_seg(model_id)}/proposals/decide-job", body)

    async def decide_drift_intent(
        self, model_id: str, finding_id: str, intent: str, control_id: str = "",
        head_commit: str = "", note: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/findings/{finding_id}/drift-intent.

        Decide whether a description-drift finding was intended or is a
        defect of the code; a refusal surfaces as an HTTP 403 whose detail
        carries ``escalation_id``."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/findings/{_seg(finding_id)}/drift-intent",
            {"intent": intent, "control_id": control_id, "head_commit": head_commit,
             "note": note},
        )

    async def declare_code_baseline(
        self, model_id: str, repo: str, commit: str, rationale: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/seen/baselines.

        Declare that the model describes the code at a commit of a repository,
        in the model's current scope; a refusal surfaces as an HTTP 403 whose
        detail carries ``escalation_id``."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/seen/baselines",
            {"repo": repo, "commit": commit, "rationale": rationale},
        )

    async def get_design_leverage(
        self, model_id: str, include_design_moves: bool = False, top: int = 5,
    ) -> dict:
        """GET /api/models/{model_id}/design-leverage.

        Read-only ranking of what removing each attacker position or asset
        by design would take out of the matrix.
        """
        return await self._get(
            f"/api/models/{_seg(model_id)}/design-leverage",
            params={"include_design_moves": include_design_moves, "top": top},
        )

    async def set_model_provenance(
        self,
        model_id: str,
        kind: str,
        repo_url: str = "",
        commit_sha: str = "",
        ref: str = "",
        source_ref: str = "",
        source_url: str = "",
    ) -> dict:
        """PUT /api/models/{model_id}/provenance.

        Records where the model's description came from. Bumps the model
        version. Returns ``{id, version, description_provenance}``.
        """
        return await self._put(
            f"/api/models/{_seg(model_id)}/provenance",
            {
                "kind": kind,
                "repo_url": repo_url,
                "commit_sha": commit_sha,
                "ref": ref,
                "source_ref": source_ref,
                "source_url": source_url,
            },
        )

    async def list_decisions(
        self,
        model_id: str,
        agent_only: bool = False,
        outside_policy_only: bool = False,
        decision: str = "",
        limit: int = 0,
    ) -> dict:
        """GET /api/models/{model_id}/decisions[?agent_only=&outside_policy_only=&decision=&limit=].

        Read-only. Only non-default filters are sent as query params
        (booleans as ``true``/``false``). Returns ``{model_id,
        model_version, items, count, total}`` newest first.
        """
        params: dict[str, Any] = {}
        if agent_only:
            params["agent_only"] = "true"
        if outside_policy_only:
            params["outside_policy_only"] = "true"
        if decision:
            params["decision"] = decision
        if limit:
            params["limit"] = limit
        return await self._get(
            f"/api/models/{_seg(model_id)}/decisions", params=params or None,
        )

    async def reconfirm_decision(self, model_id: str, decision_id: str,
                                 rationale: str = "", holds: bool = True) -> dict:
        """POST /api/models/{model_id}/decisions/{decision_id}/reconfirm:
        whether the decision still holds, read against the code as it is now."""
        return await self._post(
            f"/api/models/{_seg(model_id)}/decisions/{_seg(decision_id)}/reconfirm",
            {"rationale": rationale, "holds": holds})

    # ------------------------------------------------------------------
    # Behavioural model
    # ------------------------------------------------------------------

    @staticmethod
    def _behavioural(model_id: str, tail: str = "") -> str:
        return f"/api/models/{_seg(model_id)}/behavioural-model{tail}"

    async def get_behavioural_model(
        self,
        model_id: str,
        view: str = "full",
        wait_seconds: int = 0,
        offset: int = 0,
        limit: int | None = None,
    ) -> dict:
        """GET /api/models/{model_id}/behavioural-model[?view=&wait_seconds=&offset=&limit=].

        Read-only. Returns the status (``none``, ``needs_answers``,
        ``extracted``, ``confirmed``, ``stale`` or ``extracting``), the
        model, its ``ir_hash``, the open questions, the answers collected and
        not yet extracted, a summary of the links, the extraction queued or
        running (``extraction.job``, null when none, with its ``progress``)
        and what the last one could not keep (``extraction.dropped_elements``),
        what the flow waits on (``waiting_on``) and ``poll_after_seconds``.

        ``view`` ``status`` serves no IR and no questions; ``questions``
        serves that and the open questions from ``offset``, ``limit`` of
        them; ``answers`` serves every stored answer, standing first, then
        those a later fact replaced, paged the same way, without the IR.
        ``wait_seconds`` (at most 50) answers once the extraction job's
        state, pass or calls completed change, or when the time is up. Only
        values other than the defaults are sent.
        """
        params: dict[str, Any] = {}
        if view and view != "full":
            params["view"] = view
        if wait_seconds:
            params["wait_seconds"] = int(wait_seconds)
        if offset:
            params["offset"] = int(offset)
        if limit is not None:
            params["limit"] = int(limit)
        return await self._get(self._behavioural(model_id), params=params or None)

    async def extract_behavioural_model(
        self,
        model_id: str,
        confirm_estimate: bool = False,
        model_version: int | None = None,
        set_revision: int | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/extract.

        Estimate, and with ``confirm_estimate`` queue, the extraction of a
        behavioural model for a model that has none. A confirmation names the
        ``model_version`` and ``set_revision`` the estimate reported; each is
        sent only when given.

        A refusal is an answer, not an error: 402 (the balance cannot cover
        the estimate) and 409 (the model already has a behavioural model, a
        build holds it, or it changed since the estimate) come back as
        ``{"confirmed": False, "http_status": ..., **detail}`` so a caller can
        relay them. Any other failure raises.
        """
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if model_version is not None:
            body["model_version"] = int(model_version)
        if set_revision is not None:
            body["set_revision"] = int(set_revision)
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/extract"), json=body)
        if resp.status_code in (402, 409):
            return {"confirmed": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def regenerate_behavioural_model(
        self,
        model_id: str,
        confirm_estimate: bool = False,
        model_version: int | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/regenerate.

        Estimate, and with ``confirm_estimate`` queue, a regeneration: an
        independent reading of the model's text and the answers that stand,
        compared with the behavioural model, writing nothing to it. A
        confirmation names the ``model_version`` the estimate reported.

        A refusal is an answer, not an error: 402 (the balance cannot cover
        the estimate) and 409 (the model changed since the estimate, or a
        job of the model is queued or running) come back as ``{"confirmed":
        False, "http_status": ..., **detail}`` so a caller can relay them.
        Any other failure raises.
        """
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if model_version is not None:
            body["model_version"] = int(model_version)
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/regenerate"), json=body)
        if resp.status_code in (402, 409):
            return {"confirmed": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def reread_behavioural_description(
        self,
        model_id: str,
        confirm_estimate: bool = False,
        model_version: int | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/reread.

        Estimate, and with ``confirm_estimate`` queue, the re-reading of the
        description changes nothing has read into the behavioural model yet.
        A confirmation names the ``model_version`` the estimate reported.
        402 and 409 come back as ``{"confirmed": False, "http_status": ...,
        **detail}``; any other failure raises.
        """
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if model_version is not None:
            body["model_version"] = int(model_version)
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/reread"), json=body)
        if resp.status_code in (402, 409):
            return {"confirmed": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def answer_behavioural_questions(
        self,
        model_id: str,
        answers: list[dict],
        extract_now: bool = False,
        dry_run: bool = False,
        collect_only: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/answers.

        Answers open questions, many in one call; each answer is
        ``{"question_id", "text"?, "disposition"?, "structured"?,
        "contradicts"?}``, a fact unless it names a disposition the question
        lists. Creates a model version, and queues the extraction (billed to
        the caller) once every open owner question has an answer or when
        ``extract_now`` asks for it; the call returns at once with ``queued``
        and ``extraction.job``. ``extract_now`` while an extraction is queued
        or running, or with no answer since it started, is refused 409
        ``extraction_running``.

        ``dry_run`` returns ``{model_id, model_version, dry_run: true,
        outcome}``, what the answers would do, and records nothing: no
        version, no ledger row, no escalation. Sent only when set.
        """
        body: dict[str, Any] = {"answers": list(answers),
                                "extract_now": bool(extract_now)}
        if dry_run:
            body["dry_run"] = True
        if collect_only:
            body["collect_only"] = True
        return await self._post(self._behavioural(model_id, "/answers"), body)

    async def get_cited_spans(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/behavioural-model/cited-spans: the code
        each answer cites, what CI last found there, and the answers left
        unconfirmed (``unconfirmed``)."""
        return await self._get(self._behavioural(model_id, "/cited-spans"))

    async def reconfirm_behavioural_answer(
        self, model_id: str, question_id: str, cites: list[dict], note: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/cited-spans/reconfirm:
        the answer still holds, read again from the code as it is now."""
        return await self._post(self._behavioural(model_id, "/cited-spans/reconfirm"),
                                {"question_id": question_id, "cites": list(cites),
                                 "note": note})

    async def edit_behavioural_element(
        self, model_id: str, collection: str, element: dict,
        model_version: int | None = None, dry_run: bool = False,
    ) -> dict:
        """PUT /api/models/{model_id}/behavioural-model/elements.

        Replaces (or adds) one element in ``collection`` as a person wrote
        it. Creates a model version, and voids a confirmation.

        ``model_version`` is the version the element was read at; the API
        refuses the edit with 409 ``element_changed`` when that element
        changed since, and the refusal comes back as ``{"changed": False,
        "http_status": 409, **detail}`` (the element as it stands now and
        the current ``model_version``); any other failure raises.
        ``dry_run`` writes nothing and returns ``{dry_run: true, changed,
        closes, raises, kind, ...}``. Each is sent only when given.
        """
        body: dict[str, Any] = {"collection": collection, "element": element}
        if model_version is not None:
            body["model_version"] = int(model_version)
        if dry_run:
            body["dry_run"] = True
        resp = await self._request_with_idempotency(
            "PUT", self._behavioural(model_id, "/elements"), json=body)
        if resp.status_code == 409:
            detail = self._refusal(resp)
            if detail.get("code") == "element_changed":
                return {"changed": False, "http_status": 409, **detail}
        resp.raise_for_status()
        return resp.json()

    async def start_edit_behavioural_element(
        self, model_id: str, collection: str, element: dict,
        model_version: int | None = None,
    ) -> dict | None:
        """POST /api/models/{model_id}/behavioural-model/elements/edit-job.

        Starts the element edit as a background job and returns ``{"job_id":
        ...}`` to poll: an edit over a large model can outlast a request. The
        job's result is what :meth:`edit_behavioural_element` gets, or, where
        the edit is refused, ``{"refused": True, "http_status", "detail"}``.
        None where the server offers no job route (one older than it), for
        the caller to edit in one request instead.
        """
        body: dict[str, Any] = {"collection": collection, "element": element}
        if model_version is not None:
            body["model_version"] = int(model_version)
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/elements/edit-job"), json=body)
        if resp.status_code in (404, 405) and self._refusal(resp).get("code") is None:
            return None
        resp.raise_for_status()
        return resp.json()

    async def remove_behavioural_element(
        self, model_id: str, collection: str, element_id: str,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/elements/remove.

        Removes an element the owner says the system does not have; every
        later extraction withholds it. Creates a model version, and voids a
        confirmation.
        """
        return await self._post(
            self._behavioural(model_id, "/elements/remove"),
            {"collection": collection, "element_id": element_id},
        )

    async def mark_behavioural_premise(
        self, model_id: str, answer_id: str, premise: bool, dry_run: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/premise/preview, then,
        unless ``dry_run``, POST .../premise.

        The preview writes nothing: it answers what the mark would do and
        cost, refused as the mark is. The mark, or its clearing, creates a
        model version, none where the fact already reads so. A server with no
        preview answers 404, and nothing is then marked.
        """
        body = {"clarification_id": answer_id, "premise": premise}
        preview = await self._post(self._behavioural(model_id, "/premise/preview"), body)
        if dry_run:
            return preview
        return await self._post(self._behavioural(model_id, "/premise"), body)

    async def release_behavioural_element(
        self, model_id: str, collection: str, element_id: str,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/elements/release.

        Returns an element held as written to the rank an extraction gives:
        the next extraction reads it again. Creates a model version.
        """
        return await self._post(
            self._behavioural(model_id, "/elements/release"),
            {"collection": collection, "element_id": element_id},
        )

    async def release_behavioural_elements(
        self, model_id: str, elements: list[dict],
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/elements/release-many.

        Releases several elements held as written in one model version, each
        answered in ``results``; no version where none was held.
        """
        return await self._post(
            self._behavioural(model_id, "/elements/release-many"),
            {"elements": elements},
        )

    async def confirm_behavioural_model(
        self, model_id: str, ir_hash: str, note: str = "",
        confirm_estimate: bool = False, model_version: int | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/confirm.

        Confirms the model whose ``ir_hash`` the caller reviewed. Creates a
        model version. Where a regeneration is owed before certification the
        confirmation is a paid act: without ``confirm_estimate`` the answer
        carries the itemised ``estimate`` and nothing is charged or written;
        with it, ``model_version`` names the version the estimate was given
        for. ``confirm_estimate`` and ``model_version`` are sent only when
        set.

        A 402 (the balance cannot cover the estimate) and a 409 (the version
        moved, a job is running, the estimate is still computing) are answers,
        not errors: they come back as
        ``{"confirmed": False, "http_status": ..., **detail}`` so a caller can
        relay them. Any other failure, a 403 refusal included, raises.
        """
        body: dict[str, Any] = {"ir_hash": ir_hash, "note": note}
        if confirm_estimate:
            body["confirm_estimate"] = True
        if model_version is not None:
            body["model_version"] = int(model_version)
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/confirm"), json=body)
        if resp.status_code in (402, 409):
            return {"confirmed": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def accept_behavioural_proposal(
        self, model_id: str, proposal_id: str, model_version: int,
        accept_removals: list[str] | None = None, note: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/proposals/{proposal_id}/accept.

        Accepts a proposal made on ``model_version``, naming every removal or
        supersede it lists in ``accept_removals``. Creates a model version.

        A 409 (the version moved, a listed removal is not accepted) and a 404
        (no such proposal) are answers, not errors: they come back as
        ``{"accepted": False, "http_status": ..., **detail}`` so a caller can
        relay them. Any other failure, a 403 refusal included, raises.
        """
        body: dict[str, Any] = {"model_version": int(model_version),
                                "accept_removals": list(accept_removals or [])}
        if note:
            body["note"] = note
        resp = await self._request_with_idempotency(
            "POST",
            self._behavioural(model_id, f"/proposals/{_seg(proposal_id)}/accept"),
            json=body)
        if resp.status_code in (404, 409):
            return {"accepted": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def decline_behavioural_proposal(
        self, model_id: str, proposal_id: str, model_version: int, note: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/proposals/{proposal_id}/decline.

        Declines a proposal read on ``model_version``: nothing is written to
        the model, the proposal is not offered again while it is unchanged,
        and its question stays open.

        A 409 (the version moved) and a 404 (no such proposal) are answers,
        not errors: they come back as ``{"declined": False, "http_status":
        ..., **detail}``. Any other failure, a 403 refusal included, raises.
        """
        body: dict[str, Any] = {"model_version": int(model_version)}
        if note:
            body["note"] = note
        resp = await self._request_with_idempotency(
            "POST",
            self._behavioural(model_id, f"/proposals/{_seg(proposal_id)}/decline"),
            json=body)
        if resp.status_code in (404, 409):
            return {"declined": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def get_behavioural_duplicates(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/behavioural-model/duplicates.

        Read-only. The pairs of actions or stores offered as possible
        duplicates, each ``{kept, duplicate, kind, collection, model_version}``.
        """
        return await self._get(self._behavioural(model_id, "/duplicates"))

    async def decide_behavioural_duplicate(
        self, model_id: str, kept: str, duplicate: str, same: bool, model_version: int,
        note: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/duplicates/decide.

        Decides an offered pair the same (the duplicate merged into
        ``kept``) or different, read on ``model_version``.

        A 409 (the version moved, or something names the duplicate) and a
        404 (the pair is not offered) are answers, not errors: they come
        back as ``{"decided": False, "http_status": ..., **detail}``. Any
        other failure, a 403 refusal included, raises.
        """
        body: dict[str, Any] = {"model_version": int(model_version), "kept": kept,
                                "duplicate": duplicate, "same": bool(same)}
        if note:
            body["note"] = note
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/duplicates/decide"), json=body)
        if resp.status_code in (404, 409):
            return {"decided": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def get_behavioural_links(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/behavioural-model/links.

        Read-only. The nodes, the links and whether each counts, the
        proposals with the ``proposals_hash`` a bulk acceptance names, the
        link questions and what repair would propose.
        """
        return await self._get(self._behavioural(model_id, "/links"))

    async def declare_behavioural_link(
        self, model_id: str, node_id: str, entity_id: str,
        component_id: str = "",
    ) -> dict:
        """PUT /api/models/{model_id}/behavioural-model/links/{node_id}.

        Declares the asset (or trust boundary) an element (or zone) is.
        Creates no model version.
        """
        return await self._put(
            self._behavioural(model_id, f"/links/{_seg(node_id)}"),
            {"entity_id": entity_id, "component_id": component_id},
        )

    async def match_behavioural_links(self, model_id: str, *,
                                      confirm_estimate: bool = False) -> dict:
        """POST /api/models/{model_id}/behavioural-model/links/match: the
        nodes never matched and the estimate; confirmed, ``{job_id}`` of the
        matching job."""
        return await self._post(self._behavioural(model_id, "/links/match"),
                                {"confirm_estimate": bool(confirm_estimate)})

    async def accept_behavioural_link_proposals(
        self, model_id: str, proposals_hash: str,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/links/accept.

        Declares every proposal as shown, naming the ``proposals_hash``
        reviewed.
        """
        return await self._post(
            self._behavioural(model_id, "/links/accept"),
            {"proposals_hash": proposals_hash},
        )

    async def get_behavioural_attackers(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/behavioural-model/attackers.

        Read-only. The attacker closure: ``applies``, the model's
        ``credential_classes``, the attackers ``proposals`` (each with its
        ``credential_classes``, ``privileges_required``, ``capability`` and
        ``objectives``), those ``dismissed`` with why, and the ``questions``
        asking what an attacker holds.
        """
        return await self._get(self._behavioural(model_id, "/attackers"))

    async def answer_attacker_credentials(
        self, model_id: str, attacker_id: str, credential_classes: list[str],
        zones: list[str] | None = None,
    ) -> dict:
        """PUT /api/models/{model_id}/behavioural-model/attackers/{attacker_id}/credentials.

        Says which credential classes the attacker holds (none: it holds no
        credential). ``zones``, sent only when given, says the zones it
        stands in, replacing those it stated (an empty list clears them).
        Creates a model version.
        """
        body: dict[str, Any] = {"credential_classes": list(credential_classes)}
        if zones is not None:
            body["zones"] = list(zones)
        return await self._put(
            self._behavioural(model_id, f"/attackers/{_seg(attacker_id)}/credentials"),
            body,
        )

    async def add_proposed_attacker(
        self, model_id: str, credential_classes: list[str], zone: str | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/attackers/proposals/add.

        Adds the attacker the closure proposes for the credential set, rated
        by one call charged to the caller (``rating_source`` says whether a
        rating answered); ``zone``, sent only when given, names a part of the
        open zones where another proposal holds the same set. Creates a model
        version.
        """
        body: dict[str, Any] = {"credential_classes": list(credential_classes)}
        if zone:
            body["zone"] = zone
        return await self._post(
            self._behavioural(model_id, "/attackers/proposals/add"), body)

    async def dismiss_proposed_attacker(
        self, model_id: str, credential_classes: list[str], reason: str,
        zones: list[str] | None = None, zone: str | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/attackers/proposals/dismiss.

        Dismisses the attacker the closure proposes for the credential set,
        with why; ``zones`` dismisses those zones of a part of the open zones
        alone, and ``zone`` names the part; each sent only when given.
        Creates a model version.
        """
        body: dict[str, Any] = {"credential_classes": list(credential_classes),
                                "reason": reason}
        if zones:
            body["zones"] = list(zones)
        if zone:
            body["zone"] = zone
        return await self._post(
            self._behavioural(model_id, "/attackers/proposals/dismiss"), body)

    async def split_grouped_attacker(
        self, model_id: str, attacker_id: str, parts: list[list[str]],
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/attackers/{attacker_id}/split.

        Splits a grouped attacker into the parts offered, each named by its
        zones as reviewed: the parts added (one rating call each, charged to
        the caller), its control mappings carried to the parts of its
        privilege, and it removed. Creates a model version.
        """
        return await self._post(
            self._behavioural(model_id, f"/attackers/{_seg(attacker_id)}/split"),
            {"parts": [list(p) for p in parts]},
        )

    async def keep_attacker_whole(
        self, model_id: str, attacker_id: str, reason: str,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/attackers/{attacker_id}/split/dismiss.

        Keeps a grouped attacker whole, with why: its split is no longer
        offered while that stands. Creates a model version.
        """
        return await self._post(
            self._behavioural(model_id, f"/attackers/{_seg(attacker_id)}/split/dismiss"),
            {"reason": reason},
        )

    # ------------------------------------------------------------------
    # Inventory judgements
    # ------------------------------------------------------------------

    @staticmethod
    def _inventory(model_id: str, tail: str) -> str:
        return f"/api/models/{_seg(model_id)}/inventory{tail}"

    async def get_inventory_judgements(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/inventory/judgements.

        Read-only. What the per-entity checks found about duplicate entries
        and taxonomy tags, with the decisions and declarations in force.
        """
        return await self._get(self._inventory(model_id, "/judgements"))

    async def request_inventory_checks(
        self, model_id: str, confirm_estimate: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/inventory/judgements/request.

        Estimates, and with ``confirm_estimate`` queues, the checks the
        inventory lacks. Without it nothing is queued and the answer carries
        the ``estimate`` (credits, the platform's share, by kind) and
        ``confirmed`` false; with it the checks the estimate described are
        queued (``queued``, ``platform``) and ``confirmed`` is true.

        A 402 (the balance cannot cover the estimate) is an answer, not an
        error: it comes back as ``{"confirmed": False, "http_status": 402,
        **detail}`` so a caller can relay it. Any other failure, a 403
        refusal included, raises.
        """
        resp = await self._request_with_idempotency(
            "POST", self._inventory(model_id, "/judgements/request"),
            json={"confirm_estimate": bool(confirm_estimate)})
        if resp.status_code == 402:
            return {"confirmed": False, "http_status": 402, **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def decide_inventory_pair(
        self, model_id: str, entity_kind: str, a: str, b: str, verdict: str,
        rationale: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/inventory/pairs.

        Decides that two entries of one kind are, or are not, one entity; a
        refusal surfaces as an HTTP 403 whose detail carries
        ``escalation_id``.
        """
        return await self._post(self._inventory(model_id, "/pairs"), {
            "entity_kind": entity_kind, "a": a, "b": b, "verdict": verdict,
            "rationale": rationale})

    async def declare_inventory_tags(
        self, model_id: str, entity_kind: str, entity_id: str, tags: list[dict],
        rationale: str = "",
    ) -> dict:
        """POST /api/models/{model_id}/inventory/tags.

        Declares the taxonomy primitives an entity answers, each ``{primitive,
        implied_type}``; a refusal surfaces as an HTTP 403 whose detail
        carries ``escalation_id``.
        """
        return await self._post(self._inventory(model_id, "/tags"), {
            "entity_kind": entity_kind, "entity_id": entity_id,
            "tags": list(tags), "rationale": rationale})

    async def check_entity_quality(self, model_id: str, entity_ids: list[str],
                                   confirm_estimate: bool = False) -> dict:
        """POST /api/models/{model_id}/inventory/quality/check.

        Estimates, and with ``confirm_estimate`` queues, the quality check of
        each named entity (every one when none is named) that has no current
        verdict and none queued; answers where each stands and who pays.
        """
        return await self._post(self._inventory(model_id, "/quality/check"), {
            "entity_ids": list(entity_ids), "confirm_estimate": bool(confirm_estimate)})

    async def apply_entity_proposals(self, model_id: str, proposals: list[dict]) -> dict:
        """POST /api/models/{model_id}/entities/apply-proposals.

        Accepts the quality check's correction of each named entity, each
        ``{entity_id, input_hash, proposal_hash}``, in one new model version;
        answers one outcome per entity.
        """
        return await self._post(f"/api/models/{_seg(model_id)}/entities/apply-proposals",
                                {"proposals": [dict(p) for p in proposals]})

    async def start_apply_entity_proposals(self, model_id: str, proposals: list[dict]) -> dict:
        """POST /api/models/{model_id}/entities/apply-proposals-job: the same
        apply as a background job; answers ``{job_id}``, polled at
        ``/api/operations/{job_id}``, whose result is the apply's answer."""
        return await self._post(f"/api/models/{_seg(model_id)}/entities/apply-proposals-job",
                                {"proposals": [dict(p) for p in proposals]})

    async def settle_entity_rating(self, model_id: str, entity_id: str, entity_kind: str,
                                   choice: str, pair_hash: str, factors: Optional[dict] = None,
                                   rationale: str = "", change_reason: str = "") -> dict:
        """POST /api/models/{model_id}/entities/{entity_id}/rating/settle.

        Settles the rating held pending for an asset or attacker: keep the
        person's, take the model's, or set another, naming the pair as read.
        """
        body: dict = {"entity_kind": entity_kind, "choice": choice, "pair_hash": pair_hash}
        if factors:
            body["factors"] = dict(factors)
        if rationale:
            body["rationale"] = rationale
        if change_reason:
            body["change_reason"] = change_reason
        return await self._post(
            f"/api/models/{_seg(model_id)}/entities/{_seg(entity_id)}/rating/settle", body)

    async def answer_entity_question(self, model_id: str, entity_id: str, text: str,
                                     input_hash: str) -> dict:
        """POST /api/models/{model_id}/entities/{entity_id}/answer.

        Answers the question the quality check asked about an entity, under
        the ``input_hash`` its verdict was read with.
        """
        return await self._post(f"/api/models/{_seg(model_id)}/entities/{_seg(entity_id)}/answer",
                                {"text": text, "input_hash": input_hash})

    async def get_control_delta(self, model_id: str, control_id: str) -> dict:
        """GET /api/models/{model_id}/behavioural-model/controls/{control_id}/delta.

        Read-only. The delta served for the control's text as it stands, with
        its status (``absent``, ``pending``, ``checked``, ``failed`` or
        ``declared``).
        """
        return await self._get(
            self._behavioural(model_id, f"/controls/{_seg(control_id)}/delta"))

    async def submit_control_delta(
        self,
        model_id: str,
        control_id: str,
        edits: list[dict],
        unexpressed: list[dict] | None = None,
    ) -> dict:
        """PUT /api/models/{model_id}/behavioural-model/controls/{control_id}/delta.

        Submits a draft of the control's delta: edits to the behavioural
        model, each quoting the control's own text. Checked against the text
        by one call billed to the caller; never declared. Writes no control,
        set revision or model version.
        """
        return await self._put(
            self._behavioural(model_id, f"/controls/{_seg(control_id)}/delta"),
            {"edits": list(edits), "unexpressed": list(unexpressed or [])},
        )

    async def declare_control_delta(
        self,
        model_id: str,
        control_id: str,
        nothing_spans: list[dict] | None = None,
        resolutions: list[dict] | None = None,
        placements: list[dict] | None = None,
        declaration_hash: str = "",
        confirm: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/controls/{control_id}/delta/declare.

        Without ``confirm``: the preview of declaring the delta as served,
        with its ``declaration_hash`` and what stops it. With it: the
        declaration naming that hash, a person's act only.
        """
        body: dict = {"nothing_spans": list(nothing_spans or []),
                      "resolutions": list(resolutions or []),
                      "placements": list(placements or []), "confirm": confirm}
        if declaration_hash:
            body["declaration_hash"] = declaration_hash
        return await self._post(
            self._behavioural(model_id, f"/controls/{_seg(control_id)}/delta/declare"), body)

    async def request_delta_second_reading(
        self,
        model_id: str,
        control_ids: list[str],
        confirm_estimate: bool = False,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/deltas/second-reading.

        Estimate, and with ``confirm_estimate`` make, a second reading of the
        controls' text into deltas, billed to the caller.
        """
        return await self._post(
            self._behavioural(model_id, "/deltas/second-reading"),
            {"control_ids": list(control_ids), "confirm_estimate": confirm_estimate},
        )

    async def get_behavioural_threats(
        self,
        model_id: str,
        co_id: str = "",
        offset: int = 0,
        limit: int | None = None,
        standing: str = "",
    ) -> dict:
        """GET /api/models/{model_id}/behavioural-model/threats[?co_id=&standing=&offset=&limit=].

        Read-only. The possible threats found per live control objective,
        with the default questions whose answers would remove them, a page at
        a time: ``co_id`` one objective, ``standing`` one standing, ``offset``
        and ``limit`` (the API's default 25, at most 200). The answer carries
        ``total``, ``next_offset`` (null at the end) and ``truncated`` (the
        page was cut short to stay under the API's size bound). Only values
        given are sent.
        """
        params: dict[str, Any] = {}
        if co_id:
            params["co_id"] = co_id
        if standing:
            params["standing"] = standing
        if offset:
            params["offset"] = int(offset)
        if limit is not None:
            params["limit"] = int(limit)
        return await self._get(self._behavioural(model_id, "/threats"),
                               params=params or None)

    async def request_model_check(
        self,
        model_id: str,
        confirm_estimate: bool = False,
        model_version: int | None = None,
        set_revision: int | None = None,
        obligations: list[str] | None = None,
        scope: dict | None = None,
    ) -> dict:
        """POST /api/models/{model_id}/behavioural-model/check.

        Estimate, and with ``confirm_estimate`` queue, a model check of the
        obligations the analysis could not settle. A confirmation names the
        ``model_version`` and ``set_revision`` the estimate reported; each is
        sent only when given. ``obligations`` names obligations to cover in
        place of the default, ``scope`` a smaller scope than the declared one.

        A refusal is an answer, not an error: 402 (the balance cannot cover
        the estimate), 409 (the model cannot be checked now, or changed since
        the estimate) and 503 (checks are not priced or cannot run here) come
        back as ``{"confirmed": False, "http_status": ..., **detail}`` so a
        caller can relay them. Any other failure raises.
        """
        body: dict[str, Any] = {"confirm_estimate": bool(confirm_estimate)}
        if model_version is not None:
            body["model_version"] = int(model_version)
        if set_revision is not None:
            body["set_revision"] = int(set_revision)
        if obligations:
            body["obligations"] = list(obligations)
        if scope:
            body["scope"] = dict(scope)
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/check"), json=body)
        if resp.status_code in (402, 409, 503):
            return {"confirmed": False, "http_status": resp.status_code,
                    **self._refusal(resp)}
        resp.raise_for_status()
        return resp.json()

    async def get_model_check(self, model_id: str) -> dict:
        """GET /api/models/{model_id}/behavioural-model/check.

        Read-only. The model's live model check, else its latest
        (``status: "none"`` when there is none): its status, stage, what it
        covers, the differences its independent extraction found, the results
        of its runs and ``terminal``.
        """
        return await self._get(self._behavioural(model_id, "/check"))

    async def pause_model_check(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/behavioural-model/check/pause.

        ``409 not_running`` (no check is live) is an answer, not an error: it
        comes back as ``{"paused": False, "http_status": 409, **detail}``.
        Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/check/pause"))
        if resp.status_code == 409:
            return {"paused": False, "http_status": 409, **self._refusal(resp)}
        resp.raise_for_status()
        return {"paused": True, **resp.json()}

    async def resume_model_check(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/behavioural-model/check/resume.

        A refusal is an answer, not an error: 409 (the check is still
        stopping, or is not paused) comes back as ``{"resumed": False,
        "http_status": 409, **detail}``. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/check/resume"))
        if resp.status_code == 409:
            return {"resumed": False, "http_status": 409, **self._refusal(resp)}
        resp.raise_for_status()
        return {"resumed": True, **resp.json()}

    async def discard_model_check(self, model_id: str) -> dict:
        """POST /api/models/{model_id}/behavioural-model/check/discard.

        A refusal is an answer, not an error: 409 (the check is running, or
        none is live) comes back as ``{"discarded": False, "http_status": 409,
        **detail}``. Any other failure raises."""
        resp = await self._request_with_idempotency(
            "POST", self._behavioural(model_id, "/check/discard"))
        if resp.status_code == 409:
            return {"discarded": False, "http_status": 409, **self._refusal(resp)}
        resp.raise_for_status()
        return {"discarded": True, **resp.json()}
