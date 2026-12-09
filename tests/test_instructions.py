"""The instructions' version, and what the tool descriptions an agent reads
say. What the guide to the tools says is checked where the guide lives, on
the platform."""

import pytest

from mipiti_mcp.server import _SERVER_VERSION, build_instructions


@pytest.mark.parametrize("tier,role", [("pro", "user"), ("developer", "user")])
def test_server_version_is_interpolated(tier: str, role: str) -> None:
    """The instructions carry the real server_version, never a placeholder:
    every tool call echoes it, and the version-check middleware refuses a
    call naming anything else. Both directions: the value present, the
    placeholder absent."""
    text = build_instructions(tier=tier, role=role)
    assert "{_SERVER_VERSION}" not in text
    assert f"`{_SERVER_VERSION}`" in text


def _tool_doc(name: str) -> str:
    """The rendered description an agent actually reads for one tool."""
    import mipiti_mcp.server as srv

    fn = getattr(srv, name)
    return (getattr(fn, "__doc__", "") or "") + (
        getattr(getattr(fn, "fn", None), "__doc__", "") or "")


def _flat_doc(name: str) -> str:
    """A tool's rendered description with line wrapping collapsed, so a
    phrase check does not depend on where the docstring breaks a line."""
    return " ".join(_tool_doc(name).split())


def test_auto_resolved_is_filterable():
    """An agent triaging findings has to be able to select the ones the
    platform closed, or it cannot tell them from the ones still open."""
    assert "auto_resolved" in _tool_doc("list_findings")


def test_auto_resolved_is_documented_as_distinct_from_the_human_closures():
    """'The gap is gone' and 'the gap does not matter' are opposite statements
    about residual risk. A reader who conflates them misreads the posture."""
    doc = _tool_doc("list_findings")
    assert "dismissed" in doc and "auto_resolved" in doc
    assert "not worth fixing" in doc or "does not matter" in doc


def test_auto_resolved_is_not_offered_as_a_manual_transition():
    """It asserts a condition is no longer reproduced — a claim only the
    platform can make from its own re-evaluation. Offering it as a manual
    status would invite an agent to forge that claim."""
    doc = _tool_doc("update_finding")
    settable = doc.split("New lifecycle status, one of", 1)[1].split(".", 1)[0]
    assert "auto_resolved" not in settable, (
        "auto_resolved is listed among the manually settable statuses"
    )
    assert "NOT settable" in doc or "not settable" in doc


# ---------------------------------------------------------------------------
# The typed soundness model: what the tool texts assert.
# ---------------------------------------------------------------------------


def test_the_create_side_extent_contract_is_published() -> None:
    """An extent supplied on a create is an attested declaration and is
    recorded with its reason; a narrowing is not declarable there at all.
    Both are stated where the caller reads the tool, so a plan is not built
    around a call that is refused."""
    doc = _flat_doc("add_attacker")
    assert "change_reason" in doc
    assert "Only ``whole`` is declarable on a create" in doc
    assert "edit_attacker" in doc


def test_a_resubmission_is_documented_as_an_in_place_re_pointing() -> None:
    """The row an agent already submitted keeps its id and its verdicts when
    the declaration changes. Calling that a supersession would have the agent
    look for a new row and a superseded count that never come back."""
    doc = _flat_doc("submit_assertions")
    assert "adopted onto the row that is already there" in doc
    assert "supersedes the earlier row" not in doc


def test_the_submission_surface_states_the_bound_and_not_the_grade() -> None:
    """Evidence strength is composed per clause, and the composed grade is
    read from the claim (``get_sufficiency``), not returned by a submission.
    So the submit text states the consequence -- the weakest clause bounds
    the control -- and leaves the field name to the read that answers it."""
    doc = _flat_doc("submit_assertions")
    assert "no more strongly than its weakest clause" in doc
    assert "soundness_tier" not in doc
    assert "soundness_tier" in _flat_doc("get_sufficiency")


def test_only_an_attested_seal_drops_reachability() -> None:
    doc = _flat_doc("add_trust_boundary")
    assert "only an ATTESTED seal" in doc and 'seal_source="attested"' in doc



def test_an_attestation_is_a_claim_never_a_for_all_proof() -> None:
    doc = _flat_doc("submit_attestation")
    assert "never a proof over every site" in doc
    assert "never a for-all one" in doc


def test_sufficiency_and_work_order_state_by_construction_first() -> None:
    for name in ("get_sufficiency", "get_control_work_order"):
        doc = _tool_doc(name)
        assert doc.index("typed_boundary") < doc.index("sink_default_deny"), name
        assert "required_evidence" in doc, name
        assert "suggested_submission" in doc, name
    doc = _flat_doc("get_sufficiency")
    assert "wrong CLASS" in doc
    doc_wo = _flat_doc("get_control_work_order")
    assert "clause_id" in doc_wo
    wo = _flat_doc("get_control_work_order")
    assert "GENERATED" in wo and "universal_rule" in wo and "sound_types" in wo
    assert "test_passes" not in wo


def test_entity_reads_expose_the_attacker_extent() -> None:
    doc = _tool_doc("get_entity")
    assert "surface_extent_source" in doc
    assert "add or edit them after" in _flat_doc("add_component")
    for name in ("add_asset", "edit_asset", "add_attacker", "edit_attacker"):
        d = _tool_doc(name)
        assert "`status`" not in d, name


def test_reading_a_verdict_is_not_described_as_queueing_one() -> None:
    """A read returns the stored verdict and queues nothing; the write that
    changed a control queues its re-evaluation. Text that says a read
    triggers one has an agent poll a read expecting it to converge."""
    for name in ("get_verification_report", "get_sufficiency"):
        doc = _flat_doc(name)
        assert "does not queue a re-evaluation" in doc, name
        assert "triggered" not in doc, name
    assert "queues a background re-evaluation" in _flat_doc("delete_assertion")
