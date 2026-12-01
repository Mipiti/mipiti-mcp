"""Every tool is named in the server instructions.

An agent plans from the instructions first: a tool they never name is found
only by an agent already reading the catalogue for it, and a flow that needs
it (a pair to decide, a queue row to work) goes unworked. So a new tool is
named in the instructions, in backticks, where its flow is described.

``UNNAMED`` holds the tools the instructions do not name yet. It only
shrinks: a tool named since is refused there, so the list stays exactly the
tools still owed a sentence.
"""

from mipiti_mcp import catalog, server

#: The tools the instructions do not name yet, each owed a sentence.
UNNAMED = frozenset({
    "accept_behavioural_proposal", "apply_control_changeset", "classify_model_cwe",
    "decide_proposal", "decide_proposals", "decline_behavioural_proposal",
    "get_behavioural_links", "get_cwe_catalog", "get_design_leverage", "get_export_status",
    "get_functional_objectives", "get_model_cwe_tags", "get_objective_grouping",
    "get_review_run", "match_behavioural_links", "model_coherence_report", "remap_control",
    "reread_behavioural_description", "resolve_verdict_divergences", "restore_entity",
    "revoke_co_disposition", "set_objective_grouping", "undo_composition_event",
})


def _unnamed() -> set[str]:
    names = {t.name for t in catalog._list_tools(server.mcp)}
    assert len(names) > 100, "the reader found too few tools to be reading the catalogue"
    text = server.build_instructions("enterprise", "superadmin")
    return {n for n in names if f"`{n}`" not in text}


def test_every_new_tool_is_named_in_the_instructions() -> None:
    missing = sorted(_unnamed() - UNNAMED)
    assert not missing, (
        f"tools the server instructions never name: {missing}. Name each where its flow "
        "is described, so an agent planning from the instructions finds it.")


def test_the_list_of_unnamed_tools_only_shrinks() -> None:
    named = sorted(UNNAMED - _unnamed())
    assert not named, f"named in the instructions now, so drop them from UNNAMED: {named}"
