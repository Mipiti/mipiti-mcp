"""The instructions fit a client, and send the agent to the playbook.

A client shows a server's instructions only up to a size of its own, so they
stay under ``INSTRUCTIONS_MAX_CHARS`` for every tier and role, and they send
the agent to ``get_review_playbook``, from which the platform serves the guide
to every tool. That every tool is named in the guide is checked where the
guide lives, on the platform.
"""

import pytest

from mipiti_mcp import server

TIERS = [("pro", "user"), ("organization", "user"), ("enterprise", "superadmin"),
         ("developer", "user"), ("developer", "admin")]


@pytest.mark.parametrize("tier,role", TIERS)
def test_the_instructions_fit_a_client_and_send_the_agent_to_the_playbook(tier, role):
    text = server.build_instructions(tier, role)
    assert len(text) <= server.INSTRUCTIONS_MAX_CHARS, (
        f"the instructions are {len(text)} characters: a client may cut them past its "
        f"cap. Keep them under {server.INSTRUCTIONS_MAX_CHARS}; guidance beyond what an "
        "agent needs before its first call belongs in the platform's guide.")
    assert "`get_review_playbook`" in text and "`refine_threat_model`" in text
    assert "never paste code into an answer" in text
    assert "no file path or line number in clear" in text


def test_the_package_carries_no_guide():
    """The guide to the tools is the platform's; the package keeps only the
    instructions and the tool descriptions."""
    assert not hasattr(server, "build_guide")
    assert server._INSTRUCTION_PARTS == [server._INSTRUCTIONS_CORE]
