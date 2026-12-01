"""Every tool is named in the server instructions.

An agent plans from the instructions first: a tool they never name is found
only by an agent already reading the catalogue for it, and a flow that needs
it (a pair to decide, a queue row to work) goes unworked. So every tool is
named in the instructions, in backticks, where its flow is described. The
fullest instructions are read (a tier that leaves out the compliance section
leaves out its tools with it).
"""

from mipiti_mcp import catalog, server


def test_every_tool_is_named_in_the_instructions() -> None:
    names = {t.name for t in catalog._list_tools(server.mcp)}
    assert len(names) > 100, "the reader found too few tools to be reading the catalogue"
    text = server.build_instructions("enterprise", "superadmin")
    missing = sorted(n for n in names if f"`{n}`" not in text)
    assert not missing, (
        f"tools the server instructions never name: {missing}. Name each where its flow "
        "is described, so an agent planning from the instructions finds it.")
