---
name: mipiti-review
description: Work a Mipiti threat model's review queue (proposals, behavioural questions, entity flags, decisions waiting on the owner, code the model has not seen) through the Mipiti MCP server. Use when asked to review, clear or work the decisions, proposals or questions of a Mipiti model, and after changing code a Mipiti model covers.
---

<!-- mipiti-mcp install-skill: this file is replaced when the skill is installed again -->

# Working a Mipiti model's review queue

The procedure lives on the server, so this skill never goes stale: read it
there every time.

0. Not sure which model? Call `get_review_playbook` without a model: it
   lists the workspace's models, says how to find the one for the system
   you are working on (a change to a modelled system refines its model), and
   indexes the guide to every tool (`section` returns one section).
1. Call `get_review_playbook` with the model's id before deciding anything.
   It returns the procedure for each kind of item, the model's open items,
   what you may decide under the workspace's delegation policy, the paid acts
   the open items lead to, and the review run your work is recorded under.
   Follow it.
2. Work the items you may decide in the order it gives. Gather decisions of
   one kind into one batch where a batch tool exists.
3. Pass `evidence` on every judgment: the file and lines, the URL and lines,
   or the quoted sentence and its source that the decision rests on. Without
   evidence, decide nothing.
4. A judgment refused for missing evidence parks nothing: send it again with
   evidence. Any other refused judgment is parked for a person: report it and
   never retry it.
   A call that ended without its result is read back before it is repeated.
5. A paid act (an extraction, a regeneration, a check, a build, a judgement
   of objectives) runs only with the person's agreement to its estimate, or within the
   workspace's spending allowance.
6. After changing code a model covers, review it against the model as you
   write it. Once it is pushed and CI has reported, run
   `mipiti-verify seen MODEL_ID --open --output json` in your checkout: it
   checks CI's signature on the branch's latest report and opens, with this
   machine's own key, the file and lines of each unit no review covers. Read
   each range at the report's commit against the model, change the model
   where the code shows it wrong, and report what you reviewed as a
   `code_seen` observation through `reconcile_model`, with the tokens it
   lists. Only those tokens leave the checkout, never code. Where the report
   was sealed to no machine, or not to this one, run
   `mipiti-verify seen --new-agent-key NAME` and ask the person to commit the
   line it prints to `.mipiti/seen-agents`; never commit or send the private
   key.
7. Call `get_review_playbook` again after a round of work.
8. Close the run with `close_review_run`, with your notes, and give the
   person the digest it returns: what was decided and on what evidence, what
   waits on them, what was spent, and how each decision is undone.
