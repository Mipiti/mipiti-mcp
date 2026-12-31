# Mipiti MCP Server

MCP (Model Context Protocol) server for [Mipiti](https://mipiti.io) — security posture platform.

Lets AI coding agents (Claude Code, Claude Desktop, Cursor, etc.) generate and manage threat models, controls, assumptions, compliance mapping, and evidence programmatically.

## Hosted Endpoint (Recommended)

The Mipiti backend hosts an MCP server at `https://api.mipiti.io/mcp`. No installation needed — just configure your MCP client to connect.

### Claude Code (quickstart)

```bash
claude mcp add --transport http Mipiti https://api.mipiti.io/mcp
```

You'll be prompted to log in via your browser (OAuth). That's it.

### OAuth (manual config)

MCP clients with OAuth support (Claude Code, Claude Desktop, Cursor) automatically prompt you to log in via your browser. Add to your project's `.mcp.json`:

```json
{
  "mcpServers": {
    "mipiti": {
      "type": "http",
      "url": "https://api.mipiti.io/mcp"
    }
  }
}
```

On first connection, your MCP client opens a browser window where you approve access with your Mipiti account. Tokens refresh automatically.

### API Key

For clients without OAuth support, or headless/CI environments, create an API key in Settings:

```json
{
  "mcpServers": {
    "mipiti": {
      "type": "http",
      "url": "https://api.mipiti.io/mcp",
      "headers": {
        "X-API-Key": "your-api-key"
      }
    }
  }
}
```

## Standalone Package (Alternative)

If you prefer running the MCP server locally (e.g., for development or self-hosted instances), install the `mipiti-mcp` package. This is a thin HTTP client that calls the Mipiti API.

```bash
pip install mipiti-mcp
# Or run directly with uvx
uvx mipiti-mcp
```

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `MIPITI_API_KEY` | Yes | — | Your Mipiti API key |
| `MIPITI_API_URL` | No | `https://api.mipiti.io` | API base URL |
| `SERVER_VERSION` | No | the catalog's digest | The version clients send on every tool call. By default it names the catalog a client pins when its session starts (every tool's name, description and schemas, and the instructions), so it changes exactly when one of them changes. Setting it overrides that. |

### Versions across releases

A session keeps the tool descriptions and instructions it read when it started. A call naming the current version runs. A call naming an earlier version that this package recorded (`catalog_history.json`) runs when the tool it calls is unchanged since then, and its result carries `instructions_updated`: relay it, and reconnect when convenient. A call to a tool whose description or schema changed, or naming an unknown version, is refused until the session reconnects. A change to a tool or the instructions adds its catalog to the history (`python -m mipiti_mcp.record_catalog`); the package's tests fail while it is missing. A tool's contract is what a client pins (its description and schemas), not its code: a change to what a tool does that a caller must know about changes its description too, or a session started before it calls the tool unaware.

### Claude Code (standalone)

```json
{
  "mcpServers": {
    "mipiti": {
      "command": "uvx",
      "args": ["mipiti-mcp"],
      "env": {
        "MIPITI_API_KEY": "your-api-key"
      }
    }
  }
}
```

### The review skill

`mipiti-mcp install-skill` writes a skill (the Agent Skills format several coding agents read) that tells an agent to read `get_review_playbook` and follow it when asked to work a model's review queue. The procedure stays on the server, so an installed skill never goes stale.

```bash
mipiti-mcp install-skill                 # .agents/skills/mipiti-review/SKILL.md
mipiti-mcp install-skill --for claude    # .claude/skills/ (also: gemini, copilot)
mipiti-mcp install-skill --dir path/to/skills
```

It replaces only a copy it wrote, and refuses to overwrite any other file.

### Paths and code

Mipiti takes no code, and no file path or line number in clear. Every place in your code is encrypted with your repository's path key, which Mipiti never receives. The repository commits it only encrypted, a copy for each machine listed in `.mipiti/path-key`: run [`mipiti-verify init`](https://github.com/Mipiti/mipiti-verify) once on each machine, and commit the line it adds.

- **Run locally**, this package does it for you: give tools ordinary paths and lines, and they are encrypted before they are sent, and written out again in what the tools return. Assertions are also approved with your machine's key, so CI runs only what a listed approver sent. References are written out where a field holds one; one inside a sentence stays encrypted. The repository is the one holding `MIPITI_PROJECT_ROOT`, or the directory the server runs in.
- **The hosted server** holds no key. In the repository, `uvx mipiti-verify cite <path>:<lines>` prints a citation to pass, `uvx mipiti-verify protect-json` encrypts and approves a whole request (for assertions, add `--model MODEL_ID`, and `"evidence_for": {"id", "text"}` beside them: the control and its text), and `uvx mipiti-verify open-json` writes out the paths in a result.

Free text is sent as it is written. Agents are told to say what the code does in their own words, and to name no file and paste no code there, but nothing checks that they do. The names and patterns of a check are sent readable too. A field meant for a path, a citation or line numbers is encrypted, or the call is refused with the field named and nothing is sent.

## Tools (<!--MCP_TOOL_COUNT-->186<!--/MCP_TOOL_COUNT-->)

### Threat Modeling

| Tool | Description |
|------|-------------|
| `generate_threat_model` | Generate a complete threat model from a feature description. A paid act: without `confirm_estimate=True` it only answers its estimate. Runs a multi-step AI pipeline producing trust boundaries, assets, attackers, control objectives, and assumptions. Progress reported automatically via MCP protocol; the tool blocks until complete. Optional `provenance_*` params record where the description came from at creation (for a repository: `provenance_kind="code"` + `provenance_repo_url` + `provenance_commit_sha`). Where the platform models what the system does, the model is saved holding the description before any inventory: the answer is `extracting` (its behaviour is extracted in the background) or `needs_answers` (with the `questions` only its owner can answer), and `next` says what to do. Once `get_behavioural_model` reports `generation_ready`, generate it with `generate_from_behavioural_model`. `model_id` is deprecated here: with an empty description it does the same, with one it is refused (`resume_takes_no_description`). |
| `generate_from_behavioural_model` | Generate the threat model of a model saved before its inventory, once `get_behavioural_model` reports `generation_ready`: the inventory steps run from its stored description and the answers to its questions. A paid act: without `confirm_estimate=True` it only answers its estimate. Takes the `model_id`, and `resume_job` to go on with a generation that stopped for what it may spend; progress reported automatically. A model not awaiting its first generation (`not_awaiting_generation`) or one another generation is running for (`generation_in_progress`) comes back as a 409 refusal, as data. |
| `update_threat_model` | Change a model's metadata: `name` (no new version; titles are unique within a workspace, case-insensitive), `parent_id` or `clear_parent` (its place on the recursive composition tree; no new version), and the `provenance_*` values (where its description came from: `code` with a commit SHA means the code is authoritative and the model follows it, anything else means the description is intent and the code is measured against it; bumps the version). Changes apply in that order; a failure names the ones already applied. |
| `refine_threat_model` | Refine an existing threat model based on an instruction. Creates a new version. Only affected entity types are modified — unaffected entities are preserved server-side. An instruction that cannot be applied (a targeted change naming an entity the model does not have) writes nothing and returns `{model_id, changed: false, message}`. |
| `query_threat_model` | Ask a question about an existing threat model. It only answers; it never changes the model. |
| `get_threat_model` | Get a threat model (trust boundaries, assets, attackers, assumptions, components). Use `include_cos=True` to include control objectives. The answers to its questions are counted and left out unless `include_clarifications=True`, which pages them. A read longer than 200,000 characters is cut, and `cuts` names what was cut and the read that serves it: the objectives first, then the clarifications, then each entity collection, largest first, kept as rows that name its entities. `include_inventory_completeness=True` adds how much of the inventory the claims rest on: for each entity holding the tier down, `grounding_gaps` names every ground it lacks and the act that supplies it: the tool and its `mcp_arguments`, ready to send. |
| `list_threat_models` | List all saved threat models with IDs, titles, versions, and creation dates. Supports `source` filter and `include_assessment_summary=True` to inline per-model posture counts in one call (avoids N+1 looping `assess_model`); each summary's `posture` says when its counts are from, whether they are current, or that they are still being computed. |
| `delete_threat_model` | Permanently delete a model and all its data. |
| `export_report (scope="model")` | Export as PDF, HTML, or CSV. CSV is returned inline; a PDF or HTML report is produced by a job and never returned inline: done, the answer describes the file (name, type, size, SHA-256, when it expires) and gives a link to a page of the web app where a signed-in person with access downloads it; still running, it gives the job to poll. |
| `export_report (scope="model", format="archive")` | Export the self-contained JSON audit archive of the model's current state (latest version, controls, live assertions with CI verdicts, findings, decisions in force, attestations, sufficiency signatures), as a job, answered as a PDF is. Independently verifiable: the verdicts in it are the origin's record of what it claimed, which is what a third party checks against the signatures. Run locally, `save=true` saves the file with your key under `~/.mipiti/model_exports` (or `MIPITI_EXPORT_DIR`), as `{workspace}/{model}/{title}-{time}-{digest}.{ext}`: the agent never chooses the path, and nothing outside that folder or already there is written. The hosted server refuses it. |
| `get_export_status` | The state of an export `export_report` started: running, or done and described with its download link. An export of another workspace, another person's or one expired (an hour after it started) is not found. |
| `import_threat_model_archive` | Restore an audit archive into a target workspace as version 1 of a new model. Its contents never pass through the call: run locally, `file` names an archive in the exports folder, which the server reads and uploads (a path outside the folder is refused); on the hosted server, or without `file`, the answer gives the app's import page for the person. Fresh `model_id` per import; a title already used gets a numbered suffix (`Checkout (2)`). It queues no judgement: the result carries the estimate, and `judge_objectives` queues it on request. The restored model arrives unverified — the origin's assertion verdicts and run-attested flags are not credited in the importing workspace, which earns them by running verification against code it can reach. |

### Entity CRUD

| Tool | Description |
|------|-------------|
| `add_asset` / `edit_asset` / `remove_entity (entity_type="asset")` | Targeted single-entity changes for assets. Creates a new version. Adds and edits of assets and attackers, and `remove_entity` of every type, run as background jobs and report progress while they wait; a job a client stops waiting for finishes or fails on its own. Every entity write (of any kind, `restore_entity` included) answers with the model's id, version and title and, under `entities`, the records it wrote, not the whole model. |
| `add_attacker` / `edit_attacker` / `remove_entity (entity_type="attacker")` | Same for attackers. `surface_extent` (`whole`: the attacker's operations range over any entry of the interface it reaches; `point`: one named entry) is a declaration: supplying it requires `change_reason` on either tool, a person's call attests it, and an attested `whole` makes the objectives that attacker anchors for-all obligations. A create declares only `whole`; narrowing is an `edit_attacker` call, checked against the objectives the attacker anchors. `edit_attacker` also attests the position (`attest_position`), the privileges (`attest_privileges`) or the extent (`attest_surface_extent`) as they stand, and naming `trust_boundary_ids` on either tool attests the position it writes. Every attestation (a seal, a position, privileges, an extent) is a judgment: a program takes it only under a workspace delegation rule; otherwise its edit lands unattested and the answer's `attestation` names the escalation parked for a person, never a 403. A change to what was attested voids the attestation. |
| `revalidate_entity_quality` | Judge every live asset's and attacker's quality warning again, in the background. Creates no version; returns `{accepted, queued, model}` (`model` its id, version and title), and the refreshed warnings appear on the next read of the model. |
| `check_entity_quality` | Ask for the quality check of the assets and attackers named (every one when none is named) that have no current verdict. Estimates first; queues on `confirm_estimate`. A current verdict is not checked again; a check a platform change made necessary is at Mipiti's cost, any other the caller's (402 when unaffordable, nothing queued). Creates no version. |
| `apply_entity_proposals` | Accept the corrections the quality check proposed for assets and attackers, each named by `entity_id`, the verdict's `input_hash` and the correction's `proposal_hash` (read as `quality` on `get_entity`), in one new model version. `drops` names each claim the words before made that the correction does not. Accepting is a judgment normally the owner's: a program's is parked for a person unless the workspace delegates `entity_correction_accepted`. A correction changes only the entity's words, never its position, credentials or components, and never removes a security property; the entity is rated for its new words, a person's rating kept and the new one held pending. Each entity reports `applied`, `unbound` (no `proposal_hash`: the correction is returned to name), `refused`, `property_removed`, `rejected`, `stale`, `none` or `unavailable`; one never stops the others. |
| `settle_entity_rating` | Settle a rating held pending beside a person's (`rating_pending` on `get_entity`): `keep_person`, `take_model`, or `set` another, naming the pair's `pair_hash` as read. A judgment (`rating_reconfirmed`): a program's is parked for a person unless delegated. Refused 409 `stale` or `nothing_pending`. |
| `answer_entity_question` | Answer, with a fact, the flag the quality check raised about an asset or attacker (a question, a defect or an invalid verdict), naming the verdict's `input_hash`. Kept with the entity and shown to every later check of it; queues that entity's check alone, which decides. Creates no version. Refused 409 `stale` or `not_flagged`. |
| `get_entity` | Read one entity of any kind. An attacker also carries `surface_extent` and `surface_extent_source`, which says whether a person attested it. |

### Trust Boundaries

| Tool | Description |
|------|-------------|
| `get_threat_model` | Returns existing trust boundaries (along with assets, attackers, assumptions). Review current boundaries before adding or modifying. |
| `add_trust_boundary` / `edit_trust_boundary` / `remove_entity (entity_type="trust_boundary")` | CRUD for trust boundaries. Defines where trust transitions occur in the system architecture. Attackers are positioned at boundaries; COs are annotated with boundary reachability. Changes auto-generate boundary assumptions for newly unreachable COs. |

### Controls

| Tool | Description |
|------|-------------|
| `get_controls` | List controls with current status. Use `summary_only=True` for a compact response (id, description, status, verification_status, assertion_count, co_ids, assumption_groups, attestation_dependency). |
| `get_control_objectives` | List COs with which controls cover each one. Pair with `get_reachability_verdicts` for per-CO composer reachability state. |
| `get_objective_grouping` | What grouping the objectives by asset groups would do: the groups it would form, with their members, and the objectives formed now and after. Writes nothing. |
| `get_objective_scope` | Why each objective is in a control build's scope or out of it, read from the stored analysis, filtered by attacker, asset or reading. Writes nothing. |
| `set_objective_grouping` | Group the objectives by asset groups, or stop, naming the version read. Creates a model version; the controls' mappings move with the objectives. |
| `update_control_status` | Mark implemented or not_implemented. Requires at least one assertion first. |
| `refine_control` | Modify a control's description with justification. Platform evaluates whether the mitigation group still covers the COs. An accepted refinement keeps the control's assertions and judges them again against the new description; nothing is superseded. |
| `regenerate_controls` | Propose a regeneration of the controls; it starts nothing. Supports `mode="per_co"` and `co_ids` to target specific COs. |
| `get_control_generation_status` | The model's proposed control build (`proposal`, with its estimate and its basis, the `model_version`, `set_revision` and `scope_revision` a start must name, the flagged entities and the attestations pending that would remove objectives from it) and the last build started: its status, progress, the figures of its diagnosis, and the next action (`hint`). |
| `start_control_build` | Start the proposed build. Generating or refining a model, editing an entity and `regenerate_controls` each propose one and start nothing. Call once for the proposal and a fresh estimate, then with `confirm_estimate=True` and the `model_version`, `set_revision` and `scope_revision` reviewed. `objective_ids` starts only some of the objectives proposed: the build keeps every other objective's controls and the rest stays proposed. A started build holds the model until it publishes its result in one step; meanwhile other writers of its controls are refused and reads show the last published controls. |
| `discard_control_build` | Drop a held build (queued, deferred, paused or blocked): what it staged is discarded, the published controls are untouched, and the build is proposed again. A running build is paused first. |
| `list_control_revisions` / `undo_model_change` | Every change to a version's controls, with its author. `undo_model_change(target="controls")` undoes the latest one (latest first, no redo); `target="version"` replaces the latest model version with a copy of the latest earlier version not already discarded, keeping the replaced version in the history as discarded. |
| `pause_control_generation` | Pause a model's control build (for example one started by mistake). A running build stops at its next step; everything done so far is kept unpublished, nothing new is started or billed, and nothing resumes it except `resume_control_generation`; `discard_control_build` drops it instead. A paused model can then be deleted as usual. |
| `resume_control_generation` | Resume control generation that was paused (`get_control_generation_status` reports `paused`), or retry one that stopped before finishing (`blocked`): a service it depends on was unavailable, or some new controls could not be checked for duplicates and were held back. A paused run resumes at once; for a blocked one the services are checked first, so a retry during an outage costs nothing. Either way only the unfinished work runs, billed to the original generation. |
| `strengthen_controls` | Work on the objectives whose mitigation groups the background judge found do not cover them. Generation stops after drafting and judging unless the workspace strengthens automatically; `get_control_generation_status` reports the `diagnosis`. Call once for the estimate (nothing starts, nothing is charged), then with `confirm_estimate=True` and the `model_version` and `set_revision` the estimate returned to start a background run. A gap only the environment can close is answered with an assumption, never a control: an accepted one is bound into the group, and otherwise a proposal waits in the review queue for a person. |
| `judge_objectives` | Judge every objective that has no judgement for its current controls and none queued: the diagnosis's `not_judged` count (`judging` counts the ones already queued; wait for those), and the evidence of every control not judged as it now stands (`evidence_not_judged`, listed in `evidence_scope`; a CI run asks for no judgement itself). Call once for the estimate (nothing is queued, nothing is charged), then with `confirm_estimate=True` to queue; any credits it consumes are metered as each judgement runs. Objectives with no mitigation group come back in `ungrouped` and are not judged. Not a repair: a judgement can come back insufficient. Refusals (`409` generation in progress, `402` balance, `503` unavailable) come back as data. |
| `import_controls` | Import controls from JSON or free text, auto-mapped to COs and deduplicated. The imported controls await their judgement: the groups they join credit nothing until it is asked for. |
| `judge_imported_controls` | Estimate, and with `confirm_estimate=True` queue, the judgement of the imported controls awaiting one. |
| `delete_control` | Soft-delete with justification. Blocked if it's the only control covering a CO. |
| `check_control_gaps` | AI-powered gap analysis across all controls. |
| `get_mitigation_groups` / `set_mitigation_groups` | Inspect and modify how controls are grouped into mitigation paths for a CO (AND within groups, OR across groups). Platform AI-evaluates whether proposed changes preserve CO coverage. |
| `set_control_objective_cal` | Set per-CO ISO/SAE 21434 Cybersecurity Assurance Level (1-4). Persisted on the control_objectives identity side-table; survives soft-delete + revival; no new model version. |

### Assumptions and Attestation

| Tool | Description |
|------|-------------|
| `get_threat_model` | Returns existing assumptions (along with assets, attackers, trust boundaries). Review current assumptions before adding or modifying. |
| `add_assumption` | Add an assumption, optionally linking it to COs via `linked_co_ids`. |
| `edit_assumption` | Update description and/or linked COs. |
| `remove_entity (entity_type="assumption")` | Soft-delete (preserved for audit). Its CO links are cleared and its attestations retired. |
| `restore_entity (entity_type="assumption")` | Restore a soft-deleted assumption to active. Its CO links are not restored (set them with `edit_assumption`), and it must be attested again. |
| `submit_attestation` | Record that a responsible party affirmed an assumption holds. Provide `attested_by`, `statement`, `expires_at`. A claim, never a proof over every site: it can cover an existential clause and never a for-all one. Attesting accepts the assumption, a judgment: a program is refused with 403 and an `escalation_id` unless the workspace delegates `assumption_accepted` to it. Editing the assumption's description retires the attestation. |
| `list_attestations` | Attestation history for an assumption. |
| `set_control_assumption_groups` | Declaratively set a control's assumption group structure: mark it externally handled by a single assumption (shorthand), clear the groups (the control's status is not changed), or express compound cases with multiple groups (within a group = AND, across groups = OR; e.g. "AWS KMS + quarterly review"). Attested groups count as active for mitigation group completeness. |
| `get_control_assumption_groups` | Inspect the current assumption group structure on a control. Groups express alternative sets of external claims (within = AND, across = OR). |
| `convert_assumption_to_controls` | Retire the assumption linkage and propose the control build its COs owe; `start_control_build` starts it. |

### Assertions and Evidence

| Tool | Description |
|------|-------------|
| `get_assertion_types` | The catalogue as data: every type, what it proves, its soundness class, its params (an array-valued param carries its item schema), and the class vocabulary. Read-only. |
| `submit_assertions` | Submit typed, machine-verifiable claims about system properties (<!--ASSERTION_TYPE_COUNT-->31<!--/ASSERTION_TYPE_COUNT--> assertion types) for a control, an assumption or a functional test (name one of `control_id`, `assumption_id`, `functional_test_id`). Each object for a control may carry `covers`: the objective id (`CO-NN`) or clause ids (`cls_…`) it proves; a declared binding survives review, an undeclared one is inferred and capped below sound credit. |
| `list_assertions` / `delete_assertion` | List or delete assertions for a control. |
| `edit_evidence` | Attach (`action="add"`) or detach (`action="remove"`) auxiliary metadata (docs, links). Evidence is contextual — only assertions prove implementation. |
| `get_verification_report` | Shows verified, partially verified, and unverified controls with sufficiency details. |
| `get_sufficiency` | Quick check: do the assertions of one control (or one functional test, with `functional_test_id`) collectively cover all aspects? For the per-clause work list read `get_control_work_order`: where the order names a required class for a clause, `required_evidence` carries the class, the clause id to bind evidence to, and a submission skeleton to fill in. A claim that carries a `soundness_tier` reports its weakest clause's tier. `commitments` says what the verdict was checked against: a person's declaration of the control's delta, or a reading of its text. |
| `get_scan_prompt` | Returns targeted prompts for scanning the codebase against not_implemented controls. |
| `get_review_queue` | The workspace review queue, ranked: `escalation`, `proposal` (including `assumption` proposals a strengthening run raised), `unaccepted_assumption` (an assumption something depends on that is not accepted), `open_assumption`, `behavioural_question` (an open question about what the system does), `behavioural_link` (a behavioural element not yet linked to an asset or trust boundary), `not_applicable_refuted` (a statement that an entity does not apply, which the behavioural model contradicts), `position_disagreement` (an attested attacker position a producer would place elsewhere), `behavioural_attacker` (the attacker closure's proposals and questions), `behavioural_duplicate` (pairs of actions that may state one behaviour twice, decided with `decide_behavioural_duplicate`), `inventory_judgement` (inventory entries that may be one entity, or checks not yet run), `entity_quality` (entities the quality check flagged), `rating_pending` (a model's rating held beside a person's), `rating_stale` (ratings made for another description), `stale_control` (implemented/verified controls not checked in 90+ days). Escalations and proposals are decided with `decide_proposal`; an unaccepted assumption is accepted with `submit_attestation`. Start here for periodic maintenance. |
| `submit_findings` / `list_findings` / `update_finding` | Report and track negative findings (gap discovery). |
| `remediate_finding` | Without `apply`, read-only: a structured diff of the changes the remediation would make, shaped by the finding's kind (e.g. for `structural_duplicate_controls`: which controls would be kept, which dropped, the union of CO mappings + framework refs that would land on the survivor). With `apply=True` and a non-empty `justification` (one-line operator rationale, recorded on the audit trail), it commits them. The agent is responsible for the preview-then-apply norm — surface the diff and get explicit confirmation before applying. |

### Evidence soundness classes

Every assertion type declares the class of the fact it reports, and the class bounds what a passing verdict can establish. `get_assertion_types` returns it per type; the platform and the CI verifier hold their own tables equal to the catalogue's.

| Class | A pass establishes | Types |
|-------|--------------------|-------|
| `presence` | A named construct, configuration value, dependency, file or pattern occurrence exists in the tree. Existence, not behaviour; a test file existing is presence. | `function_exists`, `class_exists`, `test_exists`, the configuration, dependency, semantic and RTL structure types |
| `under_approximating_scan` | A syntactic scan over a scope with no false-positive guarantee. A clean result proves the absence of the syntactic form only. | `pattern_matches`, `pattern_absent`, `no_plaintext_secret` |
| `existential_witness` | A signed statement that a named execution ran and passed at this commit. Proves the path it drove and nothing beyond it. | `test_attested` |
| `function_invariant` | Every way through one named function was read, and what is stated of it holds on all of them, for any caller. Says nothing about any other function. | `function_gated` |
| `sound_over_approximation` | Every site in a declared scope that can violate the property was enumerated, and each is a declared safe form or a reviewed exception. Sound modulo the declared sink list. | `sink_default_deny` |
| `by_construction` | The sink accepts only a declared boundary type, and every construction site of that type is default-denied. | `typed_boundary` |

A clause that ranges over every entry of a surface (every endpoint, every query, every frame) is credited only by one of the two sound classes bound to it with `covers`; a test proves only the path it drove, and an attestation is a responsible party's claim. Which types carrying those classes a platform takes is a read, not an assumption: `get_control_work_order`'s `assertion_contract.sound_types` names them, and where it names none the acts that remain are to scope the asset to the component the attacker actually reaches, attest a `point` extent with its reason, or record a risk acceptance or a not-applicable disposition. The two sound types take a declared `scope`, the `sinks` through which the property could be violated (in software a call, a constructor or a macro; a place that is stored into is none, so name the function the value goes through), a reviewed `allowlist` (`mipiti-verify sites` prints its entries, each naming its call by the function around it and never by a line number), and the `property` in one sentence; `sink_default_deny` adds the accepted `safe_forms`, `typed_boundary` the `boundary_type` and its `constructors`. Over a hardware description `sink_default_deny` judges every value a signal or a port is given, declared by its plain name with kind `assign`; `typed_boundary` takes software alone.

A clause about what one function does can be covered by `function_gated`: the function gives nothing, and makes no call the assertion does not list, until its check has passed. It holds for every caller, so it lists none, and it never credits a clause about every entry, since another function may do the same thing unchecked.

### Agent work orders & delegation

| Tool | Description |
|------|-------------|
| `get_review_playbook` | How to work a model's review queue, in one read: the procedure for each kind of item, the model's open items, what the caller may decide under the workspace's delegation policy (with evidence and without), the paid acts the items lead to, and the report's shape. Opens the caller's review run, or reuses an open one; every later write to the model is recorded under it. Read-only on the model. |
| `close_review_run` | Close the caller's review run with notes and return its digest: what it decided and on what evidence, what it parked for a person, what it spent, and the act that undoes each decision. |
| `get_review_run` | A review run's digest, or the model's runs when none is named or open. Read-only. |
| `get_control_work_order` | The ticket for implementing one control: scan brief, what counts as proof (assertion contract), acceptance criteria, steps, reconcile rules, what this agent may decide on its own, open proposals, and the model's provenance. Call before implementing a control. Read-only. |
| `reconcile_model` | Reconcile the model with the code: pass how many files changed in each component since the recorded commit (`mipiti-verify changed MODEL_ID --since COMMIT` counts them; no path is sent) and your observations (`mechanism_named`, `component_present`, `component_absent`, `forbidden_behavior`, `description_drift`). The platform decides the consequence of each; proposals are never applied on the agent's word, except a component change on a code-derived model, which is applied and queued for a person's review. A `code_seen` observation records the code you reviewed against the model, as the tokens `mipiti-verify seen MODEL_ID --open` lists from CI's report (never a path or code): a judgment, refused and parked unless delegated. |
| `create_proposal` | Raise a change of scope or design (`add_component`, `remove_component`, `design_change`), an `assumption` a gap needs that only the environment can meet, whether a description-drift finding was intended (`drift_intent`), or a revised description (`description_revision`). Raising is not deciding: a person (or an agent under a delegation rule) decides it with `decide_proposal`; design changes are never applied automatically. |
| `list_proposals` | Proposals and escalations on a model with their status (`proposed` / `applied_pending_review` open; `accepted` / `rejected` / `reverted` / `superseded` closed). A refused judgment (403 with `escalation_id`, or for an attestation the edit's `attestation.escalation_id`) appears as a `decision_request`; poll here until a person resolves it. Read-only. |
| `decide_proposal` | Accept or reject a proposal. A judgment: refused with 403 and an `escalation_id` unless the workspace's delegation policy names the decision for this agent at the proposal's tier. Do not retry a refusal. Accepting an `assumption` proposal accepts the assumption (its own decision, `assumption_accepted`), attested until `expires_at`; rejecting one keeps the precondition from being proposed again. Accepting parked behavioural answers starts the extraction they complete, billed to whoever accepts, unless `record_only=True`. |
| `decide_drift_intent` | Decide whether a description-drift finding was intended (the description is behind the product) or a defect of the code, naming the control whose passing assertion closes it. A judgment: refused with 403 and an `escalation_id` unless delegated. |
| `declare_code_baseline` | Declare that the model describes the code at a commit of a repository, in its current scope: that code then reads as seen (declared, not reviewed), and `mipiti-verify seen` and CI report only what changed since. A judgment: refused with 403 and an `escalation_id` unless delegated. |
Every judgment tool takes `evidence`: a JSON array of the citations the decision rests on (`{"kind": "code", "path", "lines"?, "commit"?}`, `{"kind": "url", "url", "lines"?}` or `{"kind": "quote", "source": "description" | "clarification:<id>", "text"}`). A delegation rule may require it, and it is recorded with the decision.

| Tool | Description |
|------|-------------|
| `get_design_leverage` | What eliminating each attacker position or asset by design would remove from the matrix, ranked by critical then high at-risk objectives removed. `include_design_moves=True` authors a concrete `design_move` per row; turn one into a `design_change` proposal with `create_proposal`. Read-only. |
| `list_decisions` | The model's decision ledger: every judgment recorded on it (finding dismissed / remediated, risk accepted, not-applicable declared, proposal accepted / rejected / reverted, assumption accepted, behavioural model answered / confirmed, a control's delta declared, a finding of its cross-check dismissed, a seal, position, privileges or surface extent attested, escalation resolved, an inventory pair decided or an entity's tags declared), newest first, with who decided and whether it was within the delegation policy. Append-only; nothing edits it. Call before raising a proposal or asking for a judgment, so you do not propose what a person rejected or ask again for what was already decided. `code.status` says what CI last found of the code a decision cites. Read-only. |
| `reconfirm_decision` | Say whether a decision whose cited code CI found changed still holds for the code as it is now: it is taken again, or, with `holds` false, ended. Until then it counts for nothing. Cites the code just read. The same judgment as the decision was. |

### Behavioural model

A behavioural model states what a system does: its elements, the actions on them and the zones they sit in, taken from the model's description. The possible threats are read from it. An answer, an element edit and a confirmation each create a model version. A program's answer, edit, link declaration, link acceptance, confirmation, or act on the attacker closure is a judgment: it is refused with 403 and an `escalation_id` and parked for a person unless the workspace's delegation policy admits it. Do not retry a refusal.

| Tool | Description |
|------|-------------|
| `get_behavioural_model` | A model's behavioural model: `status` (`none`, `needs_answers`, `extracted`, `confirmed`, `stale`, `extracting`), the model and its `ir_hash`, the open questions, the answers collected and not yet extracted, what the flow waits on (`waiting_on`), and the extraction queued or running (`extraction.job`, with its `progress`). `view="status"` serves no model and no questions; `view="questions"` pages the open questions (`offset`, `limit`, default 50, at most 200); `view="answers"` pages the answers stored on the model; `view="regeneration_reading"` pages the last regeneration's independent reading, with how many of the standing answers it quoted. `wait_seconds` (0 to 50) answers once the extraction moves, reporting its progress meanwhile ("call 3 of 5: actions"). Read-only. |
| `extract_behavioural_model` | Give a model that has none one. A paid action: call once for the estimate (nothing is charged or written) and relay it to the person, then with `confirm_estimate=True` and the `model_version` and `set_revision` the estimate returned. The extraction is queued and runs in the background; poll `get_behavioural_model`. Refusals (`409` already has one, one is running or review stale, `402` balance) come back as data. |
| `answer_behavioural_questions` | Answer open questions, many in one call. The model is extracted in the background, billed to the caller, once every open owner question has an answer or when `extract_now=True`. A question about the model's own structure takes a `structured` answer, applied at once with no extraction. A question about what a zone holds (closure `zone_contents`) offers the `contents` form, `structured: {"elements": [...]}`, each element an id or `{"id": "<id>", "secret": true}`: an id the offer lists under `elements` names an element already in the zone, any other is a new element declared there (409 `id_in_use` when another element holds it elsewhere, 422 `structured_malformed` for an empty or malformed list); `disposition: "not_needed"` says the zone holds nothing of the system's, and `unknown` is refused. An answer read from the code may say the code `contradicts` its sentence. `dry_run=True` records nothing and returns what the answers would do: whether they extract and at what estimate, and the questions they leave open or raise. |
| `reread_behavioural_description` | Re-read the description changes nothing has read into the behavioural model yet, where `get_behavioural_model` reports `waiting_on: "reread"`. A paid action: call once for the estimate (nothing is charged or written) and relay it to the person, then with `confirm_estimate=True` and the `model_version` the estimate returned. Refusals (`409`, `402`) come back as data. |
| `edit_behavioural_element` | Replace or add one element as a person wrote it. Voids a confirmation. Takes the `model_version` the element was read at (a changed element comes back as 409 `element_changed` with the element as it stands) and `dry_run`, which writes nothing and shows the questions the edit closes or raises. |
| `remove_behavioural_element` | Remove an element the system does not have; every later extraction withholds it. Refused 409 `referenced` while anything names it. A judgment; voids a confirmation. An edit under the removed id withdraws the removal. |
| `release_behavioural_element` | Release an element held as written (`rank: declared`), so the next extraction reads it again from the answers that stand. A judgment. |
| `release_behavioural_elements` | Release several elements held as written in one model version, the model's questions computed once after all of them; each element answered (`released`, or why not). A judgment. |
| `mark_behavioural_premise` | Mark a fact already recorded a premise (taken on the owner's behalf, not their statement), or clear the mark once the owner confirms it. Refused 422 `premise_narrows` while the answer still restricts the model, naming each part to edit first. `dry_run=True` writes nothing and answers what the checks it starts cost at most. A judgment. |
| `confirm_behavioural_model` | Confirm the model whose `ir_hash` was reviewed. Refused when the model changed since (`review_stale`), the description moved (`stale`) or an owner question is open (`needs_answers`). |
| `get_behavioural_links` | The links from elements and zones to assets and trust boundaries, the proposals with the `proposals_hash` a bulk acceptance names, and the open link questions. Read-only. |
| `declare_behavioural_link` | Declare the asset or trust boundary an element or zone is. Creates no model version. |
| `accept_behavioural_link_proposals` | Declare every proposal as shown, naming the `proposals_hash` reviewed. |
| `accept_behavioural_proposal` | Accept a proposal's part changes over the version it was made on, naming in `accept_removals` every element whose removal or supersede it lists. Creates a model version. A program's acceptance is a judgment the workspace may delegate. |
| `decline_behavioural_proposal` | Decline a proposal: nothing is written to the model, the proposal is not offered again while it is unchanged, and its question stays open. Only a person can offer it again. A program's decline is a judgment the workspace may delegate. |
| `get_behavioural_duplicates` | The pairs of actions offered as possible duplicates: `exact` (the same behaviour under other names) or `footprint` (the same classes, fields and channels, differing in a detail). Read-only. |
| `decide_behavioural_duplicate` | Decide an offered pair the same (the duplicate merged into the action kept, its answers moved with it, nothing recorded as missing) or different (not offered again while neither changes). Merging is a person's decision; a program's decision of different is a judgment the workspace may delegate. |
| `get_behavioural_attackers` | The attacker closure of a generated model: the attackers the behavioural model's credential classes say the inventory lacks (each with its `kind`, `own` or `grouped` (a part of the zones nobody stands at: the zones of one capability, a row per zone), its `credential_classes`, the `privileges_required` they give, its `capability`, `zones` and the `objectives` it adds), the attackers standing for zones of several capabilities offered split into their parts (`splits`), those dismissed, the zones dismissed and the splits declined, with why, the narrower holders reported beside an attacker, and the questions asking what an attacker holds. `applies` is false where the closure is not offered. Read-only. |
| `answer_attacker_credentials` | Say which credential classes an attacker holds (none: it holds no credential). Its privileges follow by rule (`None`, `High` or `Low`), and `edit_attacker` then refuses a privileges change (409 `privileges_from_holdings`); a holder of a per-tenant class is placed at every tenant-isolation boundary, suggested. Refused 422 `unknown_class`, 409 `closure_not_offered`, 404 `no_attacker`. Creates a model version. Answers with the closure's `counts` and the `attacker` as it now stands. |
| `add_proposed_attacker` | Add the attacker the closure proposes for a credential set, holding it, its rating factors left unrated; `zone` names a part where two proposals hold the same set. Refused 409 `not_proposed` or `ambiguous_proposal`. Creates a model version. Answers with the closure's `counts` and the new attacker's id. |
| `dismiss_proposed_attacker` | Dismiss a proposed attacker, with why, or with `zones` the zones of a part no attacker reaches, which leaves it standing for the rest; `zone` names a part where two proposals hold the same set. It is no longer offered while the dismissal stands. Refused 409 `not_proposed`, `ambiguous_proposal` or `dismissed_already`, 422 `unknown_zone` or `zones_of_own`. Creates a model version. Answers with the closure's `counts`. |
| `split_grouped_attacker` | Split an attacker standing for zones of several capabilities into the parts offered, naming each part's zones as reviewed: the parts added (one rating call each, charged to the caller), its control mappings moved to the parts of its privilege, and it removed, in one model version. Refused 409 `split_not_offered` or `review_stale`. Answers with the closure's `counts`, the parts added and the objectives whose mappings moved. |
| `keep_attacker_whole` | Keep an attacker offered for a split whole, with why; the split is no longer offered while that stands. Refused 409 `split_not_offered` or `dismissed_already`. Creates a model version. |
| `get_inventory_judgements` | What the per-entity checks found about the inventory: per kind, the entries shown as one entity, those the checks dispute or only one side answered, parts and wholes, the decisions in force and whether every pair is covered; and the entities whose taxonomy tags are unchecked, with the declarations in force. Read-only. |
| `request_inventory_checks` | Queue the checks the inventory lacks (tag checks, duplicate checks of uncovered pairs). The platform's share is recorded as its own request. |
| `decide_inventory_pair` | Decide that two entries are, or are not, one entity, bound to both texts (an edit of either voids it). `same` keeps the pair shown until a person removes one; nothing is merged. Refused 422 `two_elements` for two behavioural elements. A judgment (`inventory_pair_decided`). |
| `declare_inventory_tags` | Declare the taxonomy primitives an entity answers, bound to its text; each pair must be one the taxonomy admits (422 `inadmissible_tag`). A judgment (`inventory_tag_declared`). |
| `get_control_delta` | The edits to the behavioural model a control's own text commits to, each in words beside its quotes, with their status (`absent`, `pending`, `checked`, `failed`, `declared`), the text no quote reaches, the draft's second reading and whether it is declared under the rule. Once declared, the control's sufficiency is judged against the declaration, and `cross_check` says whether the text may commit to more than it states: its findings, each dismissed or open. An open finding keeps the control insufficient; dismissing one is a person's act in the app, so relay it. Read-only. |
| `submit_control_delta` | Submit a draft of a control's delta, each edit quoting the control's text. Checked against the text by one call billed to the caller and never declared; a program's never replaces a delta a person declared. |
| `request_delta_second_reading` | Read controls' text into deltas a second time, by a call not shown the drafts. A paid action: call once for the estimate and relay it to the person, then with `confirm_estimate=True`. |
| `declare_control_delta` | Preview the declaration of a control's delta as served: its `declaration_hash`, the second reading's differences, the text no quote reaches and what stops it. Declaring is a person's act: a program's confirmation is always parked for a person (`403` with an `escalation_id`). |
| `get_behavioural_threats` | The possible threats found per control objective, with the default questions whose answers would remove them, a page at a time: `offset`, `limit` (default 25, at most 200), `co_id` (one objective), `standing` (one standing); the answer carries `total`, `next_offset` and `truncated`. Relay a possible threat to the person with its default questions first. Read-only. |
| `request_model_check` | Model-check the obligations the analysis could not settle, over a confirmed behavioural model. A paid action: call once for the estimate (the obligations, each module's completion prediction and runner size, the estimate and what a check does; nothing runs or is charged) and relay it to the person, then with `confirm_estimate=True` and the `model_version` and `set_revision` the estimate returned. `obligations` and `scope` narrow it. Refusals (`409`, `402`, `503`) come back as data. |
| `get_model_check` | The model's live model check, else its latest: its status, what it covers, the differences an independent extraction found, and the results of its runs. A result that did not complete credits nothing. Read-only. |
| `manage_model_check` | `action="pause"`, `"resume"` or `"discard"` the model's live check. What it already ran is charged. Refusals (`409`) come back as data. |

### Assurance

| Tool | Description |
|------|-------------|
| `assess_model` | Deterministic assessment of all COs. Returns mitigated/at_risk/unassessed with `risk_reason` (missing_controls, pending_attestation, expired_attestation, coverage_gap, insufficient_by_design). For per-CO reachability state call `get_reachability_verdicts`. |
| `get_findings_risks` | Workspace-scoped triage dashboard: open findings, active risk acceptances, and at-risk COs across every model the workspace can access. Entry point when asked "what's open?". |
| `get_risk_view (scope="model")` | Per-model Prioritized Risk View: one row per live CO with derived risk tier, asset impact, attacker likelihood, control coverage, and open-finding count. |
| `get_risk_view (scope="tag")` | Cross-model variant of `get_risk_view (scope="model")`: same shape, aggregated across every member of a tag (model_id + model_title attached per row), and delegation-aware. |
| `get_remediation_leverage` | Per-model remediation plan: the not-yet-satisfied controls ranked by how many COs each one closes, plus a greedy minimal fix order (`summary` / `ranked` / `greedy_plan`). Use to prioritize which controls to implement first for the shortest path to coverage. |
| `list_risk_acceptances` | All risk acceptances on a model — risks explicitly accepted instead of mitigated. Includes CO id, owner, justification, status, review deadline. |
| `create_co_disposition` | Record that a control objective does not apply to this system (owner, justification, review deadline). The sibling of a risk acceptance: an acceptance says the exposure is real and is being carried, a disposition says the objective does not apply here at all. The objective stays in the matrix and in every coverage count, reported in its own class — what is suppressed is work (no controls generated, no coverage gap raised), never the accounting. |
| `list_co_dispositions` | Every signed judgment on a model's objectives, both kinds. Expired and revoked entries are included: a lapsed decision is part of the audit trail. Optional `kind` filter. |
| `revoke_co_disposition` | Revoke a signed judgment, a not-applicable disposition or a risk acceptance. Terminal: the revoked entry stays in the audit trail and never comes back. The objective returns to the posture its controls give it, and a revoked disposition puts it back in what a build authors, so revoking is refused (`generation_active`) while a build holds the model. A judgment inherited from an ancestor model is revoked there. |
| `recompute_verdicts` | `mode="quote"` (the default) returns the informational cost estimate and enqueues nothing (carries `computed_at` + the pricing `rate_version`). `mode="recompute"` force-enqueues a fresh evaluation of every control's coverage verdict and every live CO's group-sufficiency verdict, bypassing the quiet-period batching; actuals are metered as evaluation runs. `mode="retry_parked"` re-runs only the verdicts a transient failure parked, of every kind. Each carries a spend status object — exhausted means the work is queued and resumes automatically, never dropped. |
| `judge_objective` | Have ONE control objective's mitigation group judged — the remedy for an objective reading `awaiting_judgement`, where a group is built and nothing has decided whether it covers the objective. Prefer it over `recompute_verdicts`, which sweeps the whole model. Runs in the background and may consume credits. Not a repair: the judgement can come back insufficient, moving the objective to `coverage_gap` / `insufficient_by_design`. Refusals (`409` generation in progress, `503` unavailable, `402` balance) come back as data. |

### Functional Conformance

Proves a feature *does what it was specified to do* (Capability × Condition), verified by the same assertion + CI engine as security controls.

| Tool | Description |
|------|-------------|
| `generate_functional_objectives` | Derive capabilities (behaviours the feature must deliver), Given-When-Then functional objectives (walking each capability against a taxonomy of operating conditions), **and a concrete implementable test per objective** — so the agent implements the tests rather than deciding what to test. Requires a Pro plan; billable. `refresh=true` re-derives. |
| `get_capabilities` | Read the capability decomposition: every capability, or one by `capability_id`. |
| `get_functional_objectives` | Read the functional objectives (the test plan). |
| `get_functional_coverage` | Per-objective + per-test state (verified / covered / failing / untested), the Capabilities × Conditions matrix, and applicable / missing-objective / not-applicable cell accounting. `gaps_only=True` returns just the actionable gaps: applicable conditions with no objective yet, plus objectives that are failing or untested. |
| `get_scan_prompt (kind="functional")` | The agent brief: per not-yet-verified test, its implementation brief and the objectives it proves; plus objectives with no test and applicable conditions with no objective. |
| `add_functional_test` | Manually register an extra test satisfying one or more objectives (generation already specifies the tests; a manual test survives regeneration). |
| `submit_assertions (functional_test_id=…)` | Submit evidence assertions for a functional test (verified in CI, same as control evidence). |

### Composition (recursive-tree effective model)

Views over the *effective* model — own entities composed with everything inherited from ancestor threat models on the recursive tree. Available where the deployment enables composition; where it does not, read tools return a stable empty body with `flag_enabled: false` and the write tool returns 503.

| Tool | Description |
|------|-------------|
| `get_composition (view="overview")` | Index: counts + tree metadata (`parent_id`, `ancestor_chain`, `depth`, `child_ids`) + structural warnings. Cheapest call — use first to learn whether composition is enabled and orient on the tree. |
| `get_composition (view="entities")` | Effective entity set keyed by kind (trust boundaries, components, assets, attackers, attack paths). Each entry carries provenance (`own` vs `inherited`) and a fully-qualified id for cross-model references. |
| `get_composition (view="objectives")` | Effective COs tagged with origin (`own` / `cross` / `inherited`). Pair with `view="coverage"` and `get_reachability_verdicts (composed=True)`. |
| `get_composition (view="coverage")` | Per-CO coverage with credited inheritance: `own_credit`, `inherited_credit`, and the list of contributing controls (with the owning model id, origin, verification status, mitigation group). This is what drives the composition coverage view, not per-model `get_verification_report`. |
| `get_reachability_verdicts (composed=True)` | Per-CO reachability verdicts over the composed effective topology — same kinds (`reachable` / `unreachable` / `indeterminate`) as `get_reachability_verdicts`, but evaluated against the merged tree. Use on child models when ancestor topology matters. |
| `get_composition (view="attack_paths")` | Effective AttackPath set + lifted missing/dangling suggestions computed against the composed reach surface. |
| `list_reconciliation_candidates` | Paginated reconciliation candidates between this model and its ancestors. Tier `certain` is a deterministic match safe to auto-apply; tier `heuristic` is fuzzy and needs review. With `disposition="rejected"`, the persisted rejections instead, oldest first, each with the surrogate id an unreject names. |
| `decide_reconciliation_candidate` | Mutating. `decision="apply"` records that the descendant's own entity is the inherited one: the own entity stays in the model and the composed view leaves it out, so the inherited entity is canonical (the record is dropped when the pair stops matching); the server re-validates against current live state and refuses a heuristic-tier candidate unless `confirm_heuristic=True`; bumps the model version and returns `{model, controls_carried, controls_orphaned, orphaned_control_ids}`, `model` being its id, version and title. `decision="reject"` persists "these are NOT duplicates" at org scope, so the detector leaves the pair out of the active queue; idempotent on `(model_id, kind, own_qid, inherited_qid)`, no new version, returns the record (keep its `id`). `decision="unreject"` removes a rejection by `rejection_id`, returning `{ok: true}`. |
| `lift_composition_entity` | Mutating. Promote a shared-anchor entity from two sibling descendants to their lowest common ancestor: each source's copy is soft-deleted and the inherited entity becomes canonical for every descendant of the LCA. Server re-detects field-level and attached-state conflicts against current live state; pass `field_resolutions` / `attached_state_resolutions` keyed by the conflict keys returned in the 400 detail. Server also runs an over-application gate against the LCA's descendant set; pass `acknowledged_third_party_subtrees` to acknowledge extra reach or `skip_overapplication_gate=true` to override after explicit operator confirmation. Bumps version on the LCA + both source descendants; returns `{lift_id, lca_model, descendant_a_model, descendant_b_model, applied_migrations, lift_event}`, each model its id, version and title — the `lift_event` block matches the audit pack's `lift_history` entry. |
| `split_composition_entity` | Mutating. Inverse of `lift_composition_entity`: push an ancestor-owned entity down to one or more target descendants and soft-delete the ancestor's copy. A new local id is minted on each target; attached state (assertions, jira mappings, risk acceptances) on the ancestor's entity is duplicated to every target. Bumps version on the ancestor + every target descendant; returns `{split_id, ancestor_model, descendant_models, applied_duplications, split_event}`, each model its id, version and title — the `split_event` block matches the audit pack's `split_history` entry. |
| `undo_composition_event` | Undo a prior lift or split (`event_type="lift"` or `"split"`). By default (`dry_run=True`) read-only: the inverse plan or the divergence refusal, as `{plan, refusal}` with exactly one non-null — surface it to the operator. With `dry_run=False`, mutating: re-runs the divergence detector and refuses with 409 + `detail.refusal.reasons` when state has materially evolved since the forward event; on success persists the inverse across every affected model and emits a `lift_undone` / `split_undone` activity event citing `original_event_id`, so the audit pack chains undo to its forward. Returns `{undone_event_id, original_event_id, applied_state_ops, models}`, `models` being `{lca_model, source_descendant_models}` for a lift and `{ancestor_model, descendant_models}` for a split, each model its id, version and title. |

### Cross-model dependencies (delegation)

Declared reliance edges (distinct from the parent/composition tree, which is containment): a model depends on a control implemented in *another* model — for systems built on shared services (auth, logging, shared data) rather than sub-parts. The target is always a provider *control* (credit terminates at a proven mechanism). Reliance is workspace-scoped: a consumer can only delegate to provider models in the same workspace (these tools don't see models across workspace boundaries). Available where the deployment enables the model tree; whether reliance carries credit is also a deployment setting.

| Tool | Description |
|------|-------------|
| `declare_foundation` | Mark a shared-service model as a foundation that advertises specific controls (`provides`) other models can delegate to. A capability advertises a control, never an objective. |
| `manage_reliance` | One edge at a time. `action="create"` declares a dependency: `delegated` (consumer has no local control for an objective; provider handles it — pass `source_objective_id`) or `relied_upon` (consumer keeps its own control but its validity depends on the provider's — pass `source_control_id`); it enters `draft` and runs LLM semantic validation. `action="confirm"` promotes a draft edge to active — the credit-soundness gate, refused unless validation returned `valid` (a `partial`/mode-mismatch is never silently credited). `action="delete"` removes an edge. |
| `list_reliance` | A model's dependency edges (as consumer) plus who relies on it (as provider — the blast radius before changing its controls). |
| `attach_foundation` | Without `selections`, read-only: which of a consumer's objectives each foundation capability covers (scored). With the chosen subset as `selections`, bulk-creates draft delegation edges for those (objective, provider control) pairs; each runs LLM validation and none credits until confirmed. |

### Tags (grouping)

Overlapping, semantics-free grouping of models (the Affiliation primitive) — for audit scopes, products, ad-hoc selections, or portfolios. A model may carry many tags; a tag never affects posture or credit. The group tools act on tags.

| Tool | Description |
|------|-------------|
| `create_group` / `delete_group` | Create or remove a tag (deleting affects the grouping only, not the member models). |
| `add_model_to_group` / `remove_model_from_group` | Manage membership; a model can belong to many tags at once. A model added to a tag takes on the frameworks the tag selected. |
| `list_groups` / `get_group` / `list_model_groups` | Browse the workspace's tags, read one with its members, or list a model's tags. |
| `get_group_dependencies` | The reliance edges among a tag's members, each with its status and whether it credits its objective. |
| `get_risk_view (scope="tag")` | Aggregate per-CO risk across a tag's members. Delegation-aware (a CO mitigated via a verified cross-model delegation reads as covered). |
| `select_compliance_frameworks (scope="tag")` | Make a tag a compliance/audit scope: select frameworks for the tag, propagated to its members and to every model added later. |
| `get_compliance_report (scope="tag")` | Cross-model compliance coverage report scoped to a tag's members. |
| `export_report (scope="tag")` | Signed auditor HTML for a tag: every member's report, after the reliance edges among the members with their status. |

### Compliance

| Tool | Description |
|------|-------------|
| `list_compliance_frameworks` | Available frameworks: the built-ins (among them OWASP ASVS, ISO 27001, SOC 2, NIST CSF, IEC 62443, ISO/SAE 21434, PCI DSS, GDPR) and any imported. |
| `import_compliance_framework` | Import a customer-specific framework (JSON: `name`, `requirements`, optional `level_definitions`). |
| `select_compliance_frameworks` | Select frameworks for a model, or for a tag (`scope="tag"`). |
| `get_compliance_report` | Coverage report for a selected framework. |
| `auto_map_controls` | AI-powered semantic mapping of controls to framework requirements. |
| `map_control_to_requirement` | Manual control-to-requirement mapping. |
| `auto_remediate_compliance` | LLM-powered gap closure — proposes new assets, attackers, and controls for uncovered framework requirements. |

### Components

| Tool | Description |
|------|-------------|
| `add_component` / `edit_component` / `remove_entity (entity_type="component")` | Components bridge trust boundaries (security architecture) to repositories (code organization). `Component(id, name, repo_url, path, trust_boundary_ids)` scopes controls to the codebase that implements them. Used for multi-repo systems and per-repo threat models. `edit_component` also accepts optional per-component level grades: `target_sl` (IEC 62443 Security Level, 1-4), `eal` (Common Criteria Evaluation Assurance Level, 1-7), `fips_level` (FIPS 140-3 Security Level, 1-4). |

### Organizations

| Tool | Description |
|------|-------------|
| `update_organization` | Set per-organization level grades: `target_ml` (IEC 62443-4-1 Maturity Level, 1-5), `csf_tier` (NIST CSF Tier, 1-4). Admin-only. Use `clear_target_ml` / `clear_csf_tier` to explicitly reset to NULL. |

### Setup and Operations

| Tool | Description |
|------|-------------|
| `get_setup_status` | Check which onboarding steps are done. |
| `complete_setup_step` | Mark an onboarding step as done (mcp_configured, mipiti_verify_installed, ci_secret_added, ci_pipeline_added). |
| `list_held_runs` | The runs you pay for that stopped at the figure approved for them: each with what it is, what it was expected to cost, the limit it reached, what it spent, what its refused call needed and the amount proposed to approve. Read-only. |
| `extend_held_run` | Approve more for a run stopped at its approved figure: estimate first (what would be approved and whether its payer holds it), then confirm with `confirm_estimate=True`. A paid act, admitted within the workspace's spending allowance for programs. The run's figure rises by exactly that amount; a generation or refinement is then sent again with `resume_job`. |

### CWE Classification

| Tool | Description |
|------|-------------|
| `get_cwe_catalog` | Get the platform's CWE reference catalog status (current MITRE version, entry count). Reports `enabled: false` when not turned on for this instance. |
| `get_model_cwe_tags` | List CWE weakness classifications tagged onto a model's control objectives, with a staleness marker for tags whose catalog entry has since been deprecated, redefined, or removed. |
| `classify_model_cwe` | Classify a model's control objectives against the platform CWE catalog. Grounded — the model may only select from the catalog's current candidates, and every returned id is re-validated before storage. |

## Development

```bash
git clone https://github.com/Mipiti/mipiti-mcp.git
cd mipiti-mcp
pip install -e ".[dev]"
bash scripts/install-hooks.sh   # pre-commit keeps the documented counts current
python -m pytest -v
```

## Local Testing with Claude Desktop

```json
{
  "mcpServers": {
    "mipiti": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/mipiti-mcp", "mipiti-mcp"],
      "env": {
        "MIPITI_API_KEY": "your-key"
      }
    }
  }
}
```

## License

Proprietary. Copyright (c) 2026 Mipiti, Inc. All rights reserved. See [LICENSE](LICENSE) for details.
