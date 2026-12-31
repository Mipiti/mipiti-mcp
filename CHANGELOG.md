# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Every merged change is released: a version's section is written by its
release, from the changelog entry in the description of each pull request it
ships.

## [0.130.0] - 2026-12-31

### Added

- **Added:** `mark_behavioural_premise` marks a recorded fact as taken on the owner's behalf, or clears the mark, with a dry run giving its cost. It needs a server that offers the preview. (#457)
- **Added:** `generate_from_behavioural_model` takes `resume_job`, to go on with a generation that stopped for what it may spend. (#457)

### Changed

- **Breaking:** `generate_threat_model` and `generate_from_behavioural_model` answer an estimate and start only with `confirm_estimate=True`. (#457)
- **Changed:** a structured answer sent as a premise is refused before the call, saying what to send instead. (#457)

## [0.129.0] - 2026-12-30

### Added

- **Added:** `function_gated`, an assertion that one named function gives nothing and does nothing you did not list until its check has passed. It needs the `mipiti-verify` release that adds the type. (#455)
- **Added:** a `sink_default_deny` sink in a hardware description is a signal or a port, declared with kind `assign`. (#455)

### Changed

- Bump actions/create-github-app-token from 3.4.0 to 3.5.0 in the github-actions group (#451)
- **Breaking:** the `site` of an `allowlist` entry is what `mipiti-verify sites` prints for the call, never a line number. (#455)
- **Breaking:** in software a sink is a call, a constructor or a macro. A place that is stored into, and the kind `instantiate`, are no longer accepted. `typed_boundary` no longer takes a hardware description. (#455)

## [0.128.1] - 2026-12-27

### Fixed

- **Changed:** `judge_objectives` says that it also judges controls whose evidence awaits a judgement, in the same estimate and the same confirmation. (#453)

## [0.128.0] - 2026-12-26

### Added

- **Changed (breaking):** paths, lines and citations are encrypted with the repository's path key, and assertions approved, before they are sent. Run `mipiti-verify init` (mipiti-verify 0.67.0 or later) once on each machine and commit the lines it adds. (#450)
- **Changed (breaking):** `reconcile_model` takes `changed`, the counts `mipiti-verify changed` prints, in place of `changed_paths`. (#450)
- **Changed (breaking):** a finding's checked locations take a file and lines, never a snippet. One with any other field is refused. (#450)
- **Added:** `reconfirm_decision`, and what CI last found of the code each decision in `list_decisions` cites. (#450)
- **Changed (breaking):** evidence is submitted only from a machine `.mipiti/approvers` lists. (#450)
- **Changed:** `submit_assertions` refuses a parameter the assertion's type does not declare. (#450)
- **Changed:** the reason `delete_control` is given is sent in the request's body, not in its address. (#450)
- **Removed:** `dismiss_entity_advice`. An asset or attacker that passes its quality check is offered no other wording. (#450)

## [0.127.0] - 2026-12-22

### Added

- New tool `declare_code_baseline`: declare that a model describes the code at a commit, so only later changes are reported as unseen. (#447)
- `reconcile_model` accepts a `code_seen` observation recording the code reviewed against the model, as the tokens `mipiti-verify seen` lists. (#447)
- docutils 0.23.2 in the build lockfile (CVE-2026-144963, CVE-2026-144966). (#447)
- The `mipiti-review` skill is used after a code change too. Once CI has reported, it opens CI's report of the code the model has not seen with `mipiti-verify seen --open`, reviews that code against the model, and reports it through `reconcile_model`. Run `mipiti-mcp install-skill` again to update an installed copy. (#448)

## [0.126.0] - 2026-12-21

### Added

- `refine_threat_model` now returns an estimate first; call it again with `confirm_estimate=True` to run the refinement. (#445)
- A generation or refinement that stops for credits or at its approved figure can be resumed with `resume_job`, without paying again for the calls it already made. (#445)
- New tools `list_held_runs` and `extend_held_run`: see the runs stopped at their approved figure and approve more for one. (#445)

## [0.125.0] - 2026-12-20

### Added

- `get_objective_scope`: why each objective is in a control build's scope or out of it, filtered by attacker, asset or reading, with a count of each reading across the model. (#443)

## [0.124.0] - 2026-12-18

### Added

- Added `dismiss_entity_advice`: dismiss the quality check's suggested wording for an asset or attacker, so the review queue stops listing it while the check offers the same words. (#441)

## [0.123.0] - 2026-12-16

### Added

- A judgment refused for missing evidence is sent again with evidence; the instructions and the review skill say so. (#439)
- `answer_attacker_credentials` accepts `zones`, correcting where the attacker stands. (#439)
- `start_control_build` accepts `accept_provisional_scope`, starting a build whose review asks to confirm the behavioural model first. (#439)

## [0.122.3] - 2026-12-10

### Changed

- `get_behavioural_duplicates` and `decide_behavioural_duplicate` document duplicate stores: the `collection` field, the `element` kind, and the `merge_refused` refusal of a store merge. (#437)

## [0.122.2] - 2026-12-09

### Fixed

- On the hosted server, a code cite without a digest now says how to compute it without installing anything (`uvx mipiti-verify cite`) and what the digest is. (#435)

## [0.122.1] - 2026-12-09

### Fixed

- A write over a large model that outlasts a request no longer reads as failed: where the API runs it as a job, the tool waits for it, reporting progress, and returns its answer. (#433)
- A request that times out now says which request it was and, for a write, that it may still land and to read the model before sending it again. (#433)

## [0.122.0] - 2026-12-09

### Added

- The server's instructions are short enough for every client to show whole; the guide to the tools is read from `get_review_playbook`, one section at a time. (#431)
- `get_review_playbook` can be called without a model: it lists the workspace's models, says how to find the model of the system you are changing, and asks you to confirm the workspace before a system's first model. (#431)

## [0.121.0] - 2026-12-08

### Changed

- **`cites` no longer carries code:** on `answer_behavioural_questions` and `reconfirm_behavioural_answer`, `cites` takes `{path, lines, digest?}`. Without a digest, the tool computes it from the lines on your machine, under `MIPITI_PROJECT_ROOT` or the working directory. (#429)
- **`text` is refused:** a cite carrying `text` is refused before the call is made. This removes the optional `text` that 0.120.0 accepted. (#429)
- **Secret and untracked files are never hashed:** a cite of a secret-bearing file, or of a file the checkout's VCS reports ignored or untracked, is refused with the rule that refused it. (#429)
- **Hosted server needs the digest:** it reads no files, so a cite there carries the digest `mipiti-verify cite` prints. (#429)
- **Instructions:** agents are told to describe behaviour in their own words, never paste code, and cite code only by `{path, lines, digest}`. (#429)

## [0.120.0] - 2026-12-08

### Added

- `cites` on behavioural answers: the code an answer was read from, re-checked by CI on every run. (#427)
- `get_unconfirmed_answers` and `reconfirm_behavioural_answer`: read the answers whose cited code changed, and re-confirm one from the code as it is now. (#427)

### Changed

- `edit_behavioural_element` runs the edit as a job and waits on it, reporting progress, so a long edit over a large model is answered when it lands rather than timing out; against a server without the job route it edits in one request as before. (#427)

## [0.119.1] - 2026-12-03

### Changed

- The instructions name the `possible_threat`, `computing` and `pending_statement` risk reasons and what each needs, and say a question awaiting Mipiti's reading is never answered again. (#425)

## [0.119.0] - 2026-12-01

### Added

- `get_behavioural_duplicates` reads the pairs of actions a behavioural model offers as possible duplicates. (#423)
- `decide_behavioural_duplicate` decides such a pair the same (merged) or different. (#423)
- The server instructions describe both tools and the review queue's duplicate pairs. (#423)
- The server instructions name every tool, including the behavioural proposal, objective grouping, CWE, export status and control remapping tools they left out. (#423)

## [0.118.0] - 2026-11-29

### Added

- `decide_proposal` and `decide_proposals` decide a behavioural model's proposal over the model version it was read over. (#421)
- `submit_findings` documents the shape of a checked location. (#421)

## [0.117.0] - 2026-11-28

### Added

- feat: `get_behavioural_model` serves the last regeneration's independent reading (`view="regeneration_reading"`). (#419)

## [0.116.0] - 2026-11-28

### Added

- feat: new tool `decline_behavioural_proposal`. (#417)
- docs: the README lists `accept_behavioural_proposal` and `decline_behavioural_proposal`. (#417)

## [0.115.0] - 2026-11-27

### Added

- `reconcile_model` accepts `description_drift` observations, about a sentence of the description or a claim of the project's own text. (#415)
- `answer_behavioural_questions`: a `contradicts` may name an element of the behavioural model or a claim of the project's text instead of a quote. (#415)

## [0.114.0] - 2026-11-26

### Added

- `edit_behavioural_element` takes `model_version`, refusing an edit built from an older read of the element, and `dry_run`, which shows the questions an edit would close or raise without writing anything. (#413)

### Changed

- Bump actions/create-github-app-token from 3.3.0 to 3.4.0 in the github-actions group (#412)

## [0.113.0] - 2026-11-25

### Added

- Added `reread_behavioural_description`, for a description change whose re-reading did not run. (#410)
- Added `include_need` to `get_controls`: what each control is needed for, and its role. (#410)
- `list_decisions` accepts any decision kind the platform records. (#410)
- Tool text for behavioural models that change only by edits: what a model waits on and what settles it, `collect_only`, `accept_removals` and the revert refusal. (#410)

## [0.112.0] - 2026-11-24

### Added

- feat: new tool `regenerate_behavioural_model` (estimate, then confirm). (#408)
- feat: `answer_behavioural_questions` documents and validates `premise`. (#408)

## [0.111.0] - 2026-11-24

### Added

- feat: `confirm_behavioural_model` takes `confirm_estimate` and `model_version` and returns the estimate before a confirmation that consents to an owed regeneration and the certifications after it. (#406)
- feat: `answer_behavioural_questions` documents and validates `beyond_structure`; structured answers are required where a question offers a form. (#406)
- feat: new tool `accept_behavioural_proposal`. (#406)
- feat: `request_inventory_checks` takes `confirm_estimate` and estimates before it queues. (#406)

## [0.110.1] - 2026-11-23

### Changed

- Agents wait for a queued quality check (`check.runs_after`) instead of requesting it again, and read an entity's previous verdict as `quality.last_verdict` while it waits. (#404)
- Agents ask for an extraction rather than answering a `traced` question the extraction itself settles. (#404)

## [0.110.0] - 2026-11-22

### Added

- `release_behavioural_elements` releases several held behavioural elements in one model version, answering each element. (#402)

## [0.109.0] - 2026-11-21

### Added

- `get_behavioural_model` reads a model's stored answers a page at a time (`view="answers"`). (#400)
- `answer_entity_question` returns the balance an answer's check is charged to and the most it costs, and says the entity reads `unchecked` until the check runs. (#400)

## [0.108.0] - 2026-11-19

### Added

- `export_report` answers a model's PDF, HTML or archive with the file's description and a link where a signed-in person downloads it, never the file itself. `get_export_status` follows an export still being prepared. Run locally, `save=true` files it under `~/.mipiti/model_exports`. (#398)
- `import_threat_model_archive` no longer takes an archive inline. Run locally, `file` imports an archive from the exports folder. Otherwise the answer gives the web app's import page for the person. (#398)
- The import's description now states that a title already used in the workspace gets a numbered suffix (`Checkout (2)`). It had said a dated suffix, which was never added. (#398)

## [0.107.1] - 2026-11-19

### Fixed

- Fixed: editing, removing or releasing a behavioural model element, editing an asset, and adding an assumption now carry their evidence, so a delegation rule that requires evidence admits them. (#396)
- Added: `release_behavioural_element`, which hands an element held as written back to the next extraction. (#396)
- Changed: element edits, removals and releases return what changed and where the model stands, not the whole model. (#396)

## [0.107.0] - 2026-11-18

### Added

- `get_review_playbook` gives an agent, in one read, how to work a model's review queue: the procedure for each kind of item, the model's open items, what it may decide under your delegation policy, and the paid acts that need you. It opens a review run that every later change to the model is recorded under; `close_review_run` returns the run's digest (what was decided and on what evidence, what waits on you, what was spent, and how each decision is undone), and `get_review_run` reads it. (#394)
- Every judgment tool takes `evidence`: the file and lines, URL, or quoted sentence the decision rests on. A delegation rule can require it, and it is recorded with the decision. (#394)
- `mipiti-mcp install-skill` installs a skill that points Claude Code, Codex, Gemini CLI or Copilot at the playbook. (#394)
- An id holding a slash, a query or a dot segment (such as `../admin`) can no longer move a tool's request to another endpoint: ids are sent encoded as one path segment, an id that is `.` or `..` is refused, and the client refuses any request whose path its HTTP library would change. (#394)

## [0.106.1] - 2026-11-18

### Fixed

- `decide_proposals` runs a batch as a server-side job and waits for its answer, reporting each decision as it lands. A large batch no longer fails partway with no detail. An item already decided as asked is answered `already_decided`. (#392)

## [0.106.0] - 2026-11-18

### Added

- `decide_proposal` and `decide_proposals` accept `reconsider`, which reopens a rejected proposal so it can be decided again. (#390)
- `decide_proposal` accepts `amended_text` to accept a proposed assumption with corrected wording, keeping the behavioural model change it carries. (#390)

## [0.105.1] - 2026-11-15

### Changed

- `strengthen_controls` and `get_control_generation_status` say which judged objectives are out of scope or unreachable and owe nothing. (#388)

## [0.105.0] - 2026-11-15

### Added

- `answer_behavioural_questions` can record answers without starting an extraction (`collect_only`), and a fact can name the earlier clarifications it replaces (`replaces`). (#386)
- Dependency floors raised for CVE-2026-128089 (dnspython) and CVE-2026-126360 (opentelemetry-api). (#386)

## [0.104.0] - 2026-11-13

### Added

- `start_control_build` can strengthen in the same start: `strengthen=true` quotes the build and a strengthening cap together, and the build publishes once, after strengthening within that cap. (#384)

## [0.103.0] - 2026-11-12

### Added

- `revoke_co_disposition` withdraws a control-objective disposition or risk acceptance. (#382)
- The instructions name a build proposal's `disposition_offers`, the narrower not-applicable claim offered beside attestations, and `get_review_queue` says a refuted statement about an attacker's reach names the attacker. (#382)

## [0.102.6] - 2026-11-06

### Changed

- `answer_behavioural_questions` and the instructions name the `answer` field every structured offer carries: the shape of the answer to send, which a malformed answer's refusal names too. (#380)

## [0.102.5] - 2026-11-05

### Changed

- A behavioural model a release superseded can be extracted again with its questions open; `billed_to` says who pays. (#378)

## [0.102.4] - 2026-11-05

### Fixed

- The status a refused dismissal of a dropped behavioural element returns is described as 422. (#376)

## [0.102.3] - 2026-11-05

### Fixed

- A dropped behavioural element is described as asked by its own question, which takes no dismissal. (#374)

## [0.102.2] - 2026-11-04

### Added

- `start_control_build` takes `objective_ids` to start only some of the objectives a proposed build would build: the build keeps every other objective's controls, and the rest stays proposed. (#372)

## [0.102.1] - 2026-11-03

### Changed

- `list_threat_models`: the description says when each assessment summary's counts are from, and how to read a summary that is not current or still being computed. (#370)

## [0.102.0] - 2026-11-01

### Added

- The tool catalog history keeps a catalog for 30 days after it is superseded, rather than growing with every release. (#368)

## [0.101.1] - 2026-11-01

### Changed

- `add_assumption`: its description says that declaring a taxonomy primitive or property not applicable may be refused with an escalation for a person. (#366)

## [0.101.0] - 2026-11-01

### Added

- `decide_proposals`: decide several proposals and escalations of one model in one call. (#364)
- `match_behavioural_links`: match the behavioural elements never matched against the inventory, estimate first. (#364)
- `apply_entity_proposals` runs as a polled job, with progress, and its description covers a correction's additions and the widening kind. (#364)
- `add_assumption` takes `taxonomy_primitive` and `taxonomy_property`; `add_assumption` and `edit_assumption` take `entity_ids`. (#364)
- `list_threat_models` includes `entities_flagged`; `declare_behavioural_link` documents its compact answer. (#364)

## [0.100.1] - 2026-10-31

### Fixed

- Dependencies: joserfc 1.7.7 (CVE-2026-119283, CVE-2026-119284). (#362)

## [0.100.0] - 2026-10-29

### Added

- `get_objective_grouping` and `set_objective_grouping`: read what grouping a model's objectives by asset groups would form, and group them (or stop), naming the version read. (#360)

## [0.99.0] - 2026-10-29

### Added

- `remove_behavioural_element`: remove an element of the behavioural model the system does not have; every later extraction withholds it. Refused while anything names it; a judgment, like an element edit. (#358)

### Changed

- Bump actions/setup-python from 7.0.0 to 7.1.0 in the github-actions group (#356)

## [0.98.0] - 2026-10-29

### Added

- `apply_entity_proposals` names the correction it accepts (`proposal_hash`) and reports its `drops`; an item without the hash is answered `unbound` with the correction to name. Accepting a correction is a judgment a program makes only under a delegation rule. (#355)
- `settle_entity_rating`: settle a rating held pending beside a person's (keep the person's, take the model's, or set another). (#355)
- `reevaluate_threat_model_factors` takes `stale_only`, re-rating only entities rated for another description. (#355)
- A write over a model that changed since it was read is reported as a version conflict, with the instruction to read the model again. (#355)

## [0.97.0] - 2026-10-27

### Added

- `check_entity_quality`: ask for the quality check of named assets and attackers with no current verdict, estimated first; a check a platform change made necessary is at Mipiti's cost. (#353)
- The instructions point to `check_entity_quality` for an unchecked entity, and `apply_entity_proposals`' `rejected` outcome says to edit or answer the entity rather than re-validate the model. (#353)

## [0.96.0] - 2026-10-27

### Added

- The server version names the tool catalog. A session started before a release keeps calling every tool whose description and schemas did not change, and is told the instructions were updated; only a call to a changed tool, or naming an unknown version, is refused until the session reconnects. `SERVER_VERSION` is no longer required. (#348)
- `answer_entity_question` answers any flag the quality check raises (a question, a defect or an invalid verdict) with a fact; the refusal where none stands is `not_flagged`. (#348)

### Fixed

- The server reads its recorded catalog history only when a call names an older version, not at import. (#349)
- The locked `authlib` (1.9.1) and `dnspython` (2.9.0) carry the fixes for their latest security advisories. (#351)

## [0.95.1] - 2026-10-26

### Changed

- `apply_entity_proposals` documents the refusal of a correction that names internal identifiers of the behavioural model, and a defect withheld without a correction. (#346)

## [0.95.0] - 2026-10-26

### Added

- `apply_entity_proposals` applies the corrections the quality check proposed for assets and attackers, named by `entity_id` and the verdict's `input_hash` (read as `quality` on `get_entity`), in one model version, with an outcome per entity. (#344)
- `answer_entity_question` answers the question the quality check asked about an asset or attacker; the entity is checked again with the answer, and no version is created. (#344)

### Changed

- A model read past its size bound compacts the entity collections before it drops the page of clarifications asked for. (#344)

## [0.94.0] - 2026-10-25

### Added

- `assess_model` takes `snapshot`: pass back the one a paged read names, and every page comes from one evaluation. A snapshot no longer served comes back as data (`http_status: 410`, `code: snapshot_not_found`): read again from the first page. (#342)

## [0.93.0] - 2026-10-25

### Added

- `split_grouped_attacker`: split an attacker standing for zones of several capabilities into one attacker per capability, its control mappings moved to the parts. (#340)
- `keep_attacker_whole`: keep such an attacker whole, with why. (#340)
- `add_proposed_attacker` and `dismiss_proposed_attacker` take `zone`, naming a part where two proposals hold the same credential classes. (#340)

### Changed

- The release workflow publishes with pypa/gh-action-pypi-publish v1.14.3 (GHSA-5xjx-3w67-w9x9). (#339)

## [0.92.0] - 2026-10-24

### Added

- `reevaluate_threat_model_factors` can re-rate only the entities named (`entity_ids`) or only those not yet rated (`unrated_only`). (#335)
- `add_proposed_attacker` rates the attacker it adds and reports `rating_source`. (#335)

### Fixed

- Requires fastmcp 3.4.10 or later (GHSA-7xgj-8392-5q4r). (#337)

## [0.91.0] - 2026-10-22

### Added

- `get_inventory_judgements`, `request_inventory_checks`, `decide_inventory_pair`, `declare_inventory_tags`: read what the per-entity checks found about an inventory (entries that may be one entity, entities whose taxonomy tags are unchecked), queue the checks it lacks, decide that two entries are or are not one entity, and declare the primitives an entity answers. A program's decision or declaration is refused with 403 and an `escalation_id` unless delegated (`inventory_pair_decided`, `inventory_tag_declared`). (#333)
- `dismiss_proposed_attacker` takes `zones`: the zones of the grouped proposal no attacker reaches are dismissed alone, and the proposal stands for the rest. (#333)

### Changed

- `get_threat_model` counts the answers to the model's questions (`clarification_count`) and leaves them out unless `include_clarifications=True`, which pages them. A read longer than 200,000 characters is cut in a stated order, and `cuts` names each cut and the read that serves it. (#333)
- Entity writes (add, edit, remove, restore of every kind, and an asset's component scope) answer with the model's id, version and title and, under `entities`, the records they wrote, not the whole model. The reconciliation apply, a lift, a split, an undo and the quality revalidation name each model the same way. (#333)
- The attacker closure's acts answer with the closure's counts rather than its lists. (#333)
- `list_decisions` takes `inventory_pair_decided`, `inventory_tag_declared` and `behavioural_confirmation_withdrawn`. (#333)
- `get_review_queue` documents the `behavioural_attacker` and `inventory_judgement` rows. (#333)

## [0.90.0] - 2026-10-20

### Added

- Generate_from_behavioural_model, the attacker closure, paged and waiting behavioural reads, removals as jobs (#331)

## [0.89.0] - 2026-10-18

### Added

- Structured answers to behavioural questions can name a zone or a receiver the model lacks, where the question's offer allows it. (#329)
- `get_behavioural_model` lists the elements an extraction could not keep, with the sentence each came from. (#329)

### Changed

- Asking to extract again while an extraction is queued or running, or with no answer given since it started, is refused with `extraction_running`. (#329)

## [0.88.1] - 2026-10-18

### Changed

- Each release's notes are its CHANGELOG.md section, written when it is released; the changelog has no Unreleased section. (#326)
- CHANGELOG.md's opening paragraph states how each version's section is written. (#327)

## [0.42.0 to 0.88.0]

### Added

- **Behavioural model tools.** A model can carry a behavioural model: what the
  system does, as elements, actions and zones taken from its description, from
  which the possible threats are read.
  - `get_behavioural_model` reads it; `extract_behavioural_model` gives one to
    a model that has none. The extraction is paid: call once for the estimate,
    relay it to the person, then confirm with `confirm_estimate=True` and the
    `model_version` and `set_revision` the estimate returned. Refusals (409,
    402) come back as data.
  - `answer_behavioural_questions`, `edit_behavioural_element` and
    `confirm_behavioural_model` each create a model version. A program's
    answer, edit, link declaration, link acceptance or confirmation is a
    judgment: refused with 403 and an `escalation_id`, and parked for a person,
    unless the workspace's delegation policy admits it.
  - `get_behavioural_links`, `declare_behavioural_link` and
    `accept_behavioural_link_proposals` read and declare the links from
    elements and zones to assets and trust boundaries.
  - `get_control_delta` and `declare_control_delta` read and declare the edits
    a control's own text commits to. A program's delta is checked and never
    counts as a person's declaration. A declared control's sufficiency is
    judged against its declaration: `get_control_delta` carries the
    `cross_check` of the declaration against the text, each finding dismissed
    or open, and `get_sufficiency` the `commitments` its verdict was checked
    against. An open finding keeps the control insufficient; dismissing one is
    a person's act, which no tool offers, and `list_decisions` filters on
    `behavioural_delta_declared` and `behavioural_cross_check_dismissed`.
  - `get_behavioural_threats` returns the possible threats per control
    objective with the default questions whose answers would remove them;
    relay them to the person first.
  - `get_review_queue` lists `behavioural_question`, `behavioural_link` and
    `not_applicable_refuted` rows, and `list_decisions` filters on
    `behavioural_model_answered` and `behavioural_model_confirmed`. The server
    instructions say how to route a possible threat and an open question.
  - `request_model_check`, `get_model_check` and `manage_model_check` request
    a model check of the obligations the analysis could not settle (estimate,
    relayed to the person, then confirm), read it, and pause, resume or
    discard it. Refusals (409, 402, 503) come back as data.
  - A `generate_threat_model` that stops on questions only the description's
    owner can answer returns `needs_answers` with the saved `model_id` and the
    `questions`; called again with `model_id` once they are answered, the
    generation resumes from the answers.
  - The extraction is queued and runs in the background; the client and tool
    descriptions say so.

  The tool surface is 144 tools.
- `get_threat_model` takes `include_inventory_completeness=True`: the
  completeness record, with the `grounding_gaps` of each entity holding the
  tier down, each gap naming the ground it lacks and the act that supplies
  it: the tool and its `mcp_arguments`, ready to send.
- `edit_attacker` takes `attest_privileges=True`, which attests the
  attacker's privileges as they stand, with a `change_reason`.
- `start_control_build` takes `scope_revision`, the digest of the objectives
  the reviewed proposal would author; a start whose scope has changed since
  is refused `review_stale`.
- `list_decisions` filters by the four attestation decisions
  (`seal_attested`, `position_attested`, `privileges_attested`,
  `extent_attested`).

### Changed

- An attestation (a seal, a position, privileges, a surface extent) is
  described as the judgment it is: a person's edit attests it; a program's
  only under a workspace delegation rule, and otherwise the edit lands
  unattested and its answer's `attestation` names the escalation parked for
  a person, with no 403. A change to what was attested voids it. Naming
  `trust_boundary_ids` on `add_attacker` attests the position.
  `edit_trust_boundary`, `add_trust_boundary`, `add_attacker`,
  `edit_attacker`, `list_proposals` and the server instructions say so.
- `get_control_generation_status` describes the proposal's estimate basis,
  `scope_revision`, flagged entities and pending attestations, and the
  build's figures as the diagnosis gives them (`no_control`,
  `awaiting_attestation`, `mitigated_elsewhere`, `excluded_cos`,
  `dispositioned_cos`, `awaiting_judgement_cos`).
- `reevaluate_threat_model_factors` says a run whose answers change an
  attacker's vector or privileges saves a new model version.

- **BREAKING — systems are gone; the group tools act on tags.** A system was
  a named, exclusive grouping of models; every one is now a tag with the same
  id, name, members, framework selections and exclusions, and the system
  endpoints answer 410. The tool surface is 128 tools.
  - `list_groups`, `create_group` and `add_model_to_group` take no `kind`;
    `get_group`, `delete_group` and `remove_model_from_group` take
    `group_id`. `get_group` reads a tag with its members.
  - `get_group_dependencies` replaces `get_system_dependencies`: the
    reliance edges among a tag's members, with each one's status and whether
    it credits its objective.
  - `link_system_dependency` is removed. A model that relies on another
    model's control declares it with `manage_reliance` or
    `attach_foundation`, which name the control and validate it before it
    credits anything.
  - `get_risk_view`, `get_compliance_report` and
    `select_compliance_frameworks` take `scope="model"` or `scope="tag"`.
  - A model added to a tag takes on the frameworks the tag selected.

- `decide_reconciliation_candidate(decision="apply")` is described as what it
  does: it records that the descendant's own entity is the inherited one,
  leaves the own entity in the model and out of its composed view, and the
  record is dropped when the pair stops matching. It does not delete the own
  entity.

- **BREAKING — the tool surface is 129 tools, down from 150.** Tools that
  act on one subject with a choice of mode fold behind a parameter naming
  it, and only tools of the same class fold together (a read never joins a
  paid or destructive call); where a preview folded into its action, the
  preview is the default. No capability is removed:
  - `update_threat_model` replaces `rename_threat_model`,
    `set_threat_model_parent` and `set_model_provenance` (`name`,
    `parent_id` or `clear_parent`, `provenance_*`; applied in that order, and
    a failure names what was already applied).
  - `manage_reliance(action="create"|"confirm"|"delete")` replaces
    `create_reliance`, `confirm_reliance` and `delete_reliance`;
    `attach_foundation` without `selections` returns what
    `propose_attach_foundation` did.
  - `undo_model_change(target="controls"|"version")` replaces
    `undo_control_change` and `revert_model_version`.
  - `get_composition(view="overview"|"entities"|"objectives"|"coverage"|"attack_paths")`
    replaces `get_composition_overview`, `list_effective_entities`,
    `list_effective_control_objectives`, `get_effective_coverage` and
    `list_effective_attack_paths`.
  - `decide_reconciliation_candidate(decision="apply"|"reject"|"unreject")`
    replaces `apply_certain_reconciliation_match`,
    `reject_reconciliation_candidate` and `unreject_reconciliation_candidate`.
  - `undo_composition_event(dry_run=True)` (the default) returns what
    `preview_undo_composition` did; `dry_run=False` applies the undo.
  - `edit_evidence(action="add"|"remove")` replaces `add_evidence` and
    `remove_evidence`.
  - `resolve_verdict_divergences(action="accept"|"dismiss")` replaces
    `accept_coverage_divergences` and `dismiss_verdict_divergences`; both
    take `reason`.
  - `recompute_verdicts(mode="quote"|"recompute"|"retry_parked")` replaces
    its `dry_run` flag and `retry_verdicts`. The default is the estimate,
    which enqueues nothing.
  - `remediate_finding` replaces `preview_finding_remediation` (the default)
    and `apply_finding_remediation` (`apply=True` with `justification`).
  - `get_capabilities` replaces `list_capabilities` and `get_capability`
    (`capability_id`); `get_functional_coverage(gaps_only=True)` replaces
    `check_functional_gaps`; `submit_assertions(functional_test_id=…)`
    replaces `submit_functional_test_assertions`, and
    `get_sufficiency(functional_test_id=…)` replaces
    `get_functional_test_sufficiency`. Each names exactly one subject.

  Every tool description fits in 2048 characters, the length some clients
  render, and a test fails when one does not. Because tool schemas are
  pinned per session, upgrading requires a teardown and re-add under a new
  server name.

- **Control builds are proposed, then started.** `regenerate_controls` returns
  the proposed build (`status: "proposed"`, `proposal`) and starts nothing;
  `generate_threat_model` and `refine_threat_model` return `controls_status:
  "proposed"` with the same `proposal`. `get_control_generation_status`
  describes the proposal, the `discarded` status, and a held build's staging
  copy. `strengthen_controls` takes the `model_version` and `set_revision` its
  estimate reported, and a confirmation without them is refused as
  `review_stale`. `import_controls` says its controls await their judgement.
  `import_threat_model_archive` and the archive export describe the model's
  current state, imported as version 1 with no judgement queued; the import
  result carries the judgement estimate.
- The README and client docstrings describe composition and reliance as
  deployment settings rather than naming them.
- `convert_assumption_to_controls` retires the assumption linkage and
  returns the control build its COs owe (`proposal`); it authors no controls
  itself.

- **Reading a verdict does not queue its re-evaluation.** The
  `get_verification_report` and `get_sufficiency` descriptions no longer say a
  stale read triggers one: the write that changed a control queues its own, so
  a later read returns the refreshed verdict. `delete_assertion` states that a
  deletion queues the control's re-evaluation. `judge_objective` and
  `judge_objectives` say a judgement may consume credits, metered as it runs,
  and the control-generation diagnosis points `not_judged` objectives at
  `judge_objectives`.

### Security

- Floored `pyjwt>=2.14.0` via `[tool.uv] constraint-dependencies` (CVE-2026-102274)
  and recompiled the lockfiles.
- Floored `urllib3>=2.8.0` the same way (PYSEC-2026-4175, PYSEC-2026-4176,
  PYSEC-2026-4177), pulled in by the build and audit toolchains, and `pip>=26.2.0`
  (PYSEC-2026-3721) and `msgpack>=1.2.1` (PYSEC-2026-3625), pulled in by the
  audit toolchain. `pip-audit` reports no known vulnerabilities in any lockfile.

### Added

- **`start_control_build` and `discard_control_build`.** Start the model's
  proposed control build, naming the model version and set revision reviewed
  (estimate first, then `confirm_estimate=True`), or drop a held build,
  whose staged work is discarded while the published controls stay as they
  were. Refusals (`no_proposal`, `review_stale`, `generation_active`,
  `pause_first`, `not_held`, `402`) come back as data.
- **`list_control_revisions` and `undo_model_change`.**
  Every change to a version's controls with its author; undo the latest
  change (`target="controls"`); revert the latest model version to a copy of
  the latest earlier version not already discarded (`target="version"`).
- **`judge_imported_controls`.** Estimate, and on confirmation queue, the
  judgement of the imported controls awaiting one.

- **`judge_objectives` — judge every objective nothing else will.** An
  objective whose mitigation group has no judgement for its current controls,
  and none queued, stayed unjudged until someone asked for it one objective at
  a time. `judge_objectives` returns an estimate first and queues nothing;
  called again with `confirm_estimate=True` it queues the judgement of each
  objective in its `scope`, billed to the caller as each runs. Objectives with
  no mitigation group are listed under `ungrouped` and not judged. Refusals
  (`409` generation in progress, `402` balance, `503` unavailable) come back
  as data.

- **`strengthen_controls` — strengthening runs when asked, after an estimate.**
  Generation now drafts controls, forms their mitigation groups and has them
  judged, then stops unless the workspace strengthens automatically.
  `get_control_generation_status` reports `strengthening` and, once complete,
  a `diagnosis`: how many objectives are covered, uncovered, undecided, not yet
  judged, or waiting on an assumption decision. `strengthen_controls` returns
  the estimate first and starts nothing; called again with
  `confirm_estimate=True` it starts a background run that pauses, resumes and
  stops like any other. A gap only the environment can close is answered with
  an assumption rather than a control: an accepted one is bound into the
  group, and otherwise an `assumption` proposal waits in the review queue.

- **Assumption acceptance is a judgment.** `submit_attestation` accepts an
  assumption, so a program is refused with 403 and an `escalation_id` unless
  the workspace delegates `assumption_accepted` to it. An attestation holds
  for the text it was given for; editing the description retires it.
  `decide_proposal` takes `expires_at` for an accepted assumption proposal,
  `create_proposal` takes the `assumption` kind, `get_review_queue` lists
  `unaccepted_assumption` rows, and `list_decisions` filters on
  `assumption_accepted`.

- **`pause_control_generation` — stop a background control generation.** A
  generation started by mistake, or one no longer wanted, could not be stopped:
  it ran to the end and billed throughout. Pausing stops it at its next step.
  Everything done so far is kept, nothing new is started or billed, and it
  stays paused until `resume_control_generation`, which continues where it
  stopped without redoing or re-billing finished work. A paused model can be
  deleted as usual. `get_control_generation_status` now reports `pausing`
  (still stopping) and `paused` (terminal for polling, resumable), and
  `resume_control_generation` resumes a paused run as well as a blocked one.

- **`judge_objective` — have one control objective's mitigation group judged.**
  An objective whose `risk_reason` is `awaiting_judgement` has a built
  mitigation group and nothing has decided whether that group covers it. It is
  not short of controls, so generating or implementing more cannot move it;
  what was missing was a way to ask for the judgement. The only surface that
  queued one was `recompute_verdicts`, which sweeps every control and every
  live objective on the model — on a large model, thousands of credits to move
  one objective. This queues a single judgement.

  It is not a repair. The judgement can come back insufficient, which moves the
  objective to `coverage_gap` / `insufficient_by_design` and names real work.
  That is the point: it replaces "nobody has looked" with an answer, and the
  answer may be no.

  Judging runs in the background and consumes credits, metered at actuals.
  Refusals come back as data rather than errors so they can be relayed:
  `409` (controls are still being generated — poll
  `get_control_generation_status`, then call again), `503` (judging is
  unavailable on this deployment), `402` (the billed balance cannot cover it).
  `state` distinguishes `queued` from `already_fresh`, so a caller never waits
  on a background run that was never started.

- **Two risk reasons that are not evidence gaps now route to an act.**
  `no_mitigation_group` and `awaiting_judgement` were returned by
  `assess_model` and named nowhere in the instructions, so an agent meeting
  either one fell through to generating controls — which cannot move either.
  Both are now enumerated with the rest, together with the reading that
  separates them from the evidence gaps: the controls may be complete, and the
  missing thing is a statement about them. `no_mitigation_group` routes to
  `set_mitigation_groups`, `awaiting_judgement` to `judge_objective`.

- **`get_control_generation_status` documents the round in flight.** While a
  run is strengthening controls, the status carries `selfheal_activity`: the
  round number, how many objectives are still insufficient and how many the
  round took on, the controls being rewritten with the objectives each serves
  and the gap the rewrite has to close, the objectives getting a new control,
  and the objectives the pass has nothing further to try on. The tool already
  returned the field; the description now says what it means, so an agent can
  report what a long run is doing rather than only that it is still going.

  Its three lists are a bounded **sample**. Read `refining_total`,
  `authoring_total` and `set_aside_total` for the counts — an agent that reads
  the array lengths will report a round working two hundred controls as
  working five.

### Changed

- **The control-generation `diagnosis` separates `judging` from
  `not_judged`.** `judging` counts objectives whose judgement is queued: wait
  for it. `not_judged` now counts only objectives with no judgement for their
  current controls and none queued, which nothing will judge until
  `judge_objectives` (or `judge_objective`) is called.

- **`blocked` covers a second reason.** `get_control_generation_status` and
  `resume_control_generation` now describe both reasons a run can pause before
  finishing: `blocked.code` is `dependency_unavailable` (a service the platform
  depends on was unavailable) or `analysis_incomplete` (some new controls could
  not be checked for duplicates, so they were held back). Handling is the
  same: relay `blocked.message`, do not regenerate, retry with
  `resume_control_generation`.

### Added

- **`resume_control_generation`.** Control generation can now pause when a
  service the platform depends on is unavailable: `get_control_generation_status`
  reports `status: "blocked"`, with the controls written so far saved and a
  `blocked` object saying whether it resumes by itself and when a retry is
  worth trying. This tool retries it. The platform checks the service first, so
  a retry while it is still down changes nothing and costs nothing; a refusal
  comes back as data (`resumed: false` with the reason code and
  `retry_after_seconds`), not as an error. The status tool's description now
  explains `blocked` and tells agents not to regenerate controls in that state.

### Fixed

- `update_control_status` returns the updated control (`Control`), which is
  what the API answers; it was parsed as a threat model.
- `RemediationApplyResult` carries `build_proposed_for`, the objectives the
  remediation left without a control and for which a control build is now
  proposed, in place of a `controls_generated` count the API no longer sends.
- `revalidate_entity_quality` says it creates no model version: the re-judgment
  runs in the background and returns `{accepted, queued, model}`, and the
  refreshed warnings appear on the next read.
- `refine_control` says an accepted refinement keeps the control's assertions
  and judges them again against the new description; nothing is superseded
  (`superseded_assertions` is always 0).
- `get_controls` is read-only: it no longer says a first read starts
  generation. An empty list means a proposed build has not been started, and
  a `building` marker appears while a build holds the model.
- `get_control_generation_status` documents `phase`, `stage` and
  `phase_progress`, says `ready_cos`/`target_cos` are progress rather than
  coverage, and names `covered_cos`, `judged_cos`, `awaiting_judgement_cos`
  and `analysis_pending`.
- `convert_assumption_to_controls`, and the README's
  `set_control_assumption_groups` row, no longer say a control whose
  assumption groups are removed reverts to `not_implemented`: its status is
  not changed.
- `get_control_assumption_groups` drops a paragraph pointing at the
  single-group shorthand tools, which were removed in favour of
  `set_control_assumption_groups`.
- **`generate_threat_model`, `refine_threat_model` and `query_threat_model`
  name their purpose.** Each request carries its intent, so the platform no
  longer decides from the wording what a call does: a question is answered
  and never turned into a change of the model, and a generation always
  generates. A refine that cannot apply (a targeted change naming an entity
  the model does not have) returns `{model_id, changed: false, message}`
  instead of failing as an unsaved model. The client returns a
  `ChatResponse` or a `GenerateResult` by what the platform answered.
- The restore calls return the entity-change result (`{model,
  controls_carried, controls_orphaned, orphaned_control_ids, ...}`), which is
  what the API answers; they parsed it as a threat model, so a restore read
  back a model with no id. `set_threat_model_parent` returns `{model_id,
  parent_id, children}` and says the model keeps its version: the parent
  edge is relationship metadata.
- Response types declare only what the answers carry. `Control` no longer
  has `is_verified` and `ControlObjective` no longer has `security_property`;
  a field only some variants of an answer carry reads `null` when absent
  (`ControlObjectivesResponse.returned` / `control_objectives`, the three
  `ScanPromptResult` variants, `GenerateResult.semantic_rejections`,
  `System.model_count` / `model_ids`). `SelectFrameworksResult`,
  `SystemSelectFrameworksResult`, `ComplianceReport` and
  `VerificationReport` declare the fields the API sends. A compact control
  listing (`summary_only=True`) is a `ControlSummariesResponse`.
- `get_threat_model` honours `include_cos`: the control objectives are left
  out unless asked for, as the instructions said.
- The instructions name the composition tools by their registered names
  (`list_effective_entities`, `get_effective_coverage`, …) and a test fails
  when they, or the README's tool tables, name a tool the server does not
  register. The README lists `restore_entity` for assumptions in place of a
  tool that does not exist, lists `import_compliance_framework`, and its
  local example sets `SERVER_VERSION`.
- Deleting an assumption clears its objective links and retires its
  attestations, and restoring it does not bring the links back; the
  instructions, `remove_entity` and `restore_entity` say so, and no longer
  describe an `assumed_by` pointer controls do not carry.

- **Justification length is checked before the call.** `set_mitigation_groups`,
  `set_control_assumption_groups` and `refine_control` state their
  justification bound (10 to 2000 characters) and reject a value outside it
  with the limit named, instead of passing it to the platform.

### Added

- **Soundness classes.** Every assertion type declares the class of the fact
  it reports, one of a closed vocabulary ordered weakest to strongest:
  `presence` (a named construct, value, dependency, file or pattern occurrence
  exists), `under_approximating_scan` (a syntactic scan; a clean result proves
  the absence of the form only), `existential_witness` (a signed run passed;
  proves the path it drove), `sound_over_approximation` (every site in a
  declared scope that can violate the property is a declared safe form or a
  reviewed exception) and `by_construction` (the sink accepts only a boundary
  type whose construction is default-denied). The class is declared once,
  here, by the fact reported; the platform and the CI verifier hold their
  tables equal to it. `AssertionTypeSpec.soundness` is required and the
  catalogue refuses to import with a missing or unknown value.
  `get_assertion_types` returns `soundness` per type, the class vocabulary
  with what each pass establishes, and the two classes that can credit a
  for-all clause. The module exports `SOUNDNESS_CLASSES`, `SOUNDNESS_RANK`,
  `SOUND_CLASSES`, `SOUNDNESS_BY_TYPE`, `SOUND_TYPES`, `soundness_of` and
  `soundness_rank_of`.
- **`typed_boundary`** (`by_construction`) and **`sink_default_deny`**
  (`sound_over_approximation`): the two witness types that credit a clause
  ranging over every entry of a surface. Both take a declared `scope`, the
  `sinks` through which the property could be violated (`callee` plus an
  optional `kind` of `call`, `constructor`, `macro`, `assign` — a store to a
  named target such as an HDL blocking or non-blocking assignment — or
  `instantiate`, and optional guarded `positions`), a reviewed `allowlist`
  (`file`, `site`, `callee`, `reason`, `reviewed_by`), optional `wrappers`,
  and the `property` in one sentence. `sink_default_deny` adds `safe_forms`,
  a non-empty subset of `literal`, `named_constant`, `literal_concat`,
  `parameter_binding`; `typed_boundary` adds `boundary_type` and its
  `constructors`. `parameter_binding` is read from the shape of the value
  at the site, never from the position it occupies, and what it establishes
  is that the statement reaching the sink is fixed. Every unclassifiable site
  is a violation, a scope that matches nothing proves nothing, and the
  residual each type carries is stated in its description. Neither takes
  `file` or `target`. Hardware sources are covered by the same rule.
- **`covers`** — a type-independent, top-level field on each object passed to
  `submit_assertions`: the objective id (`CO-NN`; `CO12` and `CO-12` name the
  same objective) or the clause ids (`cls_` + 12 hex) the evidence proves, at
  most 16. The accepted form is one definition (`COVERS_PATTERN`,
  `COVERS_MAX`, `validate_covers`) applied before a submission leaves the
  client and by the API on arrival. The clause ids to declare are named by
  `get_control_work_order` in `required_evidence`. A `covers` key on a
  functional-test submission is refused rather than dropped in transit: that
  surface records no binding, and a caller must not be left believing it
  declared one.
- **`surface_extent`** on `add_attacker` and `edit_attacker` (`whole`: the
  attacker's operations range over any entry of the interface it reaches;
  `point`: one named entry), and `attest_surface_extent` on `edit_attacker`.
  Supplying any of them attests the extent and requires `change_reason`, on
  the create as much as on the edit; the published effect is the attested
  one — an attested `whole` makes the objectives that attacker anchors
  for-all obligations — and no text describes an extent the platform arrives
  at on its own. Only `whole` is declarable on a create:
  narrowing to one named entry is a statement about the objectives the
  attacker anchors, which a create does not have yet, so the narrowing is an
  `edit_attacker` call, where it is checked against the assets those
  objectives defend. `get_entity` returns an attacker's `surface_extent` and
  `surface_extent_source`.
- Array-valued parameter formats: `ParamSpec.structure="array"` with an item
  schema (`min_items`, `enum`, `item_pattern`, `required_keys`,
  `key_enums`), applied by `validate_param_formats` on both sides; scalar
  `pattern` params are unchanged. `describe_types` exposes the item schema.

### Changed

- An allowlist entry's `site` is declared as the line number a run resolves it
  against, and refused at submission when it is anything else. The published
  sentence had offered "a line or a symbol" while only a line number is honoured,
  so a submission following it was accepted here and then failed as a stale entry
  — which names the wrong problem. Per-key formats on an object item are part of
  the published schema, so a consumer reads the rule rather than learning it by
  being refused.

- Parameter validation refuses a value still left as the `<...>` blank the
  guidance offered, for every declared param rather than only for those that
  declare a format. A param with no pattern was the one place an unanswered
  blank passed, and a submission that passes while saying nothing about the
  caller's code is recorded as a claim until some later check catches it; an
  immediate refusal naming the param is the better failure.

  Only a whole string of that shape is a blank, so a property sentence saying
  `count < limit` is untouched. The search descends through arrays AND objects
  to any depth, because a param declaring an array of objects carries its
  questions a level further in than a plain array does, and a check reading
  only the top of the value accepts the submission exactly where it is least
  filled. The refusal names where it found one, so it points at the blank
  rather than at the param alone.

- The `submit_assertions` description is re-cut to the length a client was
  observed to truncate at, and spends it on what a cut must not lose: the
  types grouped by soundness class, strongest first; the object shape,
  including `covers` beside `params` and never inside it; and the for-all
  rule, naming `typed_boundary` when the sinks accept one boundary type and
  `sink_default_deny` when they do not. Everything else — per-param formats
  and value patterns, examples, and the `target` option on the pattern types
  — is returned in full, as data, by `get_assertion_types`, which the
  description points at. A submission carrying `covers` inside `params` is
  refused before it is sent, with the fix named.
- `test_exists` is presence: files matching a glob exist, and nothing ran.
  `function_exists` and `class_exists` on a test file are presence and never
  anchor a test. `pattern_matches`, `pattern_absent` and
  `no_plaintext_secret` state what a clean result cannot prove.
  `test_attested` states its bound (the path it drove) and that an unsigned
  statement or an unattested run is reported as a claim.
- `get_control_work_order` documents `required_evidence[]` in observable
  terms: where the order names a required class for a clause, the entry
  carries the clause text, its `clause_id` (the value to put in `covers`),
  its `quantifier`, the `required_class` that closes it, what is `missing`,
  and a `suggested_submission` **skeleton**. The skeleton is a fill-in, not a
  submission: its `<...>` placeholders are values only the caller can supply,
  and one left unreplaced is refused before the submission leaves the client
  and again on arrival, by the one format rule both ends apply — a
  placeholder that validated would be recorded as a claim about the caller's
  code that nothing backs. Its `assertion_contract` carries `soundness`,
  `universal_rule` and `sound_types`, and its acceptance criteria are
  generated from those entries, so a clause that has to hold at every site
  the attacker reaches is named as such. `behavioral` is documented as a
  compatibility field for readers written before the classes; `soundness` is
  the field to branch on. `get_sufficiency` and `get_controls` point at the
  order rather than restating the work list.
- The server instructions no longer describe an asset or attacker `status`
  field, `asset_status` / `attacker_status`, or the `asset_absent` /
  `attacker_irrelevant` risk reasons, none of which the API reports; they
  describe the attacker surface extent, the soundness classes and the for-all
  rule, and `covers`. Components are added or edited after
  `generate_threat_model`, because a component is created against a model and
  there is none to supply before one exists. A `sealed` boundary decisively
  drops reachability only once its seal is attested
  (`edit_trust_boundary` with `seal_source="attested"` and a
  `change_reason`); `add_trust_boundary` says the same. `submit_attestation`
  states that an attestation is a responsible party's claim, never a proof
  over every site.
- The published surface names only what the API answers, and says which of
  two reasons holds a name out. A tool whose call has no route, a parameter
  the receiving surface drops and a return field that never appears are
  promises nothing can keep; a shape the API does answer and this release
  does not steer agents at is an editorial decision, not a missing
  capability. The two are enumerated apart, each with the reason true of it,
  and a test fails when either reaches a tool description or the
  instructions. A guard whose stated ground its own list falsifies is worse
  than no guard: the next reader trusts the reason instead of the code.
- A submission is checked for the params its type requires as well as the
  format of the ones it carries. A submission that names one type and fills
  another type's parameter set is well-formed in every value it holds, so
  only the absence check sees it, and it is seen before the submission leaves
  the client. `missing_required_params` is exported and names each absent key
  in the same words the API uses on arrival.
- `submit_assertions` states what a resubmission does: an assertion whose
  check is unchanged is re-pointed in place, keeping its id and its verdicts,
  and a resubmission that carries no `covers` leaves a stored declaration
  standing. Evidence strength is composed per clause, so the submission
  surface states the consequence rather than a grade — a control is proven
  no more strongly than its weakest clause — and leaves the composed
  `soundness_tier` to the read that answers for it (`get_sufficiency`).
- A restored archive is published as arriving **unverified**.
  `import_threat_model_archive`, `export_report (format="archive")` and the
  server instructions say whose record the envelope's assertion verdicts and
  run-attested flags are: the origin's, kept so a third party can check them
  against the signatures, and not credit in the workspace that imports them —
  a verdict belongs to the run that produced it and the judge that decided
  it, and an importing workspace has neither. Verification is earned there by
  running it against code that workspace can reach.
- The credit path for a for-all clause is published as a read rather than a
  fixed pair of names: the two sound classes are the rule,
  `get_assertion_types` returns the types that carry them, and
  `get_control_work_order`'s
  `assertion_contract.sound_types` names the ones a platform takes. Where it
  names none, the instructions name the acts that remain — scope the asset to
  the component the attacker actually reaches, attest a `point` extent with
  its reason, or record a risk acceptance or a not-applicable disposition —
  so an obligation is never stated with nothing that discharges it.
- The `scope` param of both sound witness types says what the scope has to be
  for a clause that ranges over every entry of a surface: the region holding
  the components the control defends. A scope over test sources, vendored
  code or a sibling area witnesses those files and says nothing about the
  surface the clause ranges over.
- `get_sufficiency` publishes the composed `soundness_tier` a claim may carry
  and the rule that bounds it — a control is proven no more strongly than its
  weakest clause — so the grade is read as that bound and never as a
  control-level pass.
- The assertion type count is 30.

### Removed

- The optional `mechanism` param on `function_exists` and `class_exists`.
  Both types report **presence** — a named definition is in the tree — and a
  presence check runs no execution, so there is no execution whose mechanism
  could be named. It existed to promote a test-file target to behavioral
  evidence, which the class vocabulary now settles: a test file's definition
  existing is presence, and a run that passed is `test_attested`. A caller
  that still sends the key is unaffected — an undeclared param is ignored on
  arrival — so nothing an agent submits today breaks.

### Added

- **`get_control_work_order`** — the ticket for implementing one control:
  scan brief, what counts as proof (the assertion contract), acceptance
  criteria, steps, reconcile rules, what the calling agent may decide on
  its own, open proposals, and the model's provenance. Call it before
  implementing a control. Read-only.
- **`reconcile_model`** — reconcile a model with the code it describes.
  Takes the paths changed since the model's recorded commit plus the
  agent's observations in four buckets (`mechanism_named`,
  `component_present`, `component_absent`, `forbidden_behavior`); the
  platform decides the consequence of each. Proposals are never applied
  on the agent's word, except a component change on a code-derived model,
  which is applied and queued for a person's review.
- **`create_proposal`** / **`list_proposals`** / **`decide_proposal`** —
  raise, poll, and decide changes of scope or design (`add_component`,
  `remove_component`, `design_change`). Raising is not deciding; a
  decision is refused with 403 and an `escalation_id` unless the
  workspace's delegation policy names it for the agent at the proposal's
  tier, and the refusal is parked for a person as a `decision_request`.
- **`get_design_leverage`** — what eliminating each attacker position or
  asset by design would remove from the matrix, ranked by critical then
  high at-risk objectives removed, with an optional concrete
  `design_move` per row. Read-only.
- **`set_model_provenance`** — record where a model's description came
  from (`code` / `ticket` / `document` / `manual` / `mixed`). `code` with
  a commit SHA means the code is authoritative and the model follows it.
- **`list_decisions`** — the model's decision ledger: every judgment
  recorded on it (finding dismissed / remediated, risk accepted,
  not-applicable declared, proposal accepted / rejected / reverted,
  escalation resolved), newest first, with who decided, whether it was
  within the delegation policy, and the rationale. Filters: `agent_only`,
  `outside_policy_only`, `decision`, `limit`. The ledger is append-only;
  nothing edits it. Call it before raising a proposal or asking for a
  judgment. Read-only.

### Changed

- `function_exists` and `class_exists` accept an optional `mechanism` for a
  test-file target: the mechanism the test exercises, in the same form and
  under the same binding rule as `test_attested`'s.
- `test_attested`'s `mechanism` states the binding rule: which structural
  types anchor and on which param, that pattern types anchor by file, that a
  test file is never a mechanism, what an unbound test costs, and that
  re-submitting a test with a different `mechanism` replaces the earlier row.
- Assertion parameters may declare a value format (`ParamSpec.pattern`).
  `submit_assertions` and `submit_functional_test_assertions` refuse a value
  that does not match before sending; the platform applies the same rule.
  `test_attested`'s `mechanism` declares the accepted forms
  (`<file>::<symbol>`, `<file>::<Owner.leaf>`, `<file>::<kind>:<name>`);
  `MECHANISM_KINDS` is the one vocabulary of construct kinds, shared with the
  verifier and the platform.

- **`generate_threat_model`** accepts optional `provenance_kind`,
  `provenance_repo_url`, `provenance_commit_sha`, `provenance_ref`,
  `provenance_source_ref`, and `provenance_source_url` params so a model
  generated from a repository records its source at creation. The
  request is unchanged when they are empty.
- **`get_review_queue`** rows now carry an `item_type` (`escalation`,
  `proposal`, `open_assumption`, `stale_control`), ranked in that order;
  escalations and proposals are decided with `decide_proposal`.
- The server instructions say to call `get_control_work_order` before
  implementing a control, to reconcile with `reconcile_model`, to check
  `list_decisions` before proposing, and that a refused judgment is parked
  for a person: do not retry, poll `list_proposals`.
- **`test_attested`** takes an optional `mechanism` param
  (`<repo-relative file>::<symbol>`) naming the mechanism the test
  exercises, matching a structural assertion on the same control. The
  type's description now states what the evidence is bound to: the
  test's definition as attested, what the run reached (`mipiti-verify
  attest-tests --coverage`), and whether the test fails with the
  mechanism disabled (`mipiti-verify attest-dependence`). Omit
  `mechanism` only when the control has exactly one structural assertion.

### Removed

- **`list_workspaces`.** Every MCP credential is bound to one workspace when
  it is issued: an API key by its scope, an OAuth token by the workspace
  chosen on the consent screen. The workspace list is a control-plane view
  that only an interactive user session may read, so this tool could not
  succeed with any credential the server holds. To work in another
  workspace, connect with a credential issued for it.

### Changed

- Every release now carries the published wheel and sdist as assets of its
  (immutable) GitHub Release, with a provenance attestation over the same
  files that went to PyPI. A file taken from the Release can be checked with
  `gh attestation verify <file> --owner Mipiti` and its digest compared with
  the PyPI copy.

### Changed

- The server instructions say when `test_attested` is the right evidence and
  what it proves: a behavioral clause is shown to hold by a test that passed
  in the repository's own CI workflow at the commit under verification, beside
  a structural assertion for the mechanism, with `env` pinning a
  configuration-gated control on. Sufficiency still decides whether the clause
  is covered. The catalogue description carries the same one-line "proves".

### Changed

- **`test_passes` is replaced by `test_attested`.** Verification is a read-only
  operation over evidence your project already produced. `test_passes` was the
  one assertion type that did not fit that rule, since proving a test passed
  required verification to run it.

  `test_attested` takes a `test` param naming the test the attestation must
  contain, and reads a statement your CI signed about a run it performed
  itself. Add one step after your tests: `mipiti-verify attest-tests --junit
  <report>`. An optional `env` param pins the environment the run must have
  had (variable name to required value; `null` means unset), checked against
  the names your CI nominated when attesting.

  The platform refuses a submission whose type is not in this catalogue, so
  removing `test_passes` here retires it for new submissions; evidence of
  that type already recorded stays readable.

  Agents discover the new type through `get_assertion_types` as usual. The
  assertion type count is unchanged at 28.

### Fixed

- The list of assertion types `submit_assertions` accepts is now readable. It
  was carried entirely in that tool's description, which had grown past what
  clients present in full, so callers saw the prose introducing the list and
  none of the list itself.

  The description now names every type with its required and optional params, in
  a form that fits inside the limit, and is ordered so the type list comes before
  elaborating prose: a stricter client loses the prose, not the contract.

  A new `get_assertion_types` tool returns the full catalogue — descriptions,
  param descriptions and a worked example per type — as structured data rather
  than prose, optionally filtered to named types.



### Added

- `auto_resolved` finding status: a finding the platform closed because the
  condition that produced it is no longer reproduced.

  It is deliberately distinct from the closures a person makes. "The gap is
  gone" and "the gap does not matter" are opposite statements about residual
  risk, so they never share a status — `remediated` / `verified` mean someone
  fixed and confirmed it, `dismissed` means someone judged it not worth fixing,
  and `auto_resolved` means nobody decided anything and the condition simply
  stopped being found.

  `list_findings` can filter on it. `update_finding` cannot set it: it asserts
  a re-evaluation outcome that only the platform can observe, and offering it
  as a manual transition would invite forging that claim. A person recording
  that a gap does not matter uses `dismissed`, with a reason.


### Changed

- Tool docs state how mitigation credit is earned, so an agent can tell which
  controls carry an objective before choosing where to spend effort.

  Within a control objective a control is either a member of a required
  mitigation group or it is defense-in-depth. Groups are what mitigate: within
  a group AND, across groups OR. Defense-in-depth is tracked and reported, and
  does not contribute to mitigation. A control's control-objective ids
  therefore express attachment, and the role is read with
  `get_mitigation_groups`.

  `get_controls` states that contract and points at the group reader. The
  risk-reason routing states the group check as its first step: where an
  objective's required groups are empty, it is closed by establishing the
  group structure with `set_mitigation_groups`.

  `refine_control` states its acceptance criterion — a refinement is accepted
  when the control still states the protection each mapped objective relies
  on, and a rejection is a decision rather than a transient error. A control is
  a requirement that must be met to cover its objectives, so evidence that the
  system does not currently meet it means the control is unmet, never that the
  control should ask for less.

### Added

- `create_co_disposition` and `list_co_dispositions`: record and read the
  judgment that a control objective **does not apply to this system**. The
  sibling of a risk acceptance, and the difference is the claim — an acceptance
  says the exposure is real and is being carried; a disposition says the
  objective does not apply here at all.

  The objective is not removed. It stays in the control-objective matrix and in
  every coverage count, reported in its own class carrying the owner and
  justification, so a reviewer can see the judgment and challenge it. What a
  disposition changes is work: no controls are generated for the objective and
  no coverage gap is raised against it. Both kinds expire, and the objective
  returns to its underlying posture when the claim lapses.

  `list_co_dispositions` includes expired and revoked entries — a lapsed
  decision is part of the audit trail. Its `kind` filter normalises case and
  surrounding whitespace, and rejects a value that is a genuinely different
  word rather than passing it through: an unmatched filter would return an
  empty list, which reads as "nothing has been signed". `list_risk_acceptances`
  is unchanged and still returns risk acceptances only.

- `target` is now an optional param in the assertion schema on exactly two
  types: `pattern_matches` and `pattern_absent`. Its only value is
  `"feature_description"`: the assertion is verified against the model's
  feature description instead of a repository file, and it replaces `file`
  (the two are mutually exclusive). A type may accept a target only when
  both hold — its tier-1 predicate is a caller-supplied regex evaluated over
  arbitrary text, with no source-language structure, and its tier-2
  criterion and schema description are defined over the matched text itself
  rather than over the role the scanned artifact plays in the running
  system. The code-syntax types fail the first conjunct: their criterion is
  stated about code — a definition, a call, a decorator, an import — and
  their tier-2 template asks an implementation question, so a design
  specification is not a subject they are defined over. `no_plaintext_secret` fails
  the second — its schema text and tier-2 criterion bind its subject to a
  file — and loses no capability, since "the design states no credentials"
  is `pattern_absent` with a target. `assertion_types` exports
  `ASSERTION_TARGETS` (the valid target values) and `TARGET_CAPABLE_TYPES`
  (the types that accept one, derived from the specs) so the platform
  enforces the same shape the schema documents. Required params are
  unchanged.

- Functional-conformance tools, closing the coding-agent loop for behaviour verification (the functional analogue of the security control loop): `generate_functional_objectives` (derive capabilities + Given-When-Then objectives **and the concrete tests to implement** from the feature spec — the agent implements the specified tests rather than deciding what to test), `list_capabilities` / `get_capability`, `list_functional_objectives` / `get_functional_objective`, `get_functional_coverage` (per-objective + per-test state + the Capabilities × Conditions matrix), `check_functional_gaps` (applicable conditions with no objective + failing/untested objectives), `get_functional_scan_prompt` (per not-yet-verified test, its implementation brief + the objectives it proves), `add_functional_test` (manually add an extra test), and `submit_functional_tests` (evidence assertions verified by the same CI runner as security controls). The loop: generate objectives + tests → scan-prompt → implement each test → submit_functional_tests → CI verifies → get_functional_coverage.

- Seven RTL/hardware assertion types in the canonical assertion schema, extending machine-verifiable evidence to Verilog/SystemVerilog sources: `module_exists`, `module_instantiated`, `port_exists`, `parameter_defined`, `signal_exists`, `sva_assertion_present`, and `register_reset`. Mirrors the existing software taxonomy (structure / call-graph / interface / configuration / verification / semantic): `module_exists` and `signal_exists` are the structural existence checks, `module_instantiated` is the call-graph analogue, `port_exists` covers the module interface, `parameter_defined` covers configuration (with an optional RE2 value pattern), `sva_assertion_present` proves a named SystemVerilog assertion exists, and `register_reset` is the two-tier semantic type (tier 1 finds the reset-path assignment; tier 2 evaluates whether the register resets to a safe, known value). The `submit_assertions` docstring picks the new types up automatically via `format_for_docstring()`. Total assertion types: 28.

- `assertion_type_count` metric in `scripts/canonical-counts.sh` (+ `ASSERTION_TYPE_COUNT` in the doc-count gate), so README mentions of the type count are pinned to the schema instead of hand-maintained.

- `revalidate_threat_model_entities(model_id)` MCP tool wrapping `POST /api/models/{id}/revalidate-entities`. Re-runs quality validation over an existing model's assets and attackers — a fast first-pass check on every entity, with a deeper review only on the ones it flags (which confirms them, sharpens their wording, or flags them for review). Stale quality warnings are cleared first so previously-flagged entities are re-judged. Non-destructive: an entity that should be removed is left in place with a quality warning rather than deleted, so no control objective loses its asset/attacker anchor; the result is saved as a new model version (controls and COs carry forward). The validation-pass counterpart to `reevaluate_threat_model_factors`.

- `set_threat_model_parent(model_id, parent_id)` MCP tool wrapping `PATCH /api/models/{id}/parent`. Sets (or clears, with `parent_id=None`) a model's position on the recursive composition tree so child models inherit topology, control objectives, and other entities from their ancestors. Server rejects cycles and over-deep chains with HTTP 400; bumps the model version on success. Returns the updated threat model.

- Seven new MCP tools for the recursive-tree composition surface: `get_composition_overview`, `list_effective_entities`, `list_effective_control_objectives`, `get_effective_coverage`, `get_reach_verdicts`, `list_effective_attack_paths`, `list_reconciliation_candidates`. All read-only; each wraps the matching `/api/models/{id}/composition/*` route. Returns the backend's stable empty body (`flag_enabled: false`) when `TREE_COMPOSITION_ENABLED` is off so agents render the disabled state without a separate code path. Bumps total MCP tool count to 104.

### Changed

- **BREAKING — consolidated the tool surface from 162 to 129 tools** so tool selection stays reliable across MCP clients (several hard-cap the tools per request, which the old surface exceeded). No capability was removed — the sprawl was structural, and folds behind discriminator params: symmetric per-entity-type reads/removes/restores become `get_entity` / `remove_entity` / `restore_entity` with an `entity_type` (`add`/`edit` stay typed per entity; `get_capability` stays standalone); the model/system/tag scope-families become `get_risk_view` / `get_compliance_report` / `select_compliance_frameworks` / `export_report` behind a `scope`; tags and systems unify as "groups" behind a `kind`; mode-pairs fold behind a flag (`get_reachability_verdicts(composed=…)`, `recompute_verdicts(dry_run=…)`, `undo_composition_event(event_type=…)`, `preview_undo_composition(event_type=…)`, `list_reconciliation_candidates(disposition=…)`); singular getters fold into their plural (`get_controls(control_id=…)`, `get_control_objectives(co_id=…)`, `get_functional_objectives(functional_objective_id=…)`); `assign_to_components(target_type=…)` and `get_scan_prompt(kind=…)` fold their pairs; `assume_control` / `unassume_control` are removed in favour of `set_control_assumption_groups`; and nine scope-ambiguous tools are renamed (`get_system`→`get_group`, `delete_tag`→`delete_group`, `remove_model_from_tag`→`remove_model_from_group`, `list_model_tags`→`list_model_groups`, `link_dependency`→`link_system_dependency`, `submit_functional_tests`→`submit_functional_test_assertions`, `set_co_cal`→`set_control_objective_cal`, `revalidate_threat_model_entities`→`revalidate_entity_quality`, `auto_remediate`→`auto_remediate_compliance`). `restore_entity` now covers all five entity types. Because tool schemas are pinned per session, upgrading requires a teardown and re-add under a new server name.

- Corrected the server-version-changed recovery message. When the pinned tool schemas go stale mid-session, re-adding the MCP server under the **same** name reuses the pinned schemas, so the previous "remove, resume, exit again, re-add" dance did not reliably refresh them. The message now instructs a full teardown and re-add under a **new** server name (e.g. `Mipiti` → `Mipiti-1`), which forces the client to load the fresh schemas, and drops the unnecessary extra session start/exit.

- Clarified component repo-binding guidance across the `add_component` docstring, the components-lifecycle instructions, and the `model_coherence_report` `component_unbound` note. An empty `repo_url` covers two distinct cases, told apart by the component's **trust boundary**: an internal-zone component (your own code) should be bound to its repo, while an external-zone component (e.g. a third-party service, the customer's IdP, or other external infrastructure) should stay unbound — its `component_unbound` finding is a permanent external-dependency marker, not a TODO. Previously the docs framed every unbound component as "not bound yet," which could lead an agent to wrongly bind an external component to the repo.

- Documented the entity authoring contract in the asset/attacker tool docstrings (`add_asset` / `edit_asset` / `add_attacker` / `edit_attacker`) and the threat-modeling instructions: an asset names the *data or resource being protected* and its security property (not a mechanism or control), and an attacker `capability` names the *operations performable from its position* ("From [position], the attacker can [operations] …"), not just access. Entities that fall short carry a `quality_warning` and yield under-specified control objectives; the guidance is now surfaced up front rather than discoverable only after a warning.

- `get_verdict_divergence` now accepts `limit` (default 100, clamped to 1–500) and `offset` params, forwarded to the paginated backend endpoint. The tool previously always returned the first 100 rows per section with no way to reach the rest, so on a model with more than 100 divergences of a kind an agent could not review past the first page. Its docstring now points at each section's `pagination.filtered_total` and instructs raising `limit` / advancing `offset` until the whole section is seen. Rows remain confidence-sorted, so the highest-confidence calls still come first.

- `list_effective_entities`, `get_effective_coverage`, and `get_reach_verdicts` now accept `page` and `page_size` query params (defaults `page=1`, `page_size=100`) so agents don't blow their context budget on realistic models. Each also takes a kind-appropriate filter param: `kind` (single entity kind for entities), `origin` (`"own" | "cross" | "inherited"` for coverage), and `kind_filter` (`"reachable" | "unreachable" | "indeterminate"` for reach verdicts — named to disambiguate from each verdict's own `kind` field). Response shape gains `total`, `page`, and `page_size` alongside the existing data fields. Callers that omitted these params previously received every row in a single call; now they receive page 1 of 100 by default.

- `apply_certain_reconciliation_match(model_id, kind, own_qid, inherited_qid)` MCP tool wrapping `POST /api/models/{id}/composition/reconciliation/apply-match`. First write tool on the composition surface: soft-deletes the descendant's own duplicate entity once the operator has accepted a `certain`-tier candidate from `list_reconciliation_candidates`, so the inherited entity becomes the canonical surface for the effective-model resolver. Pre-flight validates `kind` against `{assets, attackers, components}` and rejects malformed qualified ids before HTTP; the server re-validates the candidate against current live state and refuses heuristic-tier matches. Returns the standard `_do_entity_crud` envelope (`{model, controls_carried, controls_orphaned, orphaned_control_ids}`). Bumps total MCP tool count to 105.

- Three new MCP tools for managing persisted reconciliation rejections: `reject_reconciliation_candidate(model_id, kind, own_qid, inherited_qid)`, `unreject_reconciliation_candidate(model_id, rejection_id)`, and `list_reconciliation_rejections(model_id)`. Wrap the matching `/api/models/{id}/composition/reconciliation/{reject,reject/{id},rejections}` routes. Reject persists the operator's "these are NOT duplicates" decision at org scope (idempotent on the natural key) so the candidate detector filters the pair out on subsequent reads; unreject removes by surrogate id; list returns the rejection set in `rejected_at` ascending order. Mutations do NOT bump model version (rejection is org state, not model state). Read tool returns the canonical empty body (`flag_enabled: false`, empty list) when `TREE_COMPOSITION_ENABLED` is off; write tools 503 in the same situation. Bumps total MCP tool count to 108.

- Two new write MCP tools on the composition surface: `lift_composition_entity(model_id, kind, local_id_a, local_id_b, descendant_a_id, descendant_b_id, lca_model_id, ...)` and `split_composition_entity(model_id, kind, ancestor_local_id, target_descendants)`. Wrap `POST /api/models/{id}/composition/{lift,split}`. Lift promotes a shared-anchor entity from two sibling descendants to their lowest common ancestor — soft-deletes each source's copy so the inherited entity becomes canonical for every descendant of the LCA, applies operator-confirmation knobs (`field_resolutions`, `attached_state_resolutions`, `acknowledged_third_party_subtrees`, `skip_overapplication_gate`) the server re-validates against current live state, and bumps version on all three affected models. Split is the inverse: pushes an ancestor-owned entity down to one or more target descendants, duplicates the attached state to every target, soft-deletes the ancestor's copy, and bumps version on the ancestor + every target. Pre-flight validates `kind` against `{assets, attackers, components}` and required string/list fields before HTTP. Both return the structured event payload the audit pack later surfaces under `lift_history` / `split_history`. Bumps total MCP tool count to 110.

- Four new MCP tools to undo prior lift / split events with the operator-confirmation flow: `preview_undo_lift_composition(model_id, lift_id)`, `undo_lift_composition_event(model_id, lift_id)`, `preview_undo_split_composition(model_id, split_id)`, and `undo_split_composition_event(model_id, split_id)`. Wrap `GET` / `POST /api/models/{id}/composition/{lift,split}/{id}/undo[/preview]`. Preview tools are read-only and return `{plan, refusal}` — exactly one is non-null. Apply tools re-run the divergence detector immediately before applying and refuse with 409 + the structured refusal block (`detail.refusal.reasons`) when state has materially evolved since the forward event (assertions submitted on the affected entity, downstream COs added that reference it, the entity edited, etc.). On success, persist the inverse state operations across all affected models and emit a structured `lift_undone` / `split_undone` activity event citing `original_event_id` so the audit pack chains undo to its forward. Pre-flight validates `model_id` and the event id are non-empty before HTTP. `lift_id` / `split_id` accept either the surrogate activity-event id or the structured event-payload id. Bumps total MCP tool count to 114.

### Fixed

- Reconciled the `repo` argument description in the `submit_assertions` tool
  documentation with the requirement stated elsewhere in the same description.
  `repo` was documented as optional and only relevant to multi-repo setups,
  while every assertion in a batch must carry an explicit `"<owner>/<repo>"`
  slug — the CI repository whose verification run should check it — or the
  `"no_repo"` sentinel, which opts the assertion out of every run. A submission
  with an empty or missing `repo` is rejected, so the old wording invited a call
  that could not succeed.

- Restored `server_version` interpolation in the MCP instructions. The instructions carried a literal `{_SERVER_VERSION}` token instead of the running server version, so every client was told to send the placeholder string; the version-check middleware then rejected all tool calls, and no fresh session could recover (the value clients need is only advertised through these instructions). The version is now spliced into the instruction text again. Added a regression test asserting the real version is present and the placeholder is absent across tiers.

- Requests now carry an `X-Mipiti-Source-System: mcp` header, so models created through this client are attributed to the MCP surface (`source_system="mcp"`) instead of defaulting to `web`. Set on the client's default headers via `setdefault`, so it rides alongside the API-key / auth headers on every request (including the generate/create stream) and an explicit caller-supplied value is preserved.

- `list_assertions` no longer fails against servers that return the origin-grouped assertion listing (`{"own": [...], "inherited": [...]}`, where inherited assertions are contributed through model composition). The client previously assumed a bare JSON array and iterated the grouping's keys, so the tool crashed with a validation error (`input_value='own'`). Both shapes are now accepted and flattened into the tool's flat-list contract; each returned assertion carries an additive `origin` field (`"own"` | `"inherited"`, with bare-list responses tagged `"own"`), and an unrecognized response shape raises a clear error instead of a per-item validation trace.

- `server_version` validator no longer bypassable via empty string. The previous shape (`if client_version and client_version != _SERVER_VERSION:`) short-circuited when an agent omitted the field, defeating the pin's safety guarantee (tool catalog + parameter schemas can change between submodule pointer bumps; the server must refuse stale calls). Empty string now rejects alongside any mismatch. Five new tests pin the staleness-rejection path so a future short-circuit reopens-the-bypass change breaks CI loudly.

- Staleness-rejection message now describes the empirically-verified recovery sequence in Claude Code (exit + `claude mcp remove` + resume + exit + `claude mcp add` + reauth + resume). The earlier wording ("Reconnect your MCP client (e.g., run /mcp in Claude Code and reconnect)") was misleading: a `/mcp` reconnect / reauth / disable+re-enable does not refresh tool descriptions in the live session — only a full server-config teardown does.

### Security

- Floored four transitively-pulled dependencies to their first fixed release via `[tool.uv] constraint-dependencies`, clearing the current `pip-audit` findings: `starlette>=1.3.1` (PYSEC-2026-248 / PYSEC-2026-249), `cryptography>=48.0.1` (GHSA-537c-gmf6-5ccf), `pydantic-settings>=2.14.2` (GHSA-4xgf-cpjx-pc3j), and `python-multipart>=0.0.31` (CVE-2026-53540). All four lockfiles recompiled; `pip-audit` now reports no known vulnerabilities.

- The PyPI publish workflow now builds, publishes and creates the GitHub Release in three jobs with disjoint permissions (the build never holds a publishing credential, the publish step never runs project code), and verifies before building that the tag names a genuine release: the tag's version equals `pyproject.toml`'s, the tagged commit is on `main` and changes only that version line. A manual run must name the version it publishes and that version must already be tagged, so no run can publish an untagged tree. CI workflows run read-only with credentials dropped after checkout, action pins are Dependabot-managed.

## [0.41.0] - 2026-05-14

### Added

- Two new MCP tools: `preview_finding_remediation(finding_id)` and `apply_finding_remediation(finding_id, justification)` for operating on findings whose kind supports automatic remediation. Returns a structured diff (preview) and commits with audit-trail justification (apply). Bumps total MCP tool count to 97.
- "Remediating findings (structural drift)" section in `_INSTRUCTIONS_BASE` establishing the preview-then-apply norm: agents must surface the diff to the operator before committing remediation, and collect a one-line rationale.

### Changed

- "When you hit an implementation constraint mid-coding" section added to `_INSTRUCTIONS_BASE`. Describes the 3-step structural pattern (`import_controls` + `assign_control_to_components` -> `set_mitigation_groups` -> `add_assumption`) for recording weaker-but-feasible alternative mitigations without silently weakening existing controls.

## [Pre-0.41.0]

For releases prior to v0.41.0, see [git tags](https://github.com/Mipiti/mipiti-mcp/tags) and [GitHub Releases](https://github.com/Mipiti/mipiti-mcp/releases). Structured CHANGELOG begins from v0.41.0.
