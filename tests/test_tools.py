"""Unit tests for MCP tool implementations."""

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastmcp.exceptions import ToolError

from mipiti_mcp import server
from mipiti_mcp.types import (
    ChatResponse,
    Control,
    ControlsResponse,
    FindingsRisksReport,
    GenerateResult,
    ModelRiskView,
    ModelSummary,
    RenameResult,
    ThreatModel,
)
from mipiti_mcp.server import (
    add_asset,
    add_attacker,
    edit_evidence,
    add_model_to_group,
    assess_model,
    auto_remediate_compliance,
    auto_map_controls,
    check_control_gaps,
    create_group,
    delete_assertion,
    delete_control,
    delete_threat_model,
    get_control_assumption_groups,
    set_control_assumption_groups,
    set_mitigation_groups,
    edit_asset,
    edit_attacker,
    export_report,
    generate_threat_model,
    import_threat_model_archive,
    get_compliance_report,
    get_control_generation_status,
    resume_control_generation,
    pause_control_generation,
    strengthen_controls,
    judge_objectives,
    get_control_objectives,
    get_controls,
    get_entity,
    get_findings_risks,
    get_group,
    get_group_dependencies,
    get_review_queue,
    get_risk_view,
    get_scan_prompt,
    get_threat_model,
    get_verification_report,
    import_controls,
    list_assertions,
    list_compliance_frameworks,
    list_findings,
    list_groups,
    list_model_groups,
    list_risk_acceptances,
    list_threat_models,
    map_control_to_requirement,
    query_threat_model,
    refine_threat_model,
    regenerate_controls,
    start_control_build,
    discard_control_build,
    list_control_revisions,
    undo_model_change,
    judge_imported_controls,
    remove_entity,
    remove_model_from_group,
    update_threat_model,
    attach_foundation,
    manage_reliance,
    declare_foundation,
    delete_group,
    list_reliance,
    select_compliance_frameworks,
    submit_assertions,
    submit_findings,
    refine_control,
    remap_control,
    apply_control_changeset,
    get_verdict_divergence,
    resolve_verdict_divergences,
    reevaluate_threat_model_factors,
    revalidate_entity_quality,
    restore_entity,
    update_control_status,
    update_finding,
    model_coherence_report,
    get_reachability_verdicts,
    get_composition,
    list_reconciliation_candidates,
    decide_reconciliation_candidate,
    lift_composition_entity,
    split_composition_entity,
    undo_composition_event,
    add_trust_boundary,
    edit_trust_boundary,
    get_cwe_catalog,
    get_model_cwe_tags,
    classify_model_cwe,
    get_control_work_order,
    reconcile_model,
    create_proposal,
    list_proposals,
    decide_proposal,
    get_design_leverage,
    list_decisions,
)

from .conftest import SAMPLE_CONTROLS, SAMPLE_MODELS_LIST, SAMPLE_THREAT_MODEL


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------



def _mock_client(**overrides: AsyncMock) -> AsyncMock:
    """Create a mocked MipitiClient with sensible defaults."""
    client = AsyncMock()
    client.api_url = "https://api.mipiti.io"

    _tm = ThreatModel.model_validate(SAMPLE_THREAT_MODEL)
    _controls = [Control.model_validate(c) for c in SAMPLE_CONTROLS["controls"]]

    defaults = {
        "generate_threat_model": GenerateResult(threat_model=_tm, model_id="tm-001", version=1),
        "refine_threat_model": GenerateResult(threat_model=_tm, model_id="tm-001", version=2),
        "query_threat_model": ChatResponse(content="The model covers SQL injection."),
        "list_models": [ModelSummary.model_validate(m) for m in SAMPLE_MODELS_LIST],
        "get_model": _tm,
        "rename_model": RenameResult(id="tm-001", title="New"),
        "set_parent": _tm,
        "delete_model": None,
        "start_export_model": "job_export_csv",
        "start_export_model_full": "job_export_full",
        "fetch_operation_result": b"AssetID,Name\nA1,Tokens\n",
        "get_controls": ControlsResponse(controls=_controls),
        "get_control_generation_status": {
            "model_id": "tm-001", "status": "queued", "mode": "fresh",
            "ready_cos": 0, "target_cos": 2, "elapsed_seconds": 3},
        "resume_control_generation": {"resumed": True, "status": "queued"},
        "pause_control_generation": {"paused": True, "status": "pausing"},
        "strengthen_controls": {
            "started": False, "confirmed": False, "model_id": "tm-001",
            "diagnosis": {"covered": 3, "uncovered": 2, "undecided": 1,
                          "not_judged": 0, "awaiting_assumption": 1,
                          "dispositioned": 0},
            "scope": ["CO2", "CO5", "CO7"],
            "estimate": {"credits": 15.0, "per_objective": 5.0,
                         "basis": "bootstrap", "objectives": 3},
            "model_version": 4, "set_revision": 7},
        "judge_objectives": {
            "confirmed": False, "queued": 0, "model_id": "tm-001",
            "model_version": 4,
            "diagnosis": {"covered": 3, "uncovered": 0, "undecided": 0,
                          "judging": 1, "not_judged": 2,
                          "awaiting_assumption": 0, "dispositioned": 0},
            "scope": ["CO2", "CO5"], "ungrouped": ["CO9"],
            "estimate": {"credits": 6.0, "objectives": 2,
                         "computed_at": "2026-09-29T00:00:00+00:00",
                         "rate_version": "v1"},
            "message": "Estimate only; nothing queued."},
        "regenerate_controls": {
            "model_id": "tm-001", "model_version": 4, "status": "proposed",
            "proposal": {"mode": "fresh", "objective_ids": ["CO1", "CO2"],
                     "objective_count": 2, "estimated_credits": 12.0,
                     "model_version": 4, "set_revision": 7,
                     "proposed_by": "u-1", "proposed_at": "2026-10-02T00:00:00+00:00",
                     "reason": "regeneration requested", "options": {}},
            "message": "A regeneration is proposed."},
        "start_control_build": {
            "model_id": "tm-001", "started": False,
            "proposal": {"mode": "fresh", "objective_ids": ["CO1", "CO2"],
                     "objective_count": 2, "estimated_credits": 12.0,
                     "model_version": 4, "set_revision": 7,
                     "proposed_by": "u-1", "proposed_at": "2026-10-02T00:00:00+00:00",
                     "reason": "regeneration requested", "options": {}},
            "message": "Review the model, then start it."},
        "discard_control_build": {
            "discarded": True, "model_id": "tm-001", "status": "discarded",
            "proposal": {"mode": "fresh", "objective_ids": ["CO1", "CO2"],
                     "objective_count": 2, "estimated_credits": 12.0,
                     "model_version": 4, "set_revision": 7,
                     "proposed_by": "u-1", "proposed_at": "2026-10-02T00:00:00+00:00",
                     "reason": "regeneration requested", "options": {}}},
        "list_control_revisions": {
            "model_id": "tm-001", "model_version": 4, "latest_version": 4,
            "discarded": False, "undo_target": 7,
            "revisions": [{"revision": 7, "job_id": "", "started_by": "u-1",
                           "started_at": "2026-10-02T00:00:00+00:00",
                           "controls": ["CTRL-01"], "undo_of": None,
                           "undone_by": "", "undone_at": ""}]},
        "undo_control_change": {
            "applied": True, "model_id": "tm-001", "model_version": 4,
            "undone": 7, "revision": 8, "controls": ["CTRL-01"]},
        "revert_model_version": {
            "applied": True, "model_id": "tm-001", "model_version": 5,
            "copied_from": 3, "discarded": 4},
        "judge_imported_controls": {
            "confirmed": False, "queued": 0, "model_id": "tm-001",
            "awaiting_judgement": ["CTRL-09"], "co_ids": ["CO2"],
            "scope": ["CO2"], "ungrouped": [],
            "estimate": {"credits": 3.0, "objectives": 1}},
        "update_control_status": Control.model_validate({
            "id": "CTRL-01", "control_objective_ids": ["CO1"],
            "description": "Implement token rotation with short-lived access tokens",
            "status": "implemented", "implementation_notes": "",
            "evidence": [], "framework_refs": [],
            "is_verified": False, "verification_status": "pending",
            "orphaned": False}),
        "add_evidence": {"control_id": "CTRL-01", "evidence_count": 2},
        "remove_evidence": {"control_id": "CTRL-01", "evidence_count": 0},
        "import_controls": {"imported": 3},
        "delete_control": {"deleted": True},
        "check_control_gaps": {"job_id": "job_gaps"},
        "get_scan_prompt": {"prompt": "Scan for..."},
        "get_control_objectives": {"model_id": "tm-001", "total": 1},
        # Realistic API envelope shape: the backend returns a dict
        # with `model` + carry-forward metadata, not a raw entity.
        "add_asset": {"model": {"id": "tm-001", "assets": [{"id": "A3"}]},
                      "controls_carried": 0, "controls_orphaned": 0},
        "edit_asset": {"model": {"id": "tm-001", "assets": [{"id": "A1"}]},
                       "controls_carried": 0, "controls_orphaned": 0},
        "remove_asset": {"model": {"id": "tm-001", "assets": []},
                         "controls_carried": 0, "controls_orphaned": 0},
        "add_attacker": {"model": {"id": "tm-001", "attackers": [{"id": "T2"}]},
                         "controls_carried": 0, "controls_orphaned": 0},
        "edit_attacker": {"model": {"id": "tm-001", "attackers": [{"id": "T1"}]},
                          "controls_carried": 0, "controls_orphaned": 0},
        "remove_attacker": {"model": {"id": "tm-001", "attackers": []},
                            "controls_carried": 0, "controls_orphaned": 0},
        "revalidate_entities": {"accepted": True, "queued": 3,
                                "model": {"id": "tm-001"}},
        "reevaluate_factors": {
            "model_id": "tm-001",
            "assets_reevaluated": 2,
            "attackers_reevaluated": 1,
            "deltas": {
                "assets": [
                    {
                        "id": "A1",
                        "before": {
                            "confidentiality_subscore": "Medium",
                            "integrity_subscore": "Medium",
                            "availability_subscore": "Low",
                            "usage_subscore": "Low",
                            "blast_radius": "Single",
                            "recoverability": "Hours",
                            "regulatory_scope": "None",
                            "impact": "Medium",
                            "impact_rationale": "old",
                        },
                        "after": {
                            "confidentiality_subscore": "High",
                            "integrity_subscore": "Medium",
                            "availability_subscore": "Low",
                            "usage_subscore": "Low",
                            "blast_radius": "Single",
                            "recoverability": "Hours",
                            "regulatory_scope": "None",
                            "impact": "High",
                            "impact_rationale": "new",
                        },
                    },
                ],
                "attackers": [
                    {
                        "id": "T1",
                        "before": {
                            "attack_vector": "Network",
                            "privileges_required": "None",
                            "attack_complexity": "Low",
                            "user_interaction": "None",
                            "capability_prevalence": "Commodity",
                            "likelihood": "High",
                            "likelihood_rationale": "old",
                        },
                        "after": {
                            "attack_vector": "Network",
                            "privileges_required": "None",
                            "attack_complexity": "High",
                            "user_interaction": "None",
                            "capability_prevalence": "Niche",
                            "likelihood": "Medium",
                            "likelihood_rationale": "new",
                        },
                    },
                ],
            },
        },
        "assess_model": {"mitigated": 1, "at_risk": 0},
        "get_review_queue": {"items": []},
        "list_compliance_frameworks": {"frameworks": [{"id": "owasp-asvs"}]},
        "select_compliance_frameworks": {"selected": 1},
        "get_compliance_report": {"coverage": 0.8},
        "map_control_to_requirement": {"mapped": True},
        "auto_map_controls": {"job_id": "job_automap"},
        "auto_remediate": {"job_id": "job_auto_rem"},
        "get_operation": {"status": "completed", "result": {}},
        "submit_assertions": {"count": 2},
        "list_assertions": {"assertions": []},
        "delete_assertion": None,
        "get_verification_report": {"tier1_pass": 3},
        "submit_findings": {"count": 1},
        "list_findings": {"findings": []},
        "update_finding": {"id": "f1", "status": "acknowledged"},
        # Findings / risk aggregate defaults — clients return Pydantic
        # response models; the tool wrapper passes through unchanged via
        # _dump. The defaults below mirror the production response shape.
        "get_findings_risks": FindingsRisksReport(
            workspace_id="ws-1",
            evaluated_at="2026-05-13T00:00:00Z",
            models=[{"id": "tm-001", "title": "Login Service"}],
            findings=[{
                "id": "F-1", "model_id": "tm-001", "model_title": "Login Service",
                "control_id": "CTRL-01", "severity": "high",
                "status": "discovered", "title": "Missing rate limit",
                "created_at": "2026-05-01T00:00:00Z", "risk_tier": "high",
            }],
            risk_acceptances=[{
                "id": "RA-1", "model_id": "tm-001", "model_title": "Login Service",
                "control_objective_id": "CO1", "owner": "Platform Team",
                "justification": "Mitigated by upstream WAF.",
                "status": "active",
                "accepted_at": "2026-03-01T00:00:00Z",
                "review_by": "2026-09-01T00:00:00Z", "risk_tier": "medium",
            }],
            at_risk_cos=[{
                "model_id": "tm-002", "model_title": "Payments Service",
                "co_id": "CO9", "statement": "Protect data at rest",
                "asset_name": "Card Token Store",
                "attacker_capability": "Insider with DB access",
                "impact": "H", "likelihood": "M", "risk_tier": "high",
                "total_controls": 4, "implemented_controls": 2,
                "verified_controls": 1,
                "missing_controls": ["CTRL-09", "CTRL-10"],
                "risk_reason": "missing_controls",
            }],
            summary={
                "open_findings": 1, "total_findings": 1,
                "active_risk_acceptances": 1, "total_risk_acceptances": 1,
                "at_risk_cos": 1,
            },
        ),
        "get_model_risk_view": ModelRiskView(
            model_id="tm-001", model_title="Login Service", total=1,
            rows=[{
                "co_id": "CO1", "co_statement": "Protect session tokens",
                "asset_id": "A1", "asset_name": "Session Token",
                "attacker_id": "T1", "attacker_capability": "Network adversary",
                "impact": "H", "likelihood": "M", "risk_tier": "high",
                "total_controls": 3, "implemented_controls": 2,
                "verified_controls": 1, "open_findings": 1,
                "coverage_ratio": 0.66,
            }],
        ),
        "list_risk_acceptances": [
            {
                "id": "RA-1", "model_id": "tm-001",
                "control_objective_id": "CO1",
                "owner": "Platform Team",
                "justification": "Mitigated by upstream WAF.",
                "status": "active",
                "accepted_at": "2026-03-01T00:00:00Z",
                "review_by": "2026-09-01T00:00:00Z",
            },
        ],
        "refine_control": {"accepted": True, "reason": "Coverage maintained.", "control": {"id": "CTRL-01"}},
        "remap_control": {
            "control": {"id": "CTRL-01", "control_objective_ids": ["CO1", "CO3"]},
            "model_id": "tm-001", "model_version": 2,
            "change_reason": "Restore mappings after v1->v2 renumber",
        },
        "restore_asset": {"id": "A1", "deleted": False},
        "restore_attacker": {"id": "T1", "deleted": False},
        "get_control_assumption_groups": {
            "control_id": "CTRL-01",
            "control_description": "Test control",
            "groups": {"1": [{"id": "AS1", "description": "AWS KMS", "active": True, "missing": False}]},
            "unmapped": [],
        },
        "set_control_assumption_groups": {
            "control_id": "CTRL-01",
            "assumption_groups": {"1": ["AS1"]},
            "justification": "AWS KMS handles this control.",
        },
        "model_coherence_report": {
            "model_id": "tm-001", "model_version": 1,
            "components_count": 1,
            "findings": [{"type": "co_asset_unbounded", "severity": "medium",
                          "co_id": "CO3", "asset_id": "A1", "attacker_id": "T1",
                          "reason": "asset_unbounded", "message": "...", "narration": "..."}],
            "summary": {"total": 1, "by_type": {}, "by_severity": {}},
        },
        "model_reachability_verdicts": {
            "model_id": "tm-001", "model_version": 1,
            "verdicts": [{"co_id": "CO3", "kind": "indeterminate",
                          "reason": "asset_unbounded", "narration": "...",
                          "boundary_id": "", "assumption_id": ""}],
        },
        # Composition (recursive-tree effective model) defaults. Flag-on
        # shapes mirror the live backend payloads (see
        # backend/app/routes/composition.py + composition_index.empty_index).
        "composition_index": {
            "model_id": "tm-001", "model_version": 1, "flag_enabled": True,
            "tree": {"parent_id": None, "ancestor_chain": [],
                     "depth": 0, "child_ids": []},
            "counts": {
                "entities": {
                    "trust_boundaries": {"own": 1, "inherited": 0},
                    "components": {"own": 0, "inherited": 0},
                    "assets": {"own": 2, "inherited": 0},
                    "attackers": {"own": 1, "inherited": 0},
                },
                "control_objectives": {
                    "total": 1, "live": 1, "covered": 1, "uncovered": 0,
                    "indeterminate": 0,
                    "by_origin": {"own": 1, "cross": 0, "inherited": 0},
                },
                "reconciliation_candidates": {"certain": 0, "heuristic": 0},
            },
            "warnings": [],
        },
        "composition_entities": {
            "model_id": "tm-001", "flag_enabled": True,
            "kinds": {
                "trust_boundaries": [],
                "components": [],
                "assets": [
                    {"kind": "asset",
                     "qualified_id": "tm-001::A1",
                     "owner_model_id": "tm-001",
                     "owner_title": "Login",
                     "origin": "own",
                     "entity": {"id": "A1", "name": "Tokens"}},
                ],
                "attackers": [],
            },
        },
        "composition_control_objectives": {
            "model_id": "tm-001", "flag_enabled": True,
            "control_objectives": [
                {"co_qid": "tm-001::CO1",
                 "asset_qid": "tm-001::A1",
                 "attacker_qid": "tm-001::T1",
                 "security_properties": ["C"],
                 "origin": "own"},
            ],
        },
        "composition_coverage": {
            "model_id": "tm-001", "flag_enabled": True,
            "coverage": [
                {"co_qid": "tm-001::CO1",
                 "is_covered": True,
                 "own_credit": 1.0,
                 "inherited_credit": 0.0,
                 "contributing_controls": [
                     {"control_id": "CTRL-01",
                      "owner_model_id": "tm-001",
                      "origin": "own",
                      "is_verified": False,
                      "mitigation_group": 1},
                 ]},
            ],
        },
        "composition_reachability": {
            "model_id": "tm-001", "flag_enabled": True,
            "verdicts": [
                {"co_qid": "tm-001::CO1",
                 "asset_qid": "tm-001::A1",
                 "attacker_qid": "tm-001::T1",
                 "kind": "indeterminate",
                 "reason": "asset_unbounded"},
            ],
        },
        "composition_attack_paths": {
            "model_id": "tm-001", "flag_enabled": True,
            "effective_paths": [],
            "lattice_positions": 0,
            "authored_paths": 0,
            "suggestions": {"missing_path": [], "dangling_path": []},
        },
        "composition_reconciliation": {
            "model_id": "tm-001", "flag_enabled": True,
            "total": 0,
            "tiers": {"certain": 0, "heuristic": 0},
            "page": 1, "page_size": 50,
            "candidates": [],
        },
        "apply_certain_reconciliation_match": {
            "model": {"id": "tm-001", "assets": []},
            "controls_carried": 0,
            "controls_orphaned": 0,
            "orphaned_control_ids": [],
        },
        "reject_reconciliation_candidate": {
            "id": "rej-001",
            "model_id": "tm-001",
            "kind": "assets",
            "own_qid": "child:A1",
            "inherited_qid": "parent:A1",
            "rejected_by": "user-1",
            "rejected_at": "2026-05-27T00:00:00+00:00",
        },
        "unreject_reconciliation_candidate": {"ok": True},
        "list_reconciliation_rejections": {
            "model_id": "tm-001", "flag_enabled": True, "rejections": [],
        },
        "lift_composition_entity": {
            "lift_id": "lift-001",
            "lca_model": {"id": "tm-lca", "assets": [{"id": "A1"}]},
            "descendant_a_model": {"id": "tm-da", "assets": []},
            "descendant_b_model": {"id": "tm-db", "assets": []},
            "applied_migrations": [],
            "lift_event": {
                "lift_id": "lift-001",
                "kind": "assets",
                "source_model_ids": ["tm-da", "tm-db"],
                "source_entity_ids": ["A1", "A1"],
                "lca_model_id": "tm-lca",
                "new_entity_id": "A1",
            },
        },
        "split_composition_entity": {
            "split_id": "split-001",
            "ancestor_model": {"id": "tm-anc", "assets": []},
            "descendant_models": [
                {"id": "tm-d1", "assets": [{"id": "A1"}]},
                {"id": "tm-d2", "assets": [{"id": "A1"}]},
            ],
            "applied_duplications": [],
            "split_event": {
                "split_id": "split-001",
                "kind": "assets",
                "ancestor_model_id": "tm-anc",
                "source_entity_id": "A1",
                "target_descendants": ["tm-d1", "tm-d2"],
                "new_entity_ids": {"tm-d1": "A1", "tm-d2": "A1"},
            },
        },
        "preview_lift_undo": {
            "plan": {
                "kind": "lift",
                "original_event_id": "lift-001",
                "state_ops": [],
            },
            "refusal": None,
        },
        "undo_lift": {
            "undone_event_id": "undo-001",
            "original_event_id": "lift-001",
            "applied_state_ops": [],
            "models": {
                "lca_model": {"id": "tm-lca", "assets": []},
                "source_descendant_models": [
                    {"id": "tm-da", "assets": [{"id": "A1"}]},
                    {"id": "tm-db", "assets": [{"id": "A1"}]},
                ],
            },
        },
        "preview_split_undo": {
            "plan": {
                "kind": "split",
                "original_event_id": "split-001",
                "state_ops": [],
            },
            "refusal": None,
        },
        "undo_split": {
            "undone_event_id": "undo-002",
            "original_event_id": "split-001",
            "applied_state_ops": [],
            "models": {
                "ancestor_model": {"id": "tm-anc", "assets": [{"id": "A1"}]},
                "descendant_models": [
                    {"id": "tm-d1", "assets": []},
                    {"id": "tm-d2", "assets": []},
                ],
            },
        },
        "get_control_objective": {
            "model_id": "tm-001", "model_version": 1,
            "control_objective": {"id": "CO3", "asset_id": "A1", "attacker_id": "T1",
                                  "security_properties": ["C"], "statement": "...",
                                  "risk_tier": "medium", "boundary_reachable": False,
                                  "boundary_unreachable_reason": "", "removed": False,
                                  "removed_at": "", "removed_in_version": 0,
                                  "controls": []},
            "reachability_verdict": {"kind": "indeterminate", "reason": "asset_unbounded",
                                     "narration": "...", "boundary_id": "",
                                     "assumption_id": ""},
        },
        "get_asset": {"model_id": "tm-001", "model_version": 1,
                       "asset": {"id": "A1", "name": "Tokens"}},
        "get_attacker": {"model_id": "tm-001", "model_version": 1,
                          "attacker": {"id": "T1", "capability": "Network"}},
        "get_component": {"model_id": "tm-001", "model_version": 1,
                           "component": {"id": "C1", "name": "api", "repo_url": ""}},
        "get_trust_boundary": {"model_id": "tm-001", "model_version": 1,
                                "trust_boundary": {"id": "TB1", "passes": ["Network"]}},
        "get_assumption": {"model_id": "tm-001", "model_version": 1,
                            "assumption": {"id": "AS1", "description": "x",
                                           "deleted": False, "exclusion": None}},
        "get_control": {"model_id": "tm-001", "model_version": 1,
                         "control": {"id": "CTRL-01", "description": "test"}},
        # Reliance / delegation (Foundation primitive)
        "declare_foundation": {"model_id": "tm-001"},
        "list_reliance": {"model_id": "tm-001", "as_consumer": [], "as_provider": []},
        "create_reliance": {"id": "rel_1", "status": "draft"},
        "confirm_reliance": {"id": "rel_1", "status": "active"},
        "delete_reliance": None,
        "propose_attach_foundation": {"proposals": []},
        "attach_foundation": {"created": [], "failed": []},
        # Tags (Affiliation primitive)
        "list_tags": {"tags": []},
        "get_tag": {"id": "tag1", "name": "Scope", "model_ids": ["tm-001"]},
        "get_tag_dependencies": {"tag_id": "tag1", "tag_name": "Scope",
                                 "models": [], "edges": [], "total": 0},
        "create_tag": {"id": "tag1", "name": "Scope"},
        "delete_tag": None,
        "add_model_to_tag": {"id": "tag1", "model_ids": ["tm-001"]},
        "remove_model_from_tag": None,
        "list_model_tags": {"model_id": "tm-001", "tags": []},
        "get_tag_risk_view": {"tag_id": "tag1", "rows": [], "total": 0},
        "select_tag_compliance_frameworks": {"selected": ["soc2"], "propagated_to_models": 1},
        "get_tag_compliance_report": {"framework_id": "soc2", "requirements": []},
        "export_tag": "<html>report</html>",
        # CWE reference classification (optional)
        "get_cwe_catalog": {"enabled": False, "current_version": None, "entry_count": 0, "versions": []},
        "get_model_cwe_tags": {"model_id": "tm-001", "control_objectives": []},
        "classify_model_cwe": {
            "status": "ok", "catalog_version": "4.20", "cos": 0,
            "classified": 0, "tags_written": 0, "skipped": 0,
        },
        "get_control_work_order": {
            "model_id": "tm-001", "model_version": 3,
            "control": {"id": "CTRL-01", "description": "Rate-limit login", "status": "not_implemented",
                        "verification_status": "unverified", "orphaned": False,
                        "component_ids": ["C1"], "implementation_notes": "",
                        "open_assumptions": [], "verification_oracle": "", "assertion_count": 0},
            "objectives": [{"co_id": "CO1", "statement": "x", "risk_tier": "high",
                            "asset_id": "A1", "attacker_id": "T1",
                            "mitigation_group": 1, "defense_in_depth": False}],
            "max_tier": "high", "scan_brief": "Look for a limiter on the login route.",
            "assertion_contract": {"types": [{"name": "function_exists", "description": "d",
                                              "required_params": ["file", "name"], "behavioral": False}],
                                   "evidence_rule": "r", "submit_with": "submit_assertions",
                                   "verified_when": "w"},
            "acceptance_criteria": ["a"], "steps": ["s"], "reconcile_rules": {},
            "delegation": {"agent": "ci-agent", "permitted_rules": [], "note": ""},
            "open_proposals": [], "provenance": {"kind": "code"},
        },
        "reconcile_model": {
            "model_id": "tm-001", "model_version": 3,
            "provenance": {"kind": "code", "authoritative": "code", "code_derived": True},
            "changed": {"components_changed": [], "in_none": 0,
                        "refresh_recommended": False},
            "refine_suggested": [], "proposals": [], "findings": [], "ignored": [],
        },
        "create_proposal": {"proposal": {"id": "P-1", "kind": "add_component", "status": "proposed"},
                            "created": True},
        "list_proposals": {"model_id": "tm-001", "model_version": 3, "items": [], "count": 0},
        "decide_proposal": {"proposal": {"id": "P-1", "status": "accepted"}, "effect": "applied"},
        "get_design_leverage": {
            "model_id": "tm-001", "model_version": 3, "at_risk_total": 4, "objectives_total": 10,
            "ranked": [{"kind": "attacker", "id": "T1", "name": "Anonymous internet",
                        "objectives_removed": 3,
                        "removes": {"critical": 1, "high": 2, "medium": 0, "low": 0},
                        "removes_at_risk": 2, "removes_at_risk_by_tier": {"critical": 1, "high": 1},
                        "controls_retired": ["CTRL-01"], "design_move": None}],
            "next": "",
        },
        "set_model_provenance": {"id": "tm-001", "version": 4,
                                 "description_provenance": {"kind": "code", "commit_sha": "abc"}},
        "list_decisions": {
            "model_id": "tm-001", "model_version": 3,
            "items": [{"id": "D-1", "decision": "proposal_rejected", "subject_kind": "proposal",
                       "subject_id": "P-1", "outcome": "decided", "principal_user_id": "u1",
                       "agent": None, "policy_version": 2, "within_policy": True,
                       "rationale": "out of scope", "created_at": "2026-09-01T00:00:00Z"}],
            "count": 1, "total": 1,
        },
    }

    for name, default_val in defaults.items():
        mock_fn = overrides.get(name, AsyncMock(return_value=default_val))
        setattr(client, name, mock_fn)

    return client


def _mock_ctx() -> AsyncMock:
    ctx = AsyncMock()
    ctx.report_progress = AsyncMock()
    ctx.info = AsyncMock()
    return ctx


def _patch_client(mock=None):
    if mock is None:
        mock = _mock_client()
    return patch("mipiti_mcp.server._get_client", return_value=mock)


# ------------------------------------------------------------------
# Threat Model Generation & Management
# ------------------------------------------------------------------


class TestGenerateThreatModel:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await generate_threat_model(server_version="0", feature_description="User login",
                                                 ctx=ctx, confirm_estimate=True)
        assert result["model_id"] == "tm-001"
        assert result["asset_count"] == 2
        mock.generate_threat_model.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_surfaces_governor_when_present(self) -> None:
        """The backend attaches a ``governor`` object to the result when the
        workspace bounds background spend; it rides through ``extra="allow"``
        and the tool surfaces it so the agent can relay a budget flip."""
        from mipiti_mcp.types import GenerateResult, ThreatModel
        _tm = ThreatModel.model_validate(SAMPLE_THREAT_MODEL)
        gov = {"status": "warning", "exhausted": False,
               "resets_at": "2026-07-18T00:00:00+00:00"}
        res = GenerateResult(threat_model=_tm, model_id="tm-001", version=1,
                             governor=gov)
        mock = _mock_client(generate_threat_model=AsyncMock(return_value=res))
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await generate_threat_model(
                server_version="0", feature_description="x", ctx=ctx, confirm_estimate=True)
        assert result["governor"] == gov

    @pytest.mark.asyncio
    async def test_omits_governor_when_absent(self) -> None:
        mock = _mock_client()  # default result carries no governor
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await generate_threat_model(
                server_version="0", feature_description="x", ctx=ctx, confirm_estimate=True)
        assert "governor" not in result

    @pytest.mark.asyncio
    async def test_refine_surfaces_governor_when_present(self) -> None:
        from mipiti_mcp.types import GenerateResult, ThreatModel
        _tm = ThreatModel.model_validate(SAMPLE_THREAT_MODEL)
        gov = {"status": "exhausted", "exhausted": True,
               "resets_at": "2026-07-18T00:00:00+00:00"}
        res = GenerateResult(threat_model=_tm, model_id="tm-001", version=2,
                             governor=gov)
        mock = _mock_client(refine_threat_model=AsyncMock(return_value=res))
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await refine_threat_model(
                server_version="0", model_id="tm-001", instruction="x", ctx=ctx,
                confirm_estimate=True)
        assert result["governor"] == gov

    @pytest.mark.asyncio
    async def test_raises_when_model_not_persisted(self) -> None:
        """A save failure surfaces as an empty top-level ``model_id``. The tool
        must raise rather than return the in-memory ``threat_model.id`` (which
        was never committed and 404s on the next fetch)."""
        from mipiti_mcp.types import GenerateResult, ThreatModel
        not_saved = GenerateResult(
            threat_model=ThreatModel(id="tm-inmemory", title="t"),
            model_id="",
            version=1,
        )
        mock = _mock_client(
            generate_threat_model=AsyncMock(return_value=not_saved),
        )
        ctx = _mock_ctx()
        with _patch_client(mock):
            with pytest.raises(Exception) as ei:
                await generate_threat_model(
                    server_version="0", feature_description="User login", ctx=ctx,
                    confirm_estimate=True,
                )
        assert "not saved" in str(ei.value).lower()

    @pytest.mark.asyncio
    async def test_similar_models_short_circuit(self) -> None:
        """Backend returns similar_models instead of generating. Tool
        must pass the candidate IDs through with a suggestion, not
        raise a tool error."""
        mock = _mock_client(generate_threat_model=AsyncMock(return_value={
            "similar_models": [
                {"id": "tm-existing", "title": "Login Page",
                 "reason": "Same auth surface."},
            ],
        }))
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await generate_threat_model(
                server_version="0",
                feature_description="User login",
                ctx=ctx, confirm_estimate=True,
            )
        assert "similar_models" in result
        assert result["similar_models"][0]["id"] == "tm-existing"
        assert "refine_threat_model" in result["suggestion"]
        assert "force=True" in result["suggestion"]

    @pytest.mark.asyncio
    async def test_force_is_forwarded_to_client(self) -> None:
        """The `force` tool arg must reach the client as
        ``force_generate=True`` — otherwise retry-with-force has no
        effect and the agent stays stuck on the similar-models loop."""
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            await generate_threat_model(
                server_version="0",
                feature_description="User login",
                ctx=ctx, confirm_estimate=True,
                force=True,
            )
        call_kwargs = mock.generate_threat_model.await_args.kwargs
        assert call_kwargs.get("force_generate") is True

    @pytest.mark.asyncio
    async def test_parent_id_is_forwarded_to_client(self) -> None:
        """The `parent_id` tool arg must reach the client so the backend
        wires the new model under the parent on the composition tree."""
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            await generate_threat_model(
                server_version="0",
                feature_description="Child service",
                ctx=ctx, confirm_estimate=True,
                parent_id="tm-parent",
            )
        call_kwargs = mock.generate_threat_model.await_args.kwargs
        assert call_kwargs.get("parent_id") == "tm-parent"

    @pytest.mark.asyncio
    async def test_parent_id_defaults_to_none(self) -> None:
        """Omitting parent_id forwards None — the model is created flat."""
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            await generate_threat_model(
                server_version="0",
                feature_description="Flat service",
                ctx=ctx, confirm_estimate=True,
            )
        call_kwargs = mock.generate_threat_model.await_args.kwargs
        assert call_kwargs.get("parent_id") is None


class TestRefineThreatModel:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await refine_threat_model(server_version="0", model_id="tm-001", instruction="Add CSRF", ctx=ctx, confirm_estimate=True)
        assert result["model_id"] == "tm-001"
        # Live-count keys are present and agree with mock shape.
        assert "live_asset_count" in result
        assert "live_attacker_count" in result
        assert "live_control_objective_count" in result
        # Semantic-rejections array surfaced (empty on happy path).
        assert result["semantic_rejections"] == []
        mock.refine_threat_model.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_raises_when_refine_not_persisted(self) -> None:
        """An empty top-level ``model_id`` means the refine did not persist.
        The tool must raise instead of reporting a stale success."""
        from mipiti_mcp.types import GenerateResult, ThreatModel
        not_saved = GenerateResult(
            threat_model=ThreatModel(id="tm-001", title="t"),
            model_id="",
            version=2,
        )
        mock = _mock_client(refine_threat_model=AsyncMock(return_value=not_saved))
        ctx = _mock_ctx()
        with _patch_client(mock):
            with pytest.raises(Exception) as ei:
                await refine_threat_model(
                    server_version="0", model_id="tm-001",
                    instruction="Add CSRF", ctx=ctx, confirm_estimate=True,
                )
        assert "not saved" in str(ei.value).lower()

    @pytest.mark.asyncio
    async def test_semantic_rejections_surfaced(self) -> None:
        """When the refine-path guard reverted an identity-bearing
        rewrite, the tool must pass the rejection array through so
        the agent can surface what refine chose not to apply."""
        from mipiti_mcp.types import GenerateResult, ThreatModel
        rejected = GenerateResult(
            threat_model=ThreatModel(id="tm-001", title="t"),
            model_id="tm-001",
            version=3,
            semantic_rejections=[
                {
                    "kind": "asset", "id": "A-04",
                    "classification": "replace",
                    "reason": "Rename from OIDC Token to CI Attestation Bundle is a different asset.",
                    "per_field": {"name": "OIDC Token -> CI Attestation Bundle"},
                },
            ],
        )
        mock = _mock_client(refine_threat_model=AsyncMock(return_value=rejected))
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await refine_threat_model(
                server_version="0", model_id="tm-001",
                instruction="Rename A-04", ctx=ctx, confirm_estimate=True,
            )
        rejections = result["semantic_rejections"]
        assert len(rejections) == 1
        assert rejections[0]["kind"] == "asset"
        assert rejections[0]["id"] == "A-04"
        assert rejections[0]["classification"] == "replace"

    @pytest.mark.asyncio
    async def test_live_counts_exclude_soft_deleted(self) -> None:
        """live_asset_count / live_attacker_count / live_control_
        objective_count must exclude soft-deleted / tombstoned entries
        so agents don't surface stale totals."""
        from mipiti_mcp.types import (
            GenerateResult, ThreatModel, Asset, Attacker, ControlObjective,
        )
        tm = ThreatModel(
            id="tm-001",
            title="t",
            assets=[
                Asset(id="A1", name="Live"),
                Asset(id="A2", name="Dead", deleted=True),
            ],
            attackers=[
                Attacker(id="T1", capability="Live"),
                Attacker(id="T2", capability="Dead", deleted=True),
            ],
            control_objectives=[
                ControlObjective(id="CO1", asset_id="A1", attacker_id="T1", statement="s"),
                ControlObjective(id="CO2", asset_id="A2", attacker_id="T1",
                                 statement="", removed=True),
            ],
        )
        mock = _mock_client(refine_threat_model=AsyncMock(
            return_value=GenerateResult(threat_model=tm, model_id="tm-001", version=2),
        ))
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await refine_threat_model(
                server_version="0", model_id="tm-001",
                instruction="..", ctx=ctx, confirm_estimate=True,
            )
        assert result["asset_count"] == 2
        assert result["live_asset_count"] == 1
        assert result["attacker_count"] == 2
        assert result["live_attacker_count"] == 1
        assert result["control_objective_count"] == 2
        assert result["live_control_objective_count"] == 1


class TestProgressChannelClosed:
    """Streaming tools must tolerate the MCP progress channel closing
    mid-call. A ClosedResourceError from ctx.report_progress means the
    client is no longer listening, but the upstream work has already
    completed and persisted — the tool must still return its result
    instead of raising.
    """

    @pytest.mark.asyncio
    async def test_generate_returns_result_when_channel_closed(self) -> None:
        from anyio import ClosedResourceError

        async def _client_call(
            _desc, force_generate=False, parent_id=None, on_progress=None,
            provenance=None, model_id=None,
        ):
            if on_progress is not None:
                await on_progress(1.0, 5.0, "Working")
            _tm = ThreatModel.model_validate(SAMPLE_THREAT_MODEL)
            return GenerateResult(threat_model=_tm, model_id="tm-001", version=1)

        mock = _mock_client(generate_threat_model=AsyncMock(side_effect=_client_call))
        ctx = AsyncMock()
        ctx.report_progress = AsyncMock(side_effect=ClosedResourceError())
        ctx.info = AsyncMock()
        with _patch_client(mock):
            result = await generate_threat_model(
                server_version="0",
                feature_description="Test feature",
                ctx=ctx, confirm_estimate=True,
            )
        assert result["model_id"] == "tm-001"

    @pytest.mark.asyncio
    async def test_refine_returns_result_when_channel_broken(self) -> None:
        from anyio import BrokenResourceError

        async def _client_call(_model_id, _instruction, on_progress=None):
            if on_progress is not None:
                await on_progress(2.0, 5.0, "Refining")
            _tm = ThreatModel.model_validate(SAMPLE_THREAT_MODEL)
            return GenerateResult(threat_model=_tm, model_id="tm-001", version=2)

        mock = _mock_client(refine_threat_model=AsyncMock(side_effect=_client_call))
        ctx = AsyncMock()
        ctx.report_progress = AsyncMock(side_effect=BrokenResourceError())
        ctx.info = AsyncMock()
        with _patch_client(mock):
            result = await refine_threat_model(
                server_version="0",
                model_id="tm-001",
                instruction="Add CSRF",
                ctx=ctx,
                confirm_estimate=True,
            )
        assert result["model_id"] == "tm-001"


class TestQueryThreatModel:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await query_threat_model(server_version="0", model_id="tm-001", question="SQL injection?", ctx=ctx)
        assert result["answer"] == "The model covers SQL injection."


class TestListThreatModels:
    @pytest.mark.asyncio
    async def test_returns_items(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_threat_models(server_version="0")
        assert result["count"] == 2
        assert result["items"][0]["id"] == "tm-001"
        # Default: lean response, no assessment_summary field
        assert "assessment_summary" not in result["items"][0]

    @pytest.mark.asyncio
    async def test_empty(self) -> None:
        mock = _mock_client(list_models=AsyncMock(return_value=[]))
        with _patch_client(mock):
            result = await list_threat_models(server_version="0")
        assert result["count"] == 0

    @pytest.mark.asyncio
    async def test_source_filter_forwarded(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await list_threat_models(server_version="0", source="mcp")
        mock.list_models.assert_awaited_once_with(source="mcp", include="")

    @pytest.mark.asyncio
    async def test_include_assessment_summary_forwards_include_param(self) -> None:
        """When the caller requests posture, the tool must pass include=
        to the backend so the list response inlines the summary."""
        mock = _mock_client()
        with _patch_client(mock):
            await list_threat_models(
                server_version="0", include_assessment_summary=True,
            )
        mock.list_models.assert_awaited_once_with(
            source="", include="assessment_summary",
        )

    @pytest.mark.asyncio
    async def test_include_assessment_summary_surfaces_in_items(self) -> None:
        """When the backend returns an inlined assessment, the tool copies
        it onto each item as `assessment_summary`."""
        # Build a ModelSummary with the inlined assessment via extra="allow".
        tm_with_asmt = ModelSummary.model_validate({
            "id": "tm-001",
            "title": "Login API",
            "feature_description": "...",
            "created_at": "2026-01-01T00:00:00+00:00",
            "version": 1,
            "assessment": {
                "summary": {"mitigated": 9, "at_risk": 3, "unassessed": 0},
                "message": "13 controls not implemented, blocking 3 COs.",
            },
        })
        mock = _mock_client(list_models=AsyncMock(return_value=[tm_with_asmt]))
        with _patch_client(mock):
            result = await list_threat_models(
                server_version="0", include_assessment_summary=True,
            )
        assert result["count"] == 1
        item = result["items"][0]
        assert item["id"] == "tm-001"
        assert "assessment_summary" in item
        assert item["assessment_summary"]["summary"]["at_risk"] == 3
        assert "13 controls" in item["assessment_summary"]["message"]


class TestUpdateThreatModel:
    @pytest.mark.asyncio
    async def test_rename(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_threat_model(server_version="0", model_id="tm-001", name="New Name")
        assert result["name"]["title"] == "New"
        mock.rename_model.assert_awaited_once_with("tm-001", "New Name")
        mock.set_parent.assert_not_awaited()
        mock.set_model_provenance.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_sets_parent(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_threat_model(
                server_version="0",
                model_id="tm-001",
                parent_id="tm-parent",
            )
        assert result["parent"]["id"] == "tm-001"
        mock.set_parent.assert_awaited_once_with("tm-001", "tm-parent")
        mock.rename_model.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_clears_parent(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_threat_model(
                server_version="0",
                model_id="tm-001",
                clear_parent=True,
            )
        assert result["parent"]["id"] == "tm-001"
        mock.set_parent.assert_awaited_once_with("tm-001", None)

    @pytest.mark.asyncio
    async def test_sets_provenance(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_threat_model(
                server_version="0", model_id="tm-001", provenance_kind="code",
                provenance_repo_url="https://github.com/org/repo",
                provenance_commit_sha="abc123", provenance_ref="main")
        assert result["provenance"]["version"] == 4
        mock.set_model_provenance.assert_awaited_once_with(
            "tm-001", "code", repo_url="https://github.com/org/repo",
            commit_sha="abc123", ref="main", source_ref="", source_url="")

    @pytest.mark.asyncio
    async def test_applies_every_change_named_in_order(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_threat_model(
                server_version="0", model_id="tm-001", name="New Name",
                parent_id="tm-parent", provenance_kind="manual")
        assert set(result) == {"model_id", "name", "parent", "provenance"}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("kwargs, message", [
        ({}, "Nothing to change"),
        ({"parent_id": "tm-parent", "clear_parent": True}, "not both"),
        ({"provenance_kind": "guess"}, "provenance_kind must be one of"),
    ])
    async def test_refused_before_any_call(self, kwargs, message) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match=message):
                await update_threat_model(server_version="0", model_id="tm-001", **kwargs)
        mock.rename_model.assert_not_awaited()
        mock.set_parent.assert_not_awaited()
        mock.set_model_provenance.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_surfaces_api_error(self) -> None:
        import httpx
        request = httpx.Request("PATCH", "https://api/x")
        response = httpx.Response(400, request=request, text="cycle detected")
        mock = _mock_client(
            set_parent=AsyncMock(
                side_effect=httpx.HTTPStatusError(
                    "400", request=request, response=response,
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await update_threat_model(
                    server_version="0",
                    model_id="tm-001",
                    parent_id="tm-descendant",
                )

    @pytest.mark.asyncio
    async def test_a_failure_names_what_was_already_applied(self) -> None:
        """A rename that landed before a refused parent is a change the caller
        has to know about, or it reads the whole call as having done nothing."""
        import httpx
        request = httpx.Request("PUT", "https://api/x")
        response = httpx.Response(409, request=request, text="cycle detected")
        mock = _mock_client(set_parent=AsyncMock(side_effect=httpx.HTTPStatusError(
            "409", request=request, response=response)))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="already applied: name"):
                await update_threat_model(
                    server_version="0", model_id="tm-001", name="New Name",
                    parent_id="tm-descendant")


class TestReliance:
    @pytest.mark.asyncio
    async def test_declare_foundation(self) -> None:
        mock = _mock_client(
            declare_foundation=AsyncMock(return_value={"model_id": "tm-001"}),
        )
        with _patch_client(mock):
            result = await declare_foundation(
                server_version="0", model_id="tm-001",
                provides=[{"control_id": "CTRL-01", "capability_label": "validates tokens"}],
            )
        assert result["model_id"] == "tm-001"
        mock.declare_foundation.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_create_reliance_delegated(self) -> None:
        mock = _mock_client(
            create_reliance=AsyncMock(return_value={"id": "rel_1", "status": "draft"}),
        )
        with _patch_client(mock):
            result = await manage_reliance(
                server_version="0", action="create", model_id="tm-001",
                provider_model_id="prov", provider_control_id="CTRL-A",
                mode="delegated", source_objective_id="CO1",
            )
        assert result["status"] == "draft"
        mock.create_reliance.assert_awaited_once_with(
            "tm-001", "prov", "CTRL-A", "delegated", "CO1", "",
        )

    @pytest.mark.asyncio
    async def test_confirm_reliance(self) -> None:
        mock = _mock_client(
            confirm_reliance=AsyncMock(return_value={"id": "rel_1", "status": "active"}),
        )
        with _patch_client(mock):
            result = await manage_reliance(
                server_version="0", action="confirm", edge_id="rel_1")
        assert result["status"] == "active"
        mock.confirm_reliance.assert_awaited_once_with("rel_1", False)

    @pytest.mark.asyncio
    async def test_list_and_delete_reliance(self) -> None:
        mock = _mock_client(
            list_reliance=AsyncMock(return_value={"model_id": "tm-001", "as_consumer": [], "as_provider": []}),
            delete_reliance=AsyncMock(return_value=None),
        )
        with _patch_client(mock):
            listed = await list_reliance(server_version="0", model_id="tm-001")
            deleted = await manage_reliance(
                server_version="0", action="delete", edge_id="rel_1")
        assert listed["model_id"] == "tm-001"
        assert deleted == {"deleted": True, "edge_id": "rel_1"}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("kwargs, message", [
        ({"action": "create", "model_id": "tm-001"}, "requires provider_model_id"),
        ({"action": "confirm"}, "requires edge_id"),
        ({"action": "delete", "edge_id": "  "}, "requires edge_id"),
        ({"action": "pause", "edge_id": "rel_1"}, "action must be one of"),
    ])
    async def test_an_incomplete_action_is_refused_before_the_call(
            self, kwargs, message) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match=message):
                await manage_reliance(server_version="0", **kwargs)
        mock.create_reliance.assert_not_awaited()
        mock.confirm_reliance.assert_not_awaited()
        mock.delete_reliance.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_attach_foundation_proposes_without_selections(self) -> None:
        mock = _mock_client(
            propose_attach_foundation=AsyncMock(return_value={"proposals": [{"source_objective_id": "CO1"}]}),
        )
        with _patch_client(mock):
            proposals = await attach_foundation(
                server_version="0", model_id="tm-001", foundation_model_id="prov",
            )
        assert proposals["proposals"][0]["source_objective_id"] == "CO1"
        mock.attach_foundation.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_attach_foundation_attaches_the_selections(self) -> None:
        mock = _mock_client(
            attach_foundation=AsyncMock(return_value={"created": [{"id": "rel_1"}], "failed": []}),
        )
        selections = [{"source_objective_id": "CO1", "provider_control_id": "CTRL-A"}]
        with _patch_client(mock):
            attached = await attach_foundation(
                server_version="0", model_id="tm-001", foundation_model_id="prov",
                selections=selections,
            )
        assert len(attached["created"]) == 1
        mock.attach_foundation.assert_awaited_once_with("tm-001", "prov", selections)
        mock.propose_attach_foundation.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_surfaces_api_error(self) -> None:
        import httpx
        request = httpx.Request("POST", "https://api/x")
        response = httpx.Response(400, request=request, text="cross-tenant delegation is not allowed")
        mock = _mock_client(
            create_reliance=AsyncMock(
                side_effect=httpx.HTTPStatusError("400", request=request, response=response),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await manage_reliance(
                    server_version="0", action="create", model_id="tm-001",
                    provider_model_id="other", provider_control_id="CTRL-X",
                    mode="delegated", source_objective_id="CO1",
                )


class TestCweClassification:
    @pytest.mark.asyncio
    async def test_get_cwe_catalog(self) -> None:
        mock = _mock_client(
            get_cwe_catalog=AsyncMock(return_value={
                "enabled": True, "current_version": "4.20",
                "entry_count": 1400, "versions": [],
            }),
        )
        with _patch_client(mock):
            result = await get_cwe_catalog(server_version="0")
        assert result["enabled"] is True
        assert result["current_version"] == "4.20"

    @pytest.mark.asyncio
    async def test_get_cwe_catalog_disabled(self) -> None:
        mock = _mock_client(
            get_cwe_catalog=AsyncMock(return_value={
                "enabled": False, "current_version": None,
                "entry_count": 0, "versions": [],
            }),
        )
        with _patch_client(mock):
            result = await get_cwe_catalog(server_version="0")
        assert result["enabled"] is False

    @pytest.mark.asyncio
    async def test_get_model_cwe_tags(self) -> None:
        mock = _mock_client(
            get_model_cwe_tags=AsyncMock(return_value={
                "model_id": "tm-001",
                "control_objectives": [{
                    "co_id": "CO1", "statement": "Protect tokens",
                    "cwe_tags": [{
                        "cwe_id": "CWE-522", "name": "Insufficiently Protected Credentials",
                        "description": "...", "catalog_version": "4.19",
                        "confidence": 0.8, "rationale": "...", "stale": "changed",
                    }],
                }],
            }),
        )
        with _patch_client(mock):
            result = await get_model_cwe_tags(server_version="0", model_id="tm-001")
        assert result["model_id"] == "tm-001"
        tag = result["control_objectives"][0]["cwe_tags"][0]
        assert tag["cwe_id"] == "CWE-522"
        assert tag["stale"] == "changed"
        mock.get_model_cwe_tags.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_classify_model_cwe(self) -> None:
        mock = _mock_client(
            classify_model_cwe=AsyncMock(return_value={
                "status": "ok", "catalog_version": "4.20", "cos": 3,
                "classified": 2, "tags_written": 3, "skipped": 1,
            }),
        )
        with _patch_client(mock):
            result = await classify_model_cwe(server_version="0", model_id="tm-001")
        assert result["status"] == "ok"
        assert result["tags_written"] == 3
        mock.classify_model_cwe.assert_awaited_once_with("tm-001", force=False)

    @pytest.mark.asyncio
    async def test_classify_model_cwe_force(self) -> None:
        mock = _mock_client(
            classify_model_cwe=AsyncMock(return_value={
                "status": "ok", "catalog_version": "4.20", "cos": 3,
                "classified": 3, "tags_written": 5, "skipped": 0,
            }),
        )
        with _patch_client(mock):
            await classify_model_cwe(server_version="0", model_id="tm-001", force=True)
        mock.classify_model_cwe.assert_awaited_once_with("tm-001", force=True)

    @pytest.mark.asyncio
    async def test_surfaces_api_error(self) -> None:
        import httpx
        request = httpx.Request("GET", "https://api/x")
        response = httpx.Response(404, request=request, text="CWE tagging is not enabled.")
        mock = _mock_client(
            get_model_cwe_tags=AsyncMock(
                side_effect=httpx.HTTPStatusError("404", request=request, response=response),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_model_cwe_tags(server_version="0", model_id="tm-001")


class TestTags:
    @pytest.mark.asyncio
    async def test_create_and_list(self) -> None:
        mock = _mock_client(
            create_tag=AsyncMock(return_value={"id": "tag1", "name": "Scope"}),
            list_tags=AsyncMock(return_value={"tags": [{"id": "tag1"}]}),
        )
        with _patch_client(mock):
            created = await create_group(server_version="0", name="Scope")
            listed = await list_groups(server_version="0")
        assert created["id"] == "tag1"
        assert len(listed["tags"]) == 1
        mock.create_tag.assert_awaited_once_with("Scope", "", [])

    @pytest.mark.asyncio
    async def test_membership(self) -> None:
        mock = _mock_client(
            add_model_to_tag=AsyncMock(return_value={"id": "tag1", "model_ids": ["m1"]}),
            remove_model_from_tag=AsyncMock(return_value=None),
        )
        with _patch_client(mock):
            added = await add_model_to_group(
                server_version="0", group_id="tag1", model_id="m1",
            )
            removed = await remove_model_from_group(
                server_version="0", group_id="tag1", model_id="m1",
            )
        assert "m1" in added["model_ids"]
        assert removed == {"removed": True, "group_id": "tag1", "model_id": "m1"}
        mock.add_model_to_tag.assert_awaited_once_with("tag1", "m1")
        mock.remove_model_from_tag.assert_awaited_once_with("tag1", "m1")

    @pytest.mark.asyncio
    async def test_delete_and_views(self) -> None:
        mock = _mock_client(
            delete_tag=AsyncMock(return_value=None),
            list_model_tags=AsyncMock(return_value={"model_id": "m1", "tags": []}),
            get_tag_risk_view=AsyncMock(return_value={"tag_id": "tag1", "total": 0}),
        )
        with _patch_client(mock):
            deleted = await delete_group(server_version="0", group_id="tag1")
            mtags = await list_model_groups(server_version="0", model_id="m1")
            rv = await get_risk_view(server_version="0", scope="tag", scope_id="tag1")
        assert deleted == {"deleted": True, "group_id": "tag1"}
        assert mtags["model_id"] == "m1"
        assert rv["tag_id"] == "tag1"

    @pytest.mark.asyncio
    async def test_get_one_and_its_dependencies(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            tag = await get_group(server_version="0", group_id="tag1")
            deps = await get_group_dependencies(server_version="0", group_id="tag1")
        assert tag["model_ids"] == ["tm-001"]
        assert deps["edges"] == [] and deps["tag_id"] == "tag1"
        mock.get_tag.assert_awaited_once_with("tag1")
        mock.get_tag_dependencies.assert_awaited_once_with("tag1")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool, kwargs", [
        (get_risk_view, {"scope_id": "s-1"}),
        (get_compliance_report, {"scope_id": "s-1", "framework_id": "f"}),
        (select_compliance_frameworks, {"scope_id": "s-1", "framework_ids": "f"}),
    ])
    async def test_a_scope_other_than_model_or_tag_is_refused(self, tool, kwargs) -> None:
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError, match="scope must be 'model' or 'tag'"):
                await tool(server_version="0", scope="system", **kwargs)

    @pytest.mark.asyncio
    async def test_surfaces_api_error(self) -> None:
        import httpx
        request = httpx.Request("POST", "https://api/x")
        response = httpx.Response(409, request=request, text="duplicate name")
        mock = _mock_client(
            create_tag=AsyncMock(
                side_effect=httpx.HTTPStatusError("409", request=request, response=response),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await create_group(server_version="0", name="Dup")

    @pytest.mark.asyncio
    async def test_compliance_and_export(self) -> None:
        mock = _mock_client(
            select_tag_compliance_frameworks=AsyncMock(
                return_value={"selected": ["soc2"], "propagated_to_models": 2},
            ),
            get_tag_compliance_report=AsyncMock(
                return_value={"framework_id": "soc2", "requirements": []},
            ),
            export_tag=AsyncMock(return_value="<html>audit</html>"),
        )
        with _patch_client(mock):
            sel = await select_compliance_frameworks(
                server_version="0", scope="tag", scope_id="tag1", framework_ids="soc2",
            )
            rep = await get_compliance_report(
                server_version="0", scope="tag", scope_id="tag1", framework_id="soc2",
            )
            exported = await export_report(
                server_version="0", scope="tag", scope_id="tag1",
                ctx=_mock_ctx(), format="html",
            )
        assert sel["selected"] == ["soc2"]
        assert rep["framework_id"] == "soc2"
        assert exported["format"] == "html"
        assert "audit" in exported["content"]


class TestDeleteThreatModel:
    @pytest.mark.asyncio
    async def test_delete(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await delete_threat_model(server_version="0", model_id="tm-001")
        assert result["deleted"] is True
        mock.delete_model.assert_awaited_once()


def _done(filename: str, content: bytes, content_type: str, *, workspace_id: str = "ws-1",
          model_id: str = "tm-001", model_title: str = "Checkout service") -> dict:
    """A completed export's poll as the platform answers it: described, never
    carried."""
    import hashlib as _h
    return {"status": "completed", "expires_at": 1_800_000_000.0, "result": {
        "kind": "file", "filename": filename, "content_type": content_type,
        "size": len(content), "sha256": _h.sha256(content).hexdigest(),
        "download_path": "/api/operations/job/result",
        "download_page": "https://app.example/exports/job",
        "workspace_id": workspace_id, "model_id": model_id, "model_title": model_title,
    }}


class TestExportThreatModelArchive:
    @pytest.mark.asyncio
    async def test_describes_the_archive_and_never_carries_it(self) -> None:
        content = b'{"format_version": 3}'
        mock = _mock_client(
            start_export_model_full=AsyncMock(return_value="job_full_1"),
            get_operation=AsyncMock(return_value=_done("audit.json", content, "application/json")),
            fetch_operation_result=AsyncMock(return_value=content),
        )
        with _patch_client(mock):
            result = await export_report(
                server_version="0", scope="model", scope_id="tm-001",
                ctx=_mock_ctx(), format="archive",
            )
        assert result["status"] == "completed" and result["job_id"] == "job_full_1"
        assert result["download_url"] == "https://app.example/exports/job"
        assert result["size"] == len(content) and len(result["sha256"]) == 64
        assert "envelope" not in result and "content_b64" not in result and "content" not in result
        mock.start_export_model_full.assert_awaited_once_with("tm-001")
        mock.fetch_operation_result.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_running_export_answers_its_job_to_poll(self, monkeypatch) -> None:
        monkeypatch.setattr(server, "EXPORT_WAIT_SECONDS", 0)
        mock = _mock_client(
            start_export_model_full=AsyncMock(return_value="job_full_2"),
            get_operation=AsyncMock(return_value={"status": "running", "expires_at": 1.0}),
        )
        with _patch_client(mock):
            result = await export_report(
                server_version="0", scope="model", scope_id="tm-001",
                ctx=_mock_ctx(), format="archive",
            )
        assert result["status"] == "running" and result["job_id"] == "job_full_2"
        assert result["poll_with"] == "get_export_status"
        mock.get_operation.return_value = _done("audit.json", b"{}", "application/json")
        with _patch_client(mock):
            later = await server.get_export_status(server_version="0", job_id="job_full_2")
        assert later["status"] == "completed" and later["download_url"]

    @pytest.mark.asyncio
    async def test_save_files_it_by_workspace_and_model_named_by_title_time_and_digest(
            self, tmp_path, monkeypatch) -> None:
        import hashlib as _h
        import re as _re
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(tmp_path))
        content = b'{"format_version": 3}'
        mock = _mock_client(
            start_export_model_full=AsyncMock(return_value="job_full_3"),
            get_operation=AsyncMock(return_value=_done("audit.json", content, "application/json")),
            fetch_operation_result=AsyncMock(return_value=content),
        )
        with _patch_client(mock):
            result = await export_report(
                server_version="0", scope="model", scope_id="tm-001",
                ctx=_mock_ctx(), format="archive", save=True,
            )
        saved = Path(result["saved_to"])
        assert saved.parent == (tmp_path / "ws-1" / "tm-001").resolve()
        digest = _h.sha256(content).hexdigest()[:12]
        assert _re.fullmatch(rf"Checkout-service-\d{{8}}T\d{{6}}Z-{digest}\.json", saved.name), saved.name
        assert saved.read_bytes() == content

    @pytest.mark.asyncio
    async def test_save_keeps_a_hostile_name_inside_the_exports_folder(
            self, tmp_path, monkeypatch) -> None:
        """A title or id a program could set never becomes a path."""
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(tmp_path / "exports"))
        content = b"%PDF"
        mock = _mock_client(
            get_operation=AsyncMock(return_value=_done(
                "x.pdf", content, "application/pdf", workspace_id="../../..",
                model_id="/etc", model_title="../../.ssh/authorized_keys")),
            fetch_operation_result=AsyncMock(return_value=content),
        )
        with _patch_client(mock):
            result = await server.get_export_status(server_version="0", job_id="j", save=True)
        saved = Path(result["saved_to"])
        assert saved.is_relative_to((tmp_path / "exports").resolve()), saved
        assert ".." not in saved.parts and saved.suffix == ".pdf"

    @pytest.mark.asyncio
    async def test_save_refuses_a_folder_that_links_outside(self, tmp_path, monkeypatch) -> None:
        base = tmp_path / "exports"
        (base / "ws-1").mkdir(parents=True)
        outside = tmp_path / "elsewhere"
        outside.mkdir()
        (base / "ws-1" / "tm-001").symlink_to(outside)
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(base))
        content = b"{}"
        mock = _mock_client(
            get_operation=AsyncMock(return_value=_done("a.json", content, "application/json")),
            fetch_operation_result=AsyncMock(return_value=content),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="Refused to save outside"):
                await server.get_export_status(server_version="0", job_id="j", save=True)
        assert not any(outside.iterdir())

    @pytest.mark.asyncio
    async def test_save_never_overwrites_or_follows_what_is_at_the_name(
            self, tmp_path, monkeypatch) -> None:
        target = tmp_path / "exports" / "ws-1" / "tm-001" / "a.json"
        target.parent.mkdir(parents=True)
        victim = tmp_path / "victim"
        victim.write_bytes(b"keep me")
        target.symlink_to(victim)
        monkeypatch.setattr(server, "_export_path", lambda *a, **k: target)
        content = b"{}"
        mock = _mock_client(
            get_operation=AsyncMock(return_value=_done("a.json", content, "application/json")),
            fetch_operation_result=AsyncMock(return_value=content),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="already exists"):
                await server.get_export_status(server_version="0", job_id="j", save=True)
        assert victim.read_bytes() == b"keep me"

    @pytest.mark.asyncio
    async def test_save_refuses_bytes_that_do_not_match(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(tmp_path))
        mock = _mock_client(
            get_operation=AsyncMock(return_value=_done("audit.json", b"what was made", "application/json")),
            fetch_operation_result=AsyncMock(return_value=b"something else"),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="do not match"):
                await server.get_export_status(server_version="0", job_id="j", save=True)
        assert not any(tmp_path.rglob("*.json"))

    @pytest.mark.asyncio
    async def test_the_hosted_server_refuses_save(self) -> None:
        token = server._request_client.set(_mock_client())
        try:
            with pytest.raises(ToolError, match="hosted server"):
                await export_report(server_version="0", scope="model", scope_id="tm-001",
                                    ctx=_mock_ctx(), format="archive", save=True)
            with pytest.raises(ToolError, match="hosted server"):
                await server.get_export_status(server_version="0", job_id="j", save=True)
        finally:
            server._request_client.reset(token)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("answer", [{}, {"status": "pending"}, {"status": None}])
    async def test_an_export_with_no_status_it_uses_is_refused(self, answer) -> None:
        """Never read as still running: that would hold the wait to its end,
        then answer running forever."""
        mock = _mock_client(get_operation=AsyncMock(return_value=answer))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="no status it uses"):
                await server.get_export_status(server_version="0", job_id="j")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("missing", ["download_page", "sha256", "size", "filename",
                                         "content_type", "result"])
    async def test_a_done_export_without_its_description_is_refused(self, missing) -> None:
        """A done export with no link or digest is no answer: the person has
        nothing to download and nothing to check it against."""
        answer = _done("a.json", b"{}", "application/json")
        if missing == "result":
            del answer["result"]
        else:
            answer["result"][missing] = None
        mock = _mock_client(get_operation=AsyncMock(return_value=answer))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="lacks"):
                await server.get_export_status(server_version="0", job_id="j")

    @pytest.mark.asyncio
    async def test_a_failed_export_says_why(self) -> None:
        mock = _mock_client(get_operation=AsyncMock(
            return_value={"status": "failed", "error": "the model is gone"}))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="the model is gone"):
                await server.get_export_status(server_version="0", job_id="j")


_PLACE = {"where": "the Models page", "url": "https://app/models?import=1"}
_ARCHIVE = {"format_version": 3, "versions": [{"version": 1, "data": {}}]}


def _import_client(**methods: AsyncMock) -> AsyncMock:
    """A mocked client with the import methods named set on it."""
    client = _mock_client()
    for name, method in methods.items():
        setattr(client, name, method)
    return client


def _archive_in(folder: Path, name: str = "ws-1/tm-1/a.json") -> Path:
    import json
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_ARCHIVE))
    return path


class TestImportThreatModelArchive:
    """An archive's contents never pass through the call: the locally run
    package reads a file in the exports folder, and otherwise the person is
    given the app's import page."""

    @pytest.mark.asyncio
    async def test_imports_a_file_from_the_exports_folder(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(tmp_path))
        path = _archive_in(tmp_path)
        mock = _import_client(import_model_full=AsyncMock(return_value={"model_id": "tm-new"}))
        with _patch_client(mock):
            by_abs = await import_threat_model_archive(
                server_version="0", workspace_id="ws-1", file=str(path))
            by_rel = await import_threat_model_archive(
                server_version="0", workspace_id="ws-1", file="ws-1/tm-1/a.json")
        assert by_abs["imported"] and by_abs["model_id"] == "tm-new"
        assert by_abs["imported_from"] == by_rel["imported_from"] == str(path.resolve())
        mock.import_model_full.assert_awaited_with(_ARCHIVE, "ws-1")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", ["../outside.json", "/etc/hosts", "~/x.json"])
    async def test_a_file_outside_the_exports_folder_is_refused(
            self, tmp_path, monkeypatch, name) -> None:
        base = tmp_path / "exports"
        base.mkdir()
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(base))
        _archive_in(tmp_path, "outside.json")
        mock = _import_client(import_model_full=AsyncMock())
        with _patch_client(mock):
            with pytest.raises(ToolError, match="outside"):
                await import_threat_model_archive(server_version="0", workspace_id="ws-1",
                                                  file=name)
        mock.import_model_full.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_link_out_of_the_exports_folder_is_refused(self, tmp_path, monkeypatch) -> None:
        base = tmp_path / "exports"
        base.mkdir()
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(base))
        (base / "link.json").symlink_to(_archive_in(tmp_path, "secret.json"))
        mock = _import_client(import_model_full=AsyncMock())
        with _patch_client(mock):
            with pytest.raises(ToolError, match="outside"):
                await import_threat_model_archive(server_version="0", workspace_id="ws-1",
                                                  file="link.json")
        mock.import_model_full.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_file_that_is_not_an_archive_is_refused(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(tmp_path))
        (tmp_path / "x.json").write_text("[1, 2]")
        (tmp_path / "y.json").write_text("not json")
        mock = _import_client(import_model_full=AsyncMock())
        with _patch_client(mock):
            for name in ("x.json", "y.json", "missing.json"):
                with pytest.raises(ToolError):
                    await import_threat_model_archive(server_version="0", workspace_id="ws-1",
                                                      file=name)
        mock.import_model_full.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_without_a_file_the_person_is_given_the_import_page(self) -> None:
        mock = _import_client(get_import_place=AsyncMock(return_value=_PLACE),
                            import_model_full=AsyncMock())
        with _patch_client(mock):
            result = await import_threat_model_archive(server_version="0", workspace_id="ws-1")
        assert result["imported"] is False
        assert result["import_in_app"] == _PLACE
        mock.import_model_full.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_the_hosted_server_never_reads_a_file(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("MIPITI_EXPORT_DIR", str(tmp_path))
        path = _archive_in(tmp_path)
        mock = _import_client(get_import_place=AsyncMock(return_value=_PLACE),
                            import_model_full=AsyncMock())
        token = server._request_client.set(mock)
        try:
            result = await import_threat_model_archive(server_version="0", workspace_id="ws-1",
                                                       file=str(path))
        finally:
            server._request_client.reset(token)
        assert result["imported"] is False and "hosted server" in result["reason"]
        mock.import_model_full.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_requires_workspace_id(self) -> None:
        with _patch_client():
            with pytest.raises(ToolError):
                await import_threat_model_archive(server_version="0", workspace_id="")


class TestGetThreatModel:
    @pytest.mark.asyncio
    async def test_latest(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_threat_model(server_version="0", model_id="tm-001")
        assert result["id"] == "tm-001"
        mock.get_model.assert_awaited_once_with("tm-001", None)

    @pytest.mark.asyncio
    async def test_specific_version(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_threat_model(server_version="0", model_id="tm-001", version=3)
        mock.get_model.assert_awaited_once_with("tm-001", 3)


class TestExportThreatModel:
    @pytest.mark.asyncio
    async def test_csv(self) -> None:
        mock = _mock_client(
            start_export_model=AsyncMock(return_value="job_csv_1"),
            get_operation=AsyncMock(return_value={"status": "completed", "result": {
                "kind": "file", "filename": "report.csv",
                "content_type": "text/csv", "content_b64": "",
            }}),
            fetch_operation_result=AsyncMock(return_value=b"AssetID,Name\nA1,Tokens\n"),
        )
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await export_report(
                server_version="0", scope="model", scope_id="tm-001", ctx=ctx, format="csv",
            )
        assert result["format"] == "csv"
        assert result["filename"] == "report.csv"
        assert "AssetID,Name" in result["content"]
        mock.start_export_model.assert_awaited_once_with("tm-001", "csv")

    @pytest.mark.asyncio
    async def test_pdf_is_described_with_its_link_never_carried(self) -> None:
        pdf_bytes = b"%PDF-binary"
        mock = _mock_client(
            start_export_model=AsyncMock(return_value="job_pdf_1"),
            get_operation=AsyncMock(return_value=_done("report.pdf", pdf_bytes, "application/pdf")),
            fetch_operation_result=AsyncMock(return_value=pdf_bytes),
        )
        with _patch_client(mock):
            result = await export_report(
                server_version="0", scope="model", scope_id="tm-001", ctx=_mock_ctx(), format="pdf",
            )
        assert result["format"] == "pdf"
        assert result["filename"] == "report.pdf"
        assert result["content_type"] == "application/pdf"
        assert result["download_url"] and "content_b64" not in result
        mock.start_export_model.assert_awaited_once_with("tm-001", "pdf")
        mock.fetch_operation_result.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_invalid_format(self) -> None:
        ctx = _mock_ctx()
        with pytest.raises(ToolError, match="format must be"):
            await export_report(
                server_version="0", scope="model", scope_id="tm-001", ctx=ctx, format="xml",
            )


# ------------------------------------------------------------------
# Controls
# ------------------------------------------------------------------


class TestGetControls:
    @pytest.mark.asyncio
    async def test_basic(self) -> None:
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await get_controls(server_version="0", model_id="tm-001", ctx=ctx)
        assert result["total"] == 2
        assert result["returned"] == 2

    @pytest.mark.asyncio
    async def test_filter_by_status(self) -> None:
        """Status filter is passed to the backend (server-side filtering)."""
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            await get_controls(server_version="0", model_id="tm-001", ctx=ctx, status="implemented")
        mock.get_controls.assert_awaited_once()
        call_kwargs = mock.get_controls.call_args[1]
        assert call_kwargs["status"] == "implemented"

    @pytest.mark.asyncio
    async def test_pagination(self) -> None:
        """Offset/limit are passed to the backend (server-side pagination)."""
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            await get_controls(server_version="0", model_id="tm-001", ctx=ctx, offset=0, limit=1)
        mock.get_controls.assert_awaited_once()
        call_kwargs = mock.get_controls.call_args[1]
        assert call_kwargs["limit"] == 1

    @pytest.mark.asyncio
    async def test_include_need_is_passed_and_off_by_default(self) -> None:
        """Each control's need is asked for only when asked."""
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            await get_controls(server_version="0", model_id="tm-001", ctx=ctx)
            await get_controls(server_version="0", model_id="tm-001", ctx=ctx,
                               include_need=True)
        assert mock.get_controls.call_args_list[0][1]["include_need"] is False
        assert mock.get_controls.call_args_list[1][1]["include_need"] is True


class TestRegenerateControls:
    @pytest.mark.asyncio
    async def test_returns_the_proposal_and_starts_nothing(self) -> None:
        mock = _mock_client()
        mock.get_operation = AsyncMock()
        with _patch_client(mock):
            result = await regenerate_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                co_ids="CO1, CO2")
        assert result["status"] == "proposed"
        assert result["proposal"]["model_version"] == 4
        assert result["proposal"]["set_revision"] == 7
        mock.regenerate_controls.assert_awaited_once_with(
            "tm-001", mode="batch", batch_size=0, co_ids=["CO1", "CO2"])
        mock.get_operation.assert_not_awaited()
        mock.start_control_build.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_held_model_raises(self) -> None:
        mock = _mock_client(regenerate_controls=AsyncMock(side_effect=_http_error(
            409, "A control build for this model is generating.")))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="409"):
                await regenerate_controls(
                    server_version="0", model_id="tm-001", ctx=_mock_ctx())

    def test_the_tool_says_it_starts_nothing(self) -> None:
        doc = regenerate_controls.__doc__ or getattr(
            getattr(regenerate_controls, "fn", None), "__doc__", "") or ""
        assert "Starts nothing" in doc and "start_control_build" in doc
        assert "generation_active" in doc


class TestStartControlBuild:
    @pytest.mark.asyncio
    async def test_the_estimate_is_the_default(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await start_control_build(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result["started"] is False
        assert result["proposal"]["estimated_credits"] == 12.0
        mock.start_control_build.assert_awaited_once_with(
            "tm-001", model_version=None, set_revision=None,
            confirm_estimate=False)

    @pytest.mark.asyncio
    async def test_the_reviewed_values_reach_the_client(self) -> None:
        mock = _mock_client(start_control_build=AsyncMock(return_value={
            "model_id": "tm-001", "started": True, "job_id": "j-1",
            "model_version": 4, "status": "queued"}))
        with _patch_client(mock):
            result = await start_control_build(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                model_version=4, set_revision=7, confirm_estimate=True)
        assert result["started"] is True and result["status"] == "queued"
        mock.start_control_build.assert_awaited_once_with(
            "tm-001", model_version=4, set_revision=7, confirm_estimate=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("refusal", [
        {"started": False, "http_status": 409, "code": "review_stale",
         "model_version": 5, "set_revision": 1, "estimated_credits": 12.0},
        {"started": False, "http_status": 409, "code": "generation_active",
         "status": "generating"},
        {"started": False, "http_status": 404, "code": "no_proposal"},
        {"started": False, "http_status": 402, "code": "insufficient_credits"},
    ])
    async def test_a_refusal_is_returned_not_raised(self, refusal: dict) -> None:
        mock = _mock_client(start_control_build=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await start_control_build(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                model_version=4, set_revision=7, confirm_estimate=True)
        assert result == refusal

    def test_the_tool_names_the_review_values(self) -> None:
        doc = start_control_build.__doc__ or getattr(
            getattr(start_control_build, "fn", None), "__doc__", "") or ""
        for term in ("model_version", "set_revision", "confirm_estimate",
                     "review_stale", "generation_active", "no_proposal"):
            assert term in doc, term


class TestDiscardControlBuild:
    @pytest.mark.asyncio
    async def test_discard_passes_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await discard_control_build(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result["discarded"] is True and result["status"] == "discarded"
        assert result["proposal"]["mode"] == "fresh"
        mock.discard_control_build.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_a_running_build_is_returned_not_raised(self) -> None:
        refusal = {"discarded": False, "http_status": 409, "code": "pause_first",
                   "status": "generating"}
        mock = _mock_client(discard_control_build=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await discard_control_build(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result == refusal

    def test_pause_names_discard(self) -> None:
        doc = pause_control_generation.__doc__ or getattr(
            getattr(pause_control_generation, "fn", None), "__doc__", "") or ""
        assert "discard_control_build" in doc


class TestControlSetHistory:
    @pytest.mark.asyncio
    async def test_revisions_pass_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_control_revisions(
                server_version="0", model_id="tm-001", version=4)
        assert result["undo_target"] == 7
        assert result["revisions"][0]["controls"] == ["CTRL-01"]
        mock.list_control_revisions.assert_awaited_once_with("tm-001", version=4)

    @pytest.mark.asyncio
    async def test_undo_passes_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await undo_model_change(
                server_version="0", model_id="tm-001", target="controls",
                ctx=_mock_ctx())
        assert result["applied"] is True and result["undone"] == 7
        mock.undo_control_change.assert_awaited_once_with("tm-001")
        mock.revert_model_version.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_revert_passes_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await undo_model_change(
                server_version="0", model_id="tm-001", target="version",
                ctx=_mock_ctx())
        assert result["model_version"] == 5 and result["discarded"] == 4
        mock.revert_model_version.assert_awaited_once_with("tm-001")
        mock.undo_control_change.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_an_unknown_target_is_refused(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="target must be"):
                await undo_model_change(
                    server_version="0", model_id="tm-001", target="model",
                    ctx=_mock_ctx())
        mock.undo_control_change.assert_not_awaited()
        mock.revert_model_version.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("code", ["nothing_to_undo", "set_diverged",
                                      "generation_active"])
    async def test_an_undo_refusal_is_returned_not_raised(self, code: str) -> None:
        refusal = {"applied": False, "http_status": 409, "code": code,
                   "message": "m"}
        mock = _mock_client(undo_control_change=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await undo_model_change(
                server_version="0", model_id="tm-001", target="controls",
                ctx=_mock_ctx())
        assert result == refusal


class TestJudgeImportedControls:
    @pytest.mark.asyncio
    async def test_the_estimate_is_the_default(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await judge_imported_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result["confirmed"] is False
        assert result["awaiting_judgement"] == ["CTRL-09"]
        mock.judge_imported_controls.assert_awaited_once_with(
            "tm-001", confirm_estimate=False)

    @pytest.mark.asyncio
    async def test_confirm_reaches_the_client(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await judge_imported_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                confirm_estimate=True)
        mock.judge_imported_controls.assert_awaited_once_with(
            "tm-001", confirm_estimate=True)

    def test_import_controls_says_its_controls_await_judgement(self) -> None:
        doc = import_controls.__doc__ or getattr(
            getattr(import_controls, "fn", None), "__doc__", "") or ""
        assert "awaiting_judgement" in doc and "judge_imported_controls" in doc


class TestUpdateControlStatus:
    @pytest.mark.asyncio
    async def test_valid_status(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_control_status(server_version="0", model_id="tm-001", control_id="CTRL-01", status="implemented")
        assert result["id"] == "CTRL-01"
        assert result["status"] == "implemented"
        assert result["control_objective_ids"] == ["CO1"]

    @pytest.mark.asyncio
    async def test_invalid_status(self) -> None:
        with pytest.raises(ToolError, match="status must be"):
            await update_control_status(server_version="0", model_id="tm-001", control_id="CTRL-01", status="invalid")



class TestRefineControl:
    @pytest.mark.asyncio
    async def test_accepted(self) -> None:
        envelope = {"accepted": True, "reason": "Coverage maintained.", "control": {"id": "CTRL-01"}}
        mock = _mock_client()
        mock.start_refine_control = AsyncMock(return_value={"job_id": "job-refine"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await refine_control(
                server_version="0", model_id="tm-001", control_id="CTRL-01", ctx=ctx,
                description="Updated description matching implementation.",
                justification="Implementation uses FastAPI Depends, not middleware.",
            )
        assert result["accepted"] is True
        mock.start_refine_control.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_rejected(self) -> None:
        envelope = {
            "accepted": False,
            "reason": "CO1 would no longer be satisfied.",
            "per_co": {"CO1": {"satisfied": False, "reasoning": "Weakened."}},
        }
        mock = _mock_client()
        mock.start_refine_control = AsyncMock(return_value={"job_id": "job-refine"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await refine_control(
                server_version="0", model_id="tm-001", control_id="CTRL-01", ctx=ctx,
                description="Weaker description.",
                justification="Trying to weaken the control.",
            )
        assert result["accepted"] is False
        assert "CO1" in result["per_co"]

    @pytest.mark.asyncio
    async def test_empty_description_and_findings(self) -> None:
        with pytest.raises(ToolError, match="Either description or codebase_findings is required"):
            await refine_control(server_version="0", model_id="tm-001", control_id="CTRL-01", ctx=_mock_ctx(), description="  ", justification="Some justification here.")

    @pytest.mark.asyncio
    async def test_short_justification(self) -> None:
        with pytest.raises(ToolError, match="justification must be at least 10"):
            await refine_control(server_version="0", model_id="tm-001", control_id="CTRL-01", ctx=_mock_ctx(), description="New desc.", justification="Short")


class TestRemapControl:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await remap_control(
                server_version="0", model_id="tm-001", control_id="CTRL-01",
                co_ids="CO1, CO3",
                change_reason="Restore mappings after v1->v2 renumber",
            )
        assert "control" in result
        mock.remap_control.assert_awaited_once()
        args = mock.remap_control.await_args
        assert args.args[2] == ["CO1", "CO3"]

    @pytest.mark.asyncio
    async def test_empty_co_ids_rejected(self) -> None:
        with pytest.raises(ToolError, match="at least one CO ID"):
            await remap_control(
                server_version="0", model_id="tm-001", control_id="CTRL-01",
                co_ids="",
                change_reason="Any valid change reason here.",
            )

    @pytest.mark.asyncio
    async def test_short_change_reason_rejected(self) -> None:
        with pytest.raises(ToolError, match="at least 10"):
            await remap_control(
                server_version="0", model_id="tm-001", control_id="CTRL-01",
                co_ids="CO1",
                change_reason="short",
            )


class TestRestoreAssetAttacker:
    @pytest.mark.asyncio
    async def test_restore_asset(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await restore_entity(
                server_version="0", model_id="tm-001",
                entity_type="asset", entity_id="A1",
            )
        assert result["deleted"] is False
        mock.restore_asset.assert_awaited_once_with("tm-001", "A1")

    @pytest.mark.asyncio
    async def test_restore_attacker(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await restore_entity(
                server_version="0", model_id="tm-001",
                entity_type="attacker", entity_id="T1",
            )
        assert result["deleted"] is False
        mock.restore_attacker.assert_awaited_once_with("tm-001", "T1")


class TestReevaluateThreatModelFactors:
    """The bulk factor re-eval tool wraps a single backend POST. It
    must (a) appear in the server's registered tool list, (b) pass
    the model_id and optional change_reason through verbatim, and
    (c) translate client errors via the `_api_error` convention."""

    @pytest.mark.asyncio
    async def test_tool_is_registered(self) -> None:
        tool = await server.mcp.get_tool("reevaluate_threat_model_factors")
        assert tool is not None
        assert tool.name == "reevaluate_threat_model_factors"

    @pytest.mark.asyncio
    async def test_success_returns_envelope(self) -> None:
        envelope = {
            "model_id": "tm-001",
            "assets_reevaluated": 2,
            "attackers_reevaluated": 1,
            "deltas": {"assets": [{"id": "A1"}], "attackers": [{"id": "T1"}]},
            "failed_entities": [],
        }
        mock = _mock_client()
        mock.start_reevaluate_factors = AsyncMock(return_value={"job_id": "job-reeval"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await reevaluate_threat_model_factors(
                server_version="0", model_id="tm-001", ctx=ctx,
            )
        # The job result (the envelope) is returned, after polling.
        assert result["assets_reevaluated"] == 2
        assert result["attackers_reevaluated"] == 1
        assert result["deltas"]["assets"][0]["id"] == "A1"
        mock.start_reevaluate_factors.assert_awaited_once_with("tm-001", change_reason=None)

    @pytest.mark.asyncio
    async def test_change_reason_threaded_through(self) -> None:
        mock = _mock_client()
        mock.start_reevaluate_factors = AsyncMock(return_value={"job_id": "job-reeval"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {}})
        ctx = _mock_ctx()
        with _patch_client(mock):
            await reevaluate_threat_model_factors(
                server_version="0", model_id="tm-001", ctx=ctx,
                change_reason="Re-eval after refinement bug fix v0.39.0",
            )
        mock.start_reevaluate_factors.assert_awaited_once_with(
            "tm-001", change_reason="Re-eval after refinement bug fix v0.39.0",
        )

    @pytest.mark.asyncio
    async def test_client_error_wrapped_as_tool_error(self) -> None:
        import httpx
        request = httpx.Request("POST", "https://api/factors/reevaluate-job")
        response = httpx.Response(
            503, request=request,
            json={"detail": "LLM evaluator unreachable"},
        )
        mock = _mock_client()
        mock.start_reevaluate_factors = AsyncMock(side_effect=httpx.HTTPStatusError(
            "503 Service Unavailable", request=request, response=response,
        ))
        ctx = _mock_ctx()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="LLM evaluator unreachable"):
                await reevaluate_threat_model_factors(
                    server_version="0", model_id="tm-001", ctx=ctx,
                )


class TestRevalidateEntities:
    @pytest.mark.asyncio
    async def test_tool_is_registered(self) -> None:
        tool = await server.mcp.get_tool("revalidate_entity_quality")
        assert tool is not None
        assert tool.name == "revalidate_entity_quality"

    @pytest.mark.asyncio
    async def test_success_returns_envelope(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await revalidate_entity_quality(
                server_version="0", model_id="tm-001",
            )
        assert result["accepted"] is True
        assert result["queued"] == 3
        assert result["model"]["id"] == "tm-001"
        mock.revalidate_entities.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_client_error_wrapped_as_tool_error(self) -> None:
        import httpx
        request = httpx.Request("POST", "https://api/revalidate-entities")
        response = httpx.Response(
            404, request=request, json={"detail": "Model not found"},
        )
        mock = _mock_client(revalidate_entities=AsyncMock(
            side_effect=httpx.HTTPStatusError(
                "404 Not Found", request=request, response=response,
            ),
        ))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="Model not found"):
                await revalidate_entity_quality(
                    server_version="0", model_id="tm-001",
                )


class TestAddEvidence:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await edit_evidence(server_version="0", model_id="tm-001", control_id="CTRL-01", action="add", type="code", label="bcrypt usage")
        assert result["evidence_count"] == 2
        mock.add_evidence.assert_awaited_once_with("tm-001", "CTRL-01", "code", "bcrypt usage", "")
        mock.remove_evidence.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_label(self) -> None:
        with pytest.raises(ToolError, match="label is required"):
            await edit_evidence(server_version="0", model_id="tm-001", control_id="CTRL-01", action="add", type="code", label="  ")


class TestRemoveEvidence:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await edit_evidence(server_version="0", model_id="tm-001", control_id="CTRL-01", action="remove", evidence_index=0)
        assert result["evidence_count"] == 0
        mock.remove_evidence.assert_awaited_once_with("tm-001", "CTRL-01", 0)
        mock.add_evidence.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_an_unknown_action_is_refused(self) -> None:
        with pytest.raises(ToolError, match="action must be"):
            await edit_evidence(server_version="0", model_id="tm-001", control_id="CTRL-01", action="replace")


class TestImportControls:
    def _import_mock(self):
        """A client mock wired for the preview-job -> build -> confirm flow."""
        from mipiti_mcp.client import MipitiClient
        from mipiti_mcp.types import ImportConfirmResult
        mock = _mock_client()
        mock.start_import_preview = AsyncMock(return_value={"job_id": "job-imp"})
        # The preview job result (parse/map/dedup) is delivered via get_operation.
        mock.get_operation = AsyncMock(return_value={
            "status": "completed",
            "result": {
                "parsed": [{"description": "Encrypt data at rest", "co_ids": ["CO-1"]}],
                "mappings": [], "duplicates": [], "source_label": "",
            },
        })
        mock.build_import_controls = MipitiClient.build_import_controls  # real staticmethod
        mock.import_confirm = AsyncMock(return_value=ImportConfirmResult(imported=1, controls=[]))
        return mock

    @pytest.mark.asyncio
    async def test_success_after_elicited_confirm(self) -> None:
        from types import SimpleNamespace
        mock = self._import_mock()
        ctx = _mock_ctx()
        ctx.elicit = AsyncMock(return_value=SimpleNamespace(action="accept", data="Apply import"))
        with _patch_client(mock):
            result = await import_controls(
                server_version="0", model_id="tm-001", ctx=ctx, free_text="Encrypt data at rest",
            )
        assert result["imported"] == 1
        mock.import_confirm.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_cancelled_when_user_declines(self) -> None:
        from types import SimpleNamespace
        mock = self._import_mock()
        ctx = _mock_ctx()
        ctx.elicit = AsyncMock(return_value=SimpleNamespace(action="decline", data=None))
        with _patch_client(mock):
            result = await import_controls(
                server_version="0", model_id="tm-001", ctx=ctx, free_text="Encrypt data at rest",
            )
        assert result["imported"] == 0
        mock.import_confirm.assert_not_awaited()  # declined -> nothing saved

    @pytest.mark.asyncio
    async def test_proceeds_when_elicitation_unsupported(self) -> None:
        """Clients without elicitation: the agent-initiated import proceeds."""
        mock = self._import_mock()
        ctx = _mock_ctx()
        ctx.elicit = AsyncMock(side_effect=RuntimeError("elicitation not supported"))
        with _patch_client(mock):
            result = await import_controls(
                server_version="0", model_id="tm-001", ctx=ctx, free_text="Encrypt data at rest",
            )
        assert result["imported"] == 1
        mock.import_confirm.assert_awaited_once()


class TestDeleteControl:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await delete_control(server_version="0", model_id="tm-001", control_id="CTRL-01", reason="Duplicate")
        assert result["deleted"] is True


class TestCheckControlGaps:
    @pytest.mark.asyncio
    async def test_with_backend_job(self) -> None:
        mock = _mock_client()
        mock.get_operation = AsyncMock(return_value={
            "status": "completed",
            "result": {"gaps": [], "gap_count": 0},
        })
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await check_control_gaps(server_version="0", model_id="tm-001", ctx=ctx)
        assert result["gap_count"] == 0
        mock.get_operation.assert_awaited_once_with("job_gaps")


# ------------------------------------------------------------------
# Control Objectives & Assurance
# ------------------------------------------------------------------


class TestGetControlObjectives:
    @pytest.mark.asyncio
    async def test_basic(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_control_objectives(server_version="0", model_id="tm-001")
        assert result["total"] == 1


class TestAssessModel:
    @pytest.mark.asyncio
    async def test_basic(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await assess_model(server_version="0", model_id="tm-001")
        assert result["mitigated"] == 1


class TestGetReviewQueue:
    @pytest.mark.asyncio
    async def test_basic(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_review_queue(server_version="0")
        assert "items" in result


# ------------------------------------------------------------------
# Assets & Attackers
# ------------------------------------------------------------------


class TestAddAsset:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        """Normal create: the job result envelope is
        {"model": ..., "controls_carried": ...}."""
        mock = _mock_client()
        mock.start_add_asset = AsyncMock(return_value={"job_id": "job-add-asset"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "assets": [{"id": "A3"}]},
            "controls_carried": 0, "controls_orphaned": 0,
        }})
        with _patch_client(mock):
            result = await add_asset(
                server_version="0", model_id="tm-001", name="Session Store",
                ctx=_mock_ctx(),
            )
        assert "model" in result
        assert result["controls_carried"] == 0
        mock.start_add_asset.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_auto_restore_response_surfaced(self) -> None:
        """When the backend classifies the proposed asset as the same
        entity as a soft-deleted one, it auto-restores and returns
        `auto_restored: True`, `restored_asset_id`, and
        `discarded_fields`. The MCP tool must pass all of those
        through so the agent knows the call wasn't a fresh create
        AND can reapply non-identity proposed values if appropriate."""
        mock = _mock_client()
        mock.start_add_asset = AsyncMock(return_value={"job_id": "job-add-asset"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "assets": [{"id": "A-04"}]},
            "controls_carried": 2,
            "controls_orphaned": 0,
            "auto_restored": True,
            "restored_asset_id": "A-04",
            "reason": "Proposed asset matched soft-deleted A-04; restored it.",
            "discarded_fields": [
                {"field": "notes", "proposed_value": "extra context",
                 "preserved_value": "", "identity_bearing": False,
                 "reason": "Restored asset keeps archived notes."},
            ],
        }})
        with _patch_client(mock):
            result = await add_asset(
                server_version="0", model_id="tm-001",
                name="OIDC Token", notes="extra context", ctx=_mock_ctx(),
            )
        assert result["auto_restored"] is True
        assert result["restored_asset_id"] == "A-04"
        # Agent needs the discarded fields to decide whether to reapply.
        assert len(result["discarded_fields"]) == 1
        assert result["discarded_fields"][0]["field"] == "notes"
        assert result["discarded_fields"][0]["identity_bearing"] is False

    @pytest.mark.asyncio
    async def test_add_asset_invalid_response_raises_502(self) -> None:
        """Distinct from 503 (evaluator down), 502 means the evaluator
        responded but output was malformed. Agent's retry profile
        differs: retry-same-prompt for 502, retry-with-backoff for 503."""
        import httpx
        err = httpx.HTTPStatusError(
            "502 Bad Gateway",
            request=httpx.Request("POST", "http://test"),
            response=httpx.Response(502, json={
                "detail": "Asset restore-candidate evaluator returned malformed output.",
            }),
        )
        mock = _mock_client()
        mock.start_add_asset = AsyncMock(side_effect=err)
        with _patch_client(mock), pytest.raises(ToolError):
            await add_asset(
                server_version="0", model_id="tm-001", name="X", ctx=_mock_ctx(),
            )

    @pytest.mark.asyncio
    async def test_similar_verdict_rejected_with_suggestion(self) -> None:
        """When the LLM classifies as `similar` (might be the same but
        not confident), the job result is {accepted: False, ...}.
        Tool passes the structured rejection through."""
        mock = _mock_client()
        mock.start_add_asset = AsyncMock(return_value={"job_id": "job-add-asset"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "accepted": False,
            "classification": "similar",
            "candidate_restore_id": "A-04",
            "reason": "Names match but descriptions diverge.",
            "suggestion": "Call restore_asset, or re-submit with a distinctive description.",
        }})
        with _patch_client(mock):
            result = await add_asset(
                server_version="0", model_id="tm-001", name="OIDC Token",
                ctx=_mock_ctx(),
            )
        assert result["accepted"] is False
        assert result["classification"] == "similar"
        assert result["candidate_restore_id"] == "A-04"
        assert "restore_asset" in result["suggestion"]

    @pytest.mark.asyncio
    async def test_llm_unavailable_raises_tool_error(self) -> None:
        """503 from the backend (LLM evaluator down) surfaces as a
        tool error that agents can retry."""
        import httpx
        err = httpx.HTTPStatusError(
            "503 Service Unavailable",
            request=httpx.Request("POST", "http://test"),
            response=httpx.Response(503, json={
                "detail": "Asset restore-candidate evaluator unavailable.",
            }),
        )
        mock = _mock_client()
        mock.start_add_asset = AsyncMock(side_effect=err)
        with _patch_client(mock), pytest.raises(ToolError):
            await add_asset(
                server_version="0", model_id="tm-001", name="OIDC Token",
                ctx=_mock_ctx(),
            )


class TestEditAsset:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        mock.start_edit_asset = AsyncMock(return_value={"job_id": "job-edit-asset"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "assets": [{"id": "A1"}]},
            "controls_carried": 0, "controls_orphaned": 0,
        }})
        with _patch_client(mock):
            result = await edit_asset(
                server_version="0", model_id="tm-001", asset_id="A1",
                name="Updated", ctx=_mock_ctx(),
            )
        assert "model" in result

    @pytest.mark.asyncio
    async def test_semantic_rejection_surfaced(self) -> None:
        """When the LLM classifies the edit as `replace` or
        `ambiguous`, the job result is a structured rejection. Tool
        passes it through so the agent can act."""
        mock = _mock_client()
        mock.start_edit_asset = AsyncMock(return_value={"job_id": "job-edit-asset"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "accepted": False,
            "classification": "replace",
            "reason": "Rename changes semantic identity.",
            "per_field": {"name": "Card Data -> Audit Log is a different asset"},
            "suggestion": "Soft-delete + add new.",
        }})
        with _patch_client(mock):
            result = await edit_asset(
                server_version="0", model_id="tm-001", asset_id="A1",
                name="Audit Log", ctx=_mock_ctx(),
            )
        assert result["accepted"] is False
        assert result["classification"] == "replace"
        assert "per_field" in result

    @pytest.mark.asyncio
    async def test_llm_unavailable_raises_tool_error(self) -> None:
        import httpx
        err = httpx.HTTPStatusError(
            "503 Service Unavailable",
            request=httpx.Request("PUT", "http://test"),
            response=httpx.Response(503, json={
                "detail": "Asset semantic-preservation evaluator unavailable.",
            }),
        )
        mock = _mock_client()
        mock.start_edit_asset = AsyncMock(side_effect=err)
        with _patch_client(mock), pytest.raises(ToolError):
            await edit_asset(
                server_version="0", model_id="tm-001", asset_id="A1",
                name="Renamed", ctx=_mock_ctx(),
            )


class TestRemoveAsset:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        """Soft-delete as a job: asset stays in model with deleted=True."""
        mock = _mock_client()
        mock.start_remove_entity = AsyncMock(return_value={"job_id": "job-remove"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "assets": [{"id": "A1", "deleted": True}]}}})
        with _patch_client(mock):
            result = await remove_entity(
                server_version="0", model_id="tm-001",
                entity_type="asset", entity_id="A1", ctx=_mock_ctx(),
            )
        assert "model" in result
        mock.start_remove_entity.assert_awaited_once_with("tm-001", "asset", "A1")
        mock.get_operation.assert_awaited_once_with("job-remove")


class TestAddAttacker:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        mock.start_add_attacker = AsyncMock(return_value={"job_id": "job-add-attacker"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "attackers": [{"id": "T2"}]},
            "controls_carried": 0, "controls_orphaned": 0,
        }})
        with _patch_client(mock):
            result = await add_attacker(
                server_version="0", model_id="tm-001", capability="Phishing",
                ctx=_mock_ctx(),
            )
        assert "model" in result
        mock.start_add_attacker.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_auto_restore_response_surfaced(self) -> None:
        mock = _mock_client()
        mock.start_add_attacker = AsyncMock(return_value={"job_id": "job-add-attacker"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "attackers": [{"id": "T-03"}]},
            "controls_carried": 1,
            "controls_orphaned": 0,
            "auto_restored": True,
            "restored_attacker_id": "T-03",
            "reason": "Matched soft-deleted T-03.",
        }})
        with _patch_client(mock):
            result = await add_attacker(
                server_version="0", model_id="tm-001", capability="Supply chain",
                ctx=_mock_ctx(),
            )
        assert result["auto_restored"] is True
        assert result["restored_attacker_id"] == "T-03"

    @pytest.mark.asyncio
    async def test_similar_verdict_rejected(self) -> None:
        mock = _mock_client()
        mock.start_add_attacker = AsyncMock(return_value={"job_id": "job-add-attacker"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "accepted": False,
            "classification": "similar",
            "candidate_restore_id": "T-03",
            "reason": "Capability close but archetype differs.",
            "suggestion": "Call restore_attacker(T-03) or distinguish the new one.",
        }})
        with _patch_client(mock):
            result = await add_attacker(
                server_version="0", model_id="tm-001", capability="Supply chain",
                ctx=_mock_ctx(),
            )
        assert result["accepted"] is False
        assert result["classification"] == "similar"


class TestEditAttacker:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        mock.start_edit_attacker = AsyncMock(return_value={"job_id": "job-edit-attacker"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "attackers": [{"id": "T1"}]},
            "controls_carried": 0, "controls_orphaned": 0,
        }})
        with _patch_client(mock):
            result = await edit_attacker(
                server_version="0", model_id="tm-001", attacker_id="T1",
                capability="Updated", ctx=_mock_ctx(),
            )
        assert "model" in result

    @pytest.mark.asyncio
    async def test_forwards_attest_position(self) -> None:
        mock = _mock_client()
        mock.start_edit_attacker = AsyncMock(return_value={"job_id": "job-edit-attacker"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "attackers": [{"id": "T1"}]},
        }})
        with _patch_client(mock):
            await edit_attacker(
                server_version="0", model_id="tm-001", attacker_id="T1",
                attest_position=True, ctx=_mock_ctx(),
            )
        mock.start_edit_attacker.assert_awaited_once()
        assert mock.start_edit_attacker.await_args.kwargs.get("attest_position") is True

    @pytest.mark.asyncio
    async def test_semantic_rejection_surfaced(self) -> None:
        mock = _mock_client()
        mock.start_edit_attacker = AsyncMock(return_value={"job_id": "job-edit-attacker"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "accepted": False,
            "classification": "replace",
            "reason": "Archetype change is a different adversary.",
            "per_field": {"archetype": "Unauthenticated -> Supply chain"},
            "suggestion": "Soft-delete + add new.",
        }})
        with _patch_client(mock):
            result = await edit_attacker(
                server_version="0", model_id="tm-001", attacker_id="T1",
                archetype="Supply chain", ctx=_mock_ctx(),
            )
        assert result["accepted"] is False
        assert result["classification"] == "replace"


class TestRemoveAttacker:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        mock.start_remove_entity = AsyncMock(return_value={"job_id": "job-remove"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": {
            "model": {"id": "tm-001", "attackers": []}}})
        with _patch_client(mock):
            result = await remove_entity(
                server_version="0", model_id="tm-001",
                entity_type="attacker", entity_id="T1", ctx=_mock_ctx(),
            )
        assert "model" in result
        mock.start_remove_entity.assert_awaited_once_with("tm-001", "attacker", "T1")

    @pytest.mark.asyncio
    async def test_a_refused_removal_fails_with_its_reason(self) -> None:
        mock = _mock_client()
        mock.start_remove_entity = AsyncMock(return_value={"job_id": "job-remove"})
        mock.get_operation = AsyncMock(return_value={
            "status": "failed", "error": "Cannot delete the last live attacker."})
        with _patch_client(mock):
            with pytest.raises(ToolError, match="last live attacker"):
                await remove_entity(
                    server_version="0", model_id="tm-001",
                    entity_type="attacker", entity_id="T1", ctx=_mock_ctx(),
                )

    @pytest.mark.asyncio
    async def test_an_unknown_type_is_refused_before_the_job(self) -> None:
        mock = _mock_client()
        mock.start_remove_entity = AsyncMock()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="Unsupported entity_type"):
                await remove_entity(
                    server_version="0", model_id="tm-001",
                    entity_type="control", entity_id="C1", ctx=_mock_ctx(),
                )
        mock.start_remove_entity.assert_not_awaited()


# ------------------------------------------------------------------
# Compliance
# ------------------------------------------------------------------


class TestListComplianceFrameworks:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_compliance_frameworks(server_version="0")
        assert len(result["frameworks"]) == 1


class TestSelectComplianceFrameworks:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await select_compliance_frameworks(server_version="0", scope="model", scope_id="tm-001", framework_ids="owasp-asvs")
        assert result["selected"] == 1


class TestGetComplianceReport:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_compliance_report(server_version="0", scope="model", scope_id="tm-001", framework_id="owasp-asvs")
        assert result["coverage"] == 0.8


class TestMapControlToRequirement:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await map_control_to_requirement(
                server_version="0", model_id="tm-001", framework_id="owasp-asvs",
                requirement_id="V2.1.1", control_id="CTRL-01",
            )
        assert result["mapped"] is True


class TestAutoMapControls:
    @pytest.mark.asyncio
    async def test_with_backend_job(self) -> None:
        """Backend returns job_id, tool polls until completion."""
        mock = _mock_client()
        mock.get_operation = AsyncMock(return_value={
            "status": "completed",
            "result": {"mappings_created": 9, "controls_mapped": 5, "controls_total": 12},
        })
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await auto_map_controls(server_version="0", model_id="tm-001", framework_id="owasp-asvs", ctx=ctx)
        assert result["mappings_created"] == 9
        mock.get_operation.assert_awaited_once_with("job_automap")

    @pytest.mark.asyncio
    async def test_sync_response(self) -> None:
        """Backend returns result directly (e.g. all already mapped)."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"mappings_created": 0, "controls_mapped": 0, "controls_total": 5}))
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await auto_map_controls(server_version="0", model_id="tm-001", framework_id="owasp-asvs", ctx=ctx)
        assert result["controls_total"] == 5


class TestAutoRemediate:
    @pytest.mark.asyncio
    async def test_with_backend_job(self) -> None:
        mock = _mock_client(auto_remediate=AsyncMock(return_value={"job_id": "job_rem"}))
        mock.get_operation = AsyncMock(return_value={
            "status": "completed",
            "result": {"coverage": 0.95},
        })
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await auto_remediate_compliance(server_version="0", model_id="tm-001", framework_id="owasp-asvs", ctx=ctx)
        assert result["coverage"] == 0.95


class TestAwaitBackendJob:
    @pytest.mark.asyncio
    async def test_failure(self) -> None:
        """Backend job fails — ToolError raised with error message."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_fail"}))
        mock.get_operation = AsyncMock(return_value={
            "status": "failed",
            "error": "LLM rate limit exceeded",
        })
        ctx = _mock_ctx()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="LLM rate limit exceeded"):
                await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

    @pytest.mark.asyncio
    async def test_timeout(self) -> None:
        """Backend job never completes — ToolError raised after timeout."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_hang"}))
        mock.get_operation = AsyncMock(return_value={
            "status": "running",
            "poll_after_seconds": 0,
        })
        ctx = _mock_ctx()
        # Make time.monotonic() jump past deadline on second call
        monotonic_values = iter([0, 0, 999])
        with _patch_client(mock), patch("mipiti_mcp.server.time") as mock_time:
            mock_time.monotonic = lambda: next(monotonic_values)
            with pytest.raises(ToolError, match="timed out"):
                await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

    @pytest.mark.asyncio
    async def test_client_disconnect_aborts_polling(self) -> None:
        """Client disconnects mid-poll — ToolError raised, no further polling."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_disconnect"}))
        mock.get_operation = AsyncMock(return_value={"status": "running", "poll_after_seconds": 0})
        ctx = _mock_ctx()

        fake_request = AsyncMock()
        fake_request.is_disconnected = AsyncMock(return_value=True)

        with _patch_client(mock), patch(
            "fastmcp.server.dependencies.get_http_request", return_value=fake_request
        ):
            with pytest.raises(ToolError, match="Client disconnected"):
                await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        # Verify we did NOT keep polling — at most one get_operation call (the disconnect
        # check happens at the top of the loop, before the operation poll).
        assert mock.get_operation.await_count == 0

    @pytest.mark.asyncio
    async def test_stdio_no_http_request_polls_normally(self) -> None:
        """stdio transport — no HTTP request — polling proceeds normally without disconnect check."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_stdio"}))
        mock.get_operation = AsyncMock(return_value={
            "status": "completed",
            "result": {"mappings_created": 3, "controls_mapped": 2, "controls_total": 5},
        })
        ctx = _mock_ctx()

        with _patch_client(mock), patch(
            "fastmcp.server.dependencies.get_http_request",
            side_effect=RuntimeError("No active HTTP request found."),
        ):
            result = await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        assert result["mappings_created"] == 3
        mock.get_operation.assert_awaited_once_with("job_stdio")

    @pytest.mark.asyncio
    async def test_is_disconnected_raises_treated_as_connected(self) -> None:
        """is_disconnected() raises an exception — treat as still-connected (no false positive)."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_robust"}))
        mock.get_operation = AsyncMock(return_value={
            "status": "completed",
            "result": {"mappings_created": 1, "controls_mapped": 1, "controls_total": 1},
        })
        ctx = _mock_ctx()

        fake_request = AsyncMock()
        fake_request.is_disconnected = AsyncMock(side_effect=RuntimeError("transport in unusual state"))

        with _patch_client(mock), patch(
            "fastmcp.server.dependencies.get_http_request", return_value=fake_request
        ):
            result = await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        assert result["controls_total"] == 1
        mock.get_operation.assert_awaited_once_with("job_robust")

    # ----- Progress monotonicity & total-constancy (MCP invariants) -----
    #
    # These tests drive _await_backend_job through scripted get_operation
    # responses and assert on captured ctx.report_progress calls. We don't
    # mock _safe_report_progress — the guard-wrapper must stay in the path.

    @staticmethod
    def _script(responses: list[dict]) -> AsyncMock:
        """Build a get_operation mock that yields a scripted response sequence
        and then reports `completed` forever."""
        final = {"status": "completed", "result": {"mappings_created": 0, "controls_mapped": 0, "controls_total": 0}}
        it = iter(responses)

        async def _next(_job_id: str) -> dict:
            try:
                return next(it)
            except StopIteration:
                return final

        return AsyncMock(side_effect=_next)

    @pytest.mark.asyncio
    async def test_progress_numeric_happy_path(self) -> None:
        """Backend advertises (cur, tot): (1,5) -> (2,5) -> (3,5).

        Expect three emissions, current strictly increasing, total constant.
        """
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_p1"}))
        mock.get_operation = self._script([
            {"status": "running", "progress": "step 1", "progress_current": 1, "progress_total": 5, "poll_after_seconds": 0},
            {"status": "running", "progress": "step 2", "progress_current": 2, "progress_total": 5, "poll_after_seconds": 0},
            {"status": "running", "progress": "step 3", "progress_current": 3, "progress_total": 5, "poll_after_seconds": 0},
        ])
        ctx = _mock_ctx()
        with _patch_client(mock):
            await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        calls = ctx.report_progress.await_args_list
        assert len(calls) == 3
        # Signature: ctx.report_progress(progress, total, message=...)
        assert [c.args[0] for c in calls] == [1.0, 2.0, 3.0]
        assert [c.args[1] for c in calls] == [5.0, 5.0, 5.0]
        assert [c.kwargs["message"] for c in calls] == ["step 1", "step 2", "step 3"]

    @pytest.mark.asyncio
    async def test_progress_duplicate_poll_skipped(self) -> None:
        """Backend repeats (1,5): only one emission (second would violate strict increase)."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_p2"}))
        mock.get_operation = self._script([
            {"status": "running", "progress": "step 1", "progress_current": 1, "progress_total": 5, "poll_after_seconds": 0},
            {"status": "running", "progress": "step 1", "progress_current": 1, "progress_total": 5, "poll_after_seconds": 0},
        ])
        ctx = _mock_ctx()
        with _patch_client(mock):
            await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        calls = ctx.report_progress.await_args_list
        assert len(calls) == 1
        assert calls[0].args[:2] == (1.0, 5.0)

    @pytest.mark.asyncio
    async def test_progress_total_changes_midflight_skipped(self) -> None:
        """Phase shift: (3,5) -> (1,10). Second emission is SKIPPED, locked total wins.

        We don't fall back to indeterminate mode either — the bar freezes where
        it was until numerics align with the locked total again.
        """
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_p3"}))
        mock.get_operation = self._script([
            {"status": "running", "progress": "phase A", "progress_current": 3, "progress_total": 5, "poll_after_seconds": 0},
            {"status": "running", "progress": "phase B", "progress_current": 1, "progress_total": 10, "poll_after_seconds": 0},
        ])
        ctx = _mock_ctx()
        with _patch_client(mock):
            await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        calls = ctx.report_progress.await_args_list
        assert len(calls) == 1
        assert calls[0].args[:2] == (3.0, 5.0)

    @pytest.mark.asyncio
    async def test_progress_numerics_disappear_after_present(self) -> None:
        """(2,5) first, then numerics disappear leaving only message.

        Indeterminate-mode elif fires with incrementing poll_counter.
        """
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_p4"}))
        mock.get_operation = self._script([
            {"status": "running", "progress": "step 2", "progress_current": 2, "progress_total": 5, "poll_after_seconds": 0},
            {"status": "running", "progress": "still working", "poll_after_seconds": 0},
            {"status": "running", "progress": "still working more", "poll_after_seconds": 0},
        ])
        ctx = _mock_ctx()
        with _patch_client(mock):
            await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        calls = ctx.report_progress.await_args_list
        assert len(calls) == 3
        assert calls[0].args[:2] == (2.0, 5.0)
        # Indeterminate: total=None, poll_counter increments 1, 2
        assert calls[1].args == (1, None)
        assert calls[2].args == (2, None)
        assert calls[1].kwargs["message"] == "still working"
        assert calls[2].kwargs["message"] == "still working more"

    @pytest.mark.asyncio
    async def test_progress_indeterminate_only(self) -> None:
        """No numerics ever — only message strings. poll_counter 1, 2, 3 with total=None."""
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_p5"}))
        mock.get_operation = self._script([
            {"status": "running", "progress": "msg a", "poll_after_seconds": 0},
            {"status": "running", "progress": "msg b", "poll_after_seconds": 0},
            {"status": "running", "progress": "msg c", "poll_after_seconds": 0},
        ])
        ctx = _mock_ctx()
        with _patch_client(mock):
            await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        calls = ctx.report_progress.await_args_list
        assert len(calls) == 3
        assert [c.args for c in calls] == [(1, None), (2, None), (3, None)]
        assert [c.kwargs["message"] for c in calls] == ["msg a", "msg b", "msg c"]

    @pytest.mark.asyncio
    async def test_progress_empty_poll_no_emission(self) -> None:
        """Poll with no numerics and no message: no emission that poll.

        Preserves the pre-fix behavior of never emitting on empty payloads.
        """
        mock = _mock_client(auto_map_controls=AsyncMock(return_value={"job_id": "job_p6"}))
        mock.get_operation = self._script([
            {"status": "running", "poll_after_seconds": 0},
            {"status": "running", "poll_after_seconds": 0},
        ])
        ctx = _mock_ctx()
        with _patch_client(mock):
            await auto_map_controls(server_version="0", model_id="tm-001", framework_id="f1", ctx=ctx)

        assert ctx.report_progress.await_count == 0


# ------------------------------------------------------------------
# Assertions & Verification
# ------------------------------------------------------------------


class TestSubmitAssertions:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await submit_assertions(
                server_version="0", model_id="tm-001", control_id="CTRL-01",
                assertions_json=json.dumps([{"type": "file_exists", "params": {"file": "auth.py"}}]),
            )
        assert result["count"] == 2

    @pytest.mark.asyncio
    async def test_bad_json(self) -> None:
        with pytest.raises(ToolError, match="assertions_json must be valid JSON"):
            await submit_assertions(server_version="0", model_id="tm-001", control_id="CTRL-01", assertions_json="not-json")


class TestListAssertions:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_assertions(server_version="0", model_id="tm-001", control_id="CTRL-01")
        assert "assertions" in result


class TestDeleteAssertion:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await delete_assertion(server_version="0", model_id="tm-001", control_id="CTRL-01", assertion_id="a-1")
        assert result["deleted"] is True


class TestGetVerificationReport:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_verification_report(server_version="0", model_id="tm-001")
        assert result["tier1_pass"] == 3


# ------------------------------------------------------------------
# Findings
# ------------------------------------------------------------------


class TestSubmitFindings:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await submit_findings(
                server_version="0", model_id="tm-001",
                findings_json=json.dumps([{"control_id": "CTRL-01", "title": "Missing encryption"}]),
            )
        assert result["count"] == 1

    @pytest.mark.asyncio
    async def test_bad_json(self) -> None:
        with pytest.raises(ToolError, match="findings_json must be valid JSON"):
            await submit_findings(server_version="0", model_id="tm-001", findings_json="not-json")


class TestListFindings:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_findings(server_version="0", model_id="tm-001")
        assert "findings" in result


class TestUpdateFinding:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await update_finding(server_version="0", model_id="tm-001", finding_id="f1", status="acknowledged")
        assert result["status"] == "acknowledged"


# ------------------------------------------------------------------
# Scan Prompt
# ------------------------------------------------------------------


class TestGetScanPrompt:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_scan_prompt(server_version="0", model_id="tm-001")
        assert "prompt" in result




# ------------------------------------------------------------------
# Control Assumption Groups
# ------------------------------------------------------------------


class TestGetControlAssumptionGroups:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_control_assumption_groups(
                server_version="0", model_id="tm-001", control_id="CTRL-01",
            )
        assert result["control_id"] == "CTRL-01"
        assert "1" in result["groups"]
        assert result["groups"]["1"][0]["id"] == "AS1"


class TestSetControlAssumptionGroups:
    @pytest.mark.asyncio
    async def test_single_group_single_member(self) -> None:
        envelope = {
            "control_id": "CTRL-01",
            "assumption_groups": {"1": ["AS1"]},
            "justification": "AWS KMS handles this control.",
        }
        mock = _mock_client()
        mock.start_set_control_assumption_groups = AsyncMock(return_value={"job_id": "job-asg"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await set_control_assumption_groups(
                server_version="0",
                model_id="tm-001",
                control_id="CTRL-01",
                groups='{"1": ["AS1"]}',
                ctx=ctx,
                justification="AWS KMS handles this control.",
            )
        assert result["assumption_groups"] == {"1": ["AS1"]}

    @pytest.mark.asyncio
    async def test_compound_and_multi_group(self) -> None:
        envelope = {
            "control_id": "CTRL-01",
            "assumption_groups": {"1": ["AS1", "AS2"], "2": ["AS3"]},
            "justification": "Either KMS+review or HSM.",
        }
        mock = _mock_client()
        mock.start_set_control_assumption_groups = AsyncMock(return_value={"job_id": "job-asg"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await set_control_assumption_groups(
                server_version="0",
                model_id="tm-001",
                control_id="CTRL-01",
                groups='{"1": ["AS1", "AS2"], "2": ["AS3"]}',
                ctx=ctx,
                justification="Either KMS+review or HSM.",
            )
        assert result["assumption_groups"] == {"1": ["AS1", "AS2"], "2": ["AS3"]}
        # Confirm the parsed dict was forwarded to the client (not the raw string)
        mock.start_set_control_assumption_groups.assert_awaited_once()
        call_args = mock.start_set_control_assumption_groups.call_args
        assert call_args.args[2] == {"1": ["AS1", "AS2"], "2": ["AS3"]}

    @pytest.mark.asyncio
    async def test_empty_groups_clears(self) -> None:
        envelope = {
            "control_id": "CTRL-01",
            "assumption_groups": {},
            "justification": "",
        }
        mock = _mock_client()
        mock.start_set_control_assumption_groups = AsyncMock(return_value={"job_id": "job-asg"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        ctx = _mock_ctx()
        with _patch_client(mock):
            # Empty groups: justification length check is bypassed.
            result = await set_control_assumption_groups(
                server_version="0",
                model_id="tm-001",
                control_id="CTRL-01",
                groups="{}",
                ctx=ctx,
            )
        assert result["assumption_groups"] == {}

    @pytest.mark.asyncio
    async def test_invalid_json_rejected(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="valid JSON"):
                await set_control_assumption_groups(
                    server_version="0",
                    model_id="tm-001",
                    control_id="CTRL-01",
                    groups="not-json",
                    ctx=_mock_ctx(),
                    justification="long enough justification",
                )

    @pytest.mark.asyncio
    async def test_groups_not_object_rejected(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="JSON object"):
                await set_control_assumption_groups(
                    server_version="0",
                    model_id="tm-001",
                    control_id="CTRL-01",
                    groups='["AS1"]',
                    ctx=_mock_ctx(),
                    justification="long enough justification",
                )

    @pytest.mark.asyncio
    async def test_short_justification_rejected_when_setting(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="justification"):
                await set_control_assumption_groups(
                    server_version="0",
                    model_id="tm-001",
                    control_id="CTRL-01",
                    groups='{"1": ["AS1"]}',
                    ctx=_mock_ctx(),
                    justification="too short",
                )


# ------------------------------------------------------------------
# Per-entity GET tools + co_id filters
# ------------------------------------------------------------------


class TestPerIdGets:
    @pytest.mark.asyncio
    async def test_get_control_objective(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_control_objectives(
                server_version="0", model_id="tm-001", co_id="CO3",
            )
        assert result["control_objective"]["id"] == "CO3"
        assert result["reachability_verdict"]["kind"] == "indeterminate"
        mock.get_control_objective.assert_awaited_once_with("tm-001", "CO3")

    @pytest.mark.asyncio
    async def test_get_asset(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_entity(
                server_version="0", model_id="tm-001",
                entity_type="asset", entity_id="A1",
            )
        assert result["asset"]["id"] == "A1"

    @pytest.mark.asyncio
    async def test_get_attacker(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_entity(
                server_version="0", model_id="tm-001",
                entity_type="attacker", entity_id="T1",
            )
        assert result["attacker"]["id"] == "T1"

    @pytest.mark.asyncio
    async def test_get_component(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_entity(
                server_version="0", model_id="tm-001",
                entity_type="component", entity_id="C1",
            )
        assert result["component"]["id"] == "C1"

    @pytest.mark.asyncio
    async def test_get_trust_boundary(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_entity(
                server_version="0", model_id="tm-001",
                entity_type="trust_boundary", entity_id="TB1",
            )
        assert result["trust_boundary"]["id"] == "TB1"
        assert "Network" in result["trust_boundary"]["passes"]

    @pytest.mark.asyncio
    async def test_add_trust_boundary_forwards_sealed(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await add_trust_boundary(
                server_version="0", model_id="tm-001",
                description="Air-gapped enclave", sealed=True,
            )
        mock.add_trust_boundary.assert_awaited_once()
        assert mock.add_trust_boundary.await_args.kwargs.get("sealed") is True

    @pytest.mark.asyncio
    async def test_edit_trust_boundary_forwards_sealed(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await edit_trust_boundary(
                server_version="0", model_id="tm-001", tb_id="TB1",
                sealed=True, change_reason="network-segmented; no lateral ingress",
            )
        mock.edit_trust_boundary.assert_awaited_once()
        kw = mock.edit_trust_boundary.await_args.kwargs
        assert kw.get("sealed") is True
        assert kw.get("change_reason") == "network-segmented; no lateral ingress"

    @pytest.mark.asyncio
    async def test_edit_trust_boundary_forwards_seal_source(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await edit_trust_boundary(
                server_version="0", model_id="tm-001", tb_id="TB1",
                seal_source="attested", change_reason="verified isolation",
            )
        mock.edit_trust_boundary.assert_awaited_once()
        kw = mock.edit_trust_boundary.await_args.kwargs
        assert kw.get("seal_source") == "attested"

    @pytest.mark.asyncio
    async def test_get_assumption(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_entity(
                server_version="0", model_id="tm-001",
                entity_type="assumption", entity_id="AS1",
            )
        assert result["assumption"]["id"] == "AS1"

    @pytest.mark.asyncio
    async def test_get_control(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                control_id="CTRL-01",
            )
        assert result["control"]["id"] == "CTRL-01"
        # Default version=0 maps to latest at the API layer.
        mock.get_control.assert_awaited_once_with("tm-001", "CTRL-01", version=0)


class TestCoIdFilters:
    @pytest.mark.asyncio
    async def test_reachability_co_id_passthrough(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_reachability_verdicts(
                server_version="0", model_id="tm-001", co_id="CO3",
            )
        mock.model_reachability_verdicts.assert_awaited_once_with("tm-001", co_id="CO3")

    @pytest.mark.asyncio
    async def test_reachability_no_co_id(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_reachability_verdicts(server_version="0", model_id="tm-001")
        mock.model_reachability_verdicts.assert_awaited_once_with("tm-001", co_id="")

    @pytest.mark.asyncio
    async def test_coherence_co_id_passthrough(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await model_coherence_report(
                server_version="0", model_id="tm-001", co_id="CO3",
            )
        mock.model_coherence_report.assert_awaited_once_with("tm-001", co_id="CO3")


# ------------------------------------------------------------------
# Findings / Risk aggregates
# ------------------------------------------------------------------


class TestGetFindingsRisks:
    @pytest.mark.asyncio
    async def test_returns_workspace_aggregate(self) -> None:
        """Workspace-scoped aggregate surfaces findings, risk
        acceptances, and at-risk COs in a single envelope."""
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_findings_risks(server_version="0")
        assert result["workspace_id"] == "ws-1"
        assert result["summary"]["open_findings"] == 1
        assert result["summary"]["at_risk_cos"] == 1
        assert len(result["findings"]) == 1
        assert len(result["risk_acceptances"]) == 1
        assert len(result["at_risk_cos"]) == 1
        assert result["at_risk_cos"][0]["risk_tier"] == "high"
        # No params forwarded — the endpoint is workspace-scoped.
        mock.get_findings_risks.assert_awaited_once_with()

    @pytest.mark.asyncio
    async def test_client_error_wrapped_as_tool_error(self) -> None:
        mock = _mock_client(
            get_findings_risks=AsyncMock(side_effect=RuntimeError("boom")),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_findings_risks(server_version="0")


class TestGetModelRiskView:
    @pytest.mark.asyncio
    async def test_returns_rows_for_model(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_risk_view(
                server_version="0", scope="model", scope_id="tm-001",
            )
        assert result["model_id"] == "tm-001"
        assert result["total"] == 1
        assert result["rows"][0]["co_id"] == "CO1"
        assert result["rows"][0]["risk_tier"] == "high"
        assert result["rows"][0]["open_findings"] == 1
        mock.get_model_risk_view.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_model_id_threaded_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_risk_view(
                server_version="0", scope="model", scope_id="tm-xyz",
            )
        mock.get_model_risk_view.assert_awaited_once_with("tm-xyz")


class TestListRiskAcceptances:
    @pytest.mark.asyncio
    async def test_wraps_list_in_items(self) -> None:
        """The client returns a bare list; _dump wraps it as
        ``{"items": [...]}`` for the FastMCP structured-content
        contract."""
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_risk_acceptances(
                server_version="0", model_id="tm-001",
            )
        assert "items" in result
        assert result["items"][0]["id"] == "RA-1"
        assert result["items"][0]["status"] == "active"
        assert result["items"][0]["owner"] == "Platform Team"
        mock.list_risk_acceptances.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_empty_list(self) -> None:
        mock = _mock_client(list_risk_acceptances=AsyncMock(return_value=[]))
        with _patch_client(mock):
            result = await list_risk_acceptances(
                server_version="0", model_id="tm-001",
            )
        assert result == {"items": []}

    @pytest.mark.asyncio
    async def test_client_error_wrapped_as_tool_error(self) -> None:
        mock = _mock_client(
            list_risk_acceptances=AsyncMock(side_effect=RuntimeError("boom")),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await list_risk_acceptances(
                    server_version="0", model_id="tm-001",
                )


# ------------------------------------------------------------------
# Composition (recursive-tree effective model)
# ------------------------------------------------------------------


# Flag-off response shapes — each composition endpoint returns this
# stable empty body when ``TREE_COMPOSITION_ENABLED`` is off on the
# backend. Asserting against these confirms the tool wrappers pass the
# disabled-state through without crashing or stripping ``flag_enabled``.
_FLAG_OFF_INDEX = {
    "model_id": "tm-001", "model_version": 0, "flag_enabled": False,
    "tree": {"parent_id": None, "ancestor_chain": [],
             "depth": 0, "child_ids": []},
    "counts": {
        "entities": {
            "trust_boundaries": {"own": 0, "inherited": 0},
            "components": {"own": 0, "inherited": 0},
            "assets": {"own": 0, "inherited": 0},
            "attackers": {"own": 0, "inherited": 0},
        },
        "control_objectives": {
            "total": 0, "live": 0, "covered": 0, "uncovered": 0,
            "indeterminate": 0,
            "by_origin": {"own": 0, "cross": 0, "inherited": 0},
        },
        "reconciliation_candidates": {"certain": 0, "heuristic": 0},
    },
    "warnings": [],
}
_FLAG_OFF_ENTITIES = {
    "model_id": "tm-001", "flag_enabled": False,
    "kinds": {"trust_boundaries": [], "components": [],
              "assets": [], "attackers": []},
}
_FLAG_OFF_COS = {
    "model_id": "tm-001", "flag_enabled": False,
    "control_objectives": [],
}
_FLAG_OFF_COVERAGE = {
    "model_id": "tm-001", "flag_enabled": False, "coverage": [],
}
_FLAG_OFF_REACHABILITY = {
    "model_id": "tm-001", "flag_enabled": False, "verdicts": [],
}
_FLAG_OFF_ATTACK_PATHS = {
    "model_id": "tm-001", "flag_enabled": False,
    "effective_paths": [],
    "lattice_positions": 0,
    "authored_paths": 0,
    "suggestions": {"missing_path": [], "dangling_path": []},
}
_FLAG_OFF_RECONCILIATION = {
    "model_id": "tm-001", "flag_enabled": False, "total": 0,
    "tiers": {"certain": 0, "heuristic": 0},
    "page": 1, "page_size": 50, "candidates": [],
}


def _http_404(method: str = "GET", url: str = "https://api/x") -> Exception:
    """Build an httpx.HTTPStatusError(404) so tests can drive the same
    error-wrapping path the production client raises on a missing model."""
    import httpx
    req = httpx.Request(method, url)
    resp = httpx.Response(404, request=req, json={"detail": "model not found"})
    return httpx.HTTPStatusError("404", request=req, response=resp)


def _http_error(
    status_code: int,
    detail: str,
    method: str = "POST",
    url: str = "https://api/x",
) -> Exception:
    """Build an arbitrary-status httpx.HTTPStatusError for tool-layer tests."""
    import httpx
    req = httpx.Request(method, url)
    resp = httpx.Response(status_code, request=req, json={"detail": detail})
    return httpx.HTTPStatusError(str(status_code), request=req, response=resp)


class TestGetCompositionOverview:
    @pytest.mark.asyncio
    async def test_flag_on(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001",
            )
        assert result["flag_enabled"] is True
        assert result["counts"]["control_objectives"]["total"] == 1
        assert result["tree"]["depth"] == 0
        mock.composition_index.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty_shape(self) -> None:
        mock = _mock_client(
            composition_index=AsyncMock(return_value=_FLAG_OFF_INDEX),
        )
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="overview",
            )
        assert result["flag_enabled"] is False
        assert result["counts"]["control_objectives"]["total"] == 0
        assert result["warnings"] == []

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_index=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError) as exc_info:
                await get_composition(
                    server_version="0", model_id="tm-missing",
                )
        assert "404" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_an_unknown_view_is_refused(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="view must be one of"):
                await get_composition(
                    server_version="0", model_id="tm-001", view="reachability",
                )
        mock.composition_index.assert_not_awaited()


class TestListEffectiveEntities:
    @pytest.mark.asyncio
    async def test_flag_on(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="entities",
            )
        assert result["flag_enabled"] is True
        assert result["kinds"]["assets"][0]["qualified_id"] == "tm-001::A1"
        assert result["kinds"]["assets"][0]["origin"] == "own"
        mock.composition_entities.assert_awaited_once_with(
            "tm-001", page=1, page_size=100, kind=None,
        )

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty_kinds(self) -> None:
        mock = _mock_client(
            composition_entities=AsyncMock(return_value=_FLAG_OFF_ENTITIES),
        )
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="entities",
            )
        assert result["flag_enabled"] is False
        assert result["kinds"]["assets"] == []
        assert result["kinds"]["attackers"] == []

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_entities=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_composition(
                    server_version="0", model_id="tm-missing", view="entities",
                )

    @pytest.mark.asyncio
    async def test_forwards_pagination_and_kind(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_composition(
                server_version="0",
                model_id="tm-001",
                view="entities",
                page=3,
                page_size=25,
                kind="attackers",
            )
        mock.composition_entities.assert_awaited_once_with(
            "tm-001", page=3, page_size=25, kind="attackers",
        )


class TestListEffectiveControlObjectives:
    @pytest.mark.asyncio
    async def test_flag_on(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="objectives",
            )
        assert result["flag_enabled"] is True
        assert len(result["control_objectives"]) == 1
        assert result["control_objectives"][0]["origin"] == "own"
        mock.composition_control_objectives.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty(self) -> None:
        mock = _mock_client(
            composition_control_objectives=AsyncMock(return_value=_FLAG_OFF_COS),
        )
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="objectives",
            )
        assert result["flag_enabled"] is False
        assert result["control_objectives"] == []

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_control_objectives=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_composition(
                    server_version="0", model_id="tm-missing", view="objectives",
                )


class TestGetEffectiveCoverage:
    @pytest.mark.asyncio
    async def test_flag_on(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="coverage",
            )
        assert result["flag_enabled"] is True
        row = result["coverage"][0]
        assert row["is_covered"] is True
        assert row["own_credit"] == 1.0
        assert row["inherited_credit"] == 0.0
        assert row["contributing_controls"][0]["control_id"] == "CTRL-01"
        mock.composition_coverage.assert_awaited_once_with(
            "tm-001", page=1, page_size=100, origin=None,
        )

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty(self) -> None:
        mock = _mock_client(
            composition_coverage=AsyncMock(return_value=_FLAG_OFF_COVERAGE),
        )
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="coverage",
            )
        assert result["flag_enabled"] is False
        assert result["coverage"] == []

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_coverage=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_composition(
                    server_version="0", model_id="tm-missing", view="coverage",
                )

    @pytest.mark.asyncio
    async def test_forwards_pagination_and_origin(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_composition(
                server_version="0",
                model_id="tm-001",
                view="coverage",
                page=2,
                page_size=50,
                origin="inherited",
            )
        mock.composition_coverage.assert_awaited_once_with(
            "tm-001", page=2, page_size=50, origin="inherited",
        )


class TestGetReachVerdicts:
    @pytest.mark.asyncio
    async def test_flag_on(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_reachability_verdicts(
                server_version="0", model_id="tm-001", composed=True,
            )
        assert result["flag_enabled"] is True
        v = result["verdicts"][0]
        assert v["co_qid"] == "tm-001::CO1"
        assert v["kind"] in {"reachable", "unreachable", "indeterminate"}
        mock.composition_reachability.assert_awaited_once_with(
            "tm-001", page=1, page_size=100, kind_filter=None,
        )

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty(self) -> None:
        mock = _mock_client(
            composition_reachability=AsyncMock(return_value=_FLAG_OFF_REACHABILITY),
        )
        with _patch_client(mock):
            result = await get_reachability_verdicts(
                server_version="0", model_id="tm-001", composed=True,
            )
        assert result["flag_enabled"] is False
        assert result["verdicts"] == []

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_reachability=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_reachability_verdicts(
                    server_version="0", model_id="tm-missing", composed=True,
                )

    @pytest.mark.asyncio
    async def test_forwards_pagination_and_kind_filter(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await get_reachability_verdicts(
                server_version="0",
                model_id="tm-001",
                composed=True,
                page=4,
                page_size=10,
                kind_filter="indeterminate",
            )
        mock.composition_reachability.assert_awaited_once_with(
            "tm-001", page=4, page_size=10, kind_filter="indeterminate",
        )


class TestListEffectiveAttackPaths:
    @pytest.mark.asyncio
    async def test_flag_on(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="attack_paths",
            )
        assert result["flag_enabled"] is True
        assert "effective_paths" in result
        assert result["suggestions"] == {"missing_path": [], "dangling_path": []}
        mock.composition_attack_paths.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty(self) -> None:
        mock = _mock_client(
            composition_attack_paths=AsyncMock(return_value=_FLAG_OFF_ATTACK_PATHS),
        )
        with _patch_client(mock):
            result = await get_composition(
                server_version="0", model_id="tm-001", view="attack_paths",
            )
        assert result["flag_enabled"] is False
        assert result["effective_paths"] == []
        assert result["lattice_positions"] == 0
        assert result["authored_paths"] == 0

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_attack_paths=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await get_composition(
                    server_version="0", model_id="tm-missing", view="attack_paths",
                )


class TestListReconciliationCandidates:
    @pytest.mark.asyncio
    async def test_flag_on_default_pagination(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_reconciliation_candidates(
                server_version="0", model_id="tm-001",
            )
        assert result["flag_enabled"] is True
        assert result["page"] == 1
        assert result["page_size"] == 50
        mock.composition_reconciliation.assert_awaited_once_with(
            "tm-001", page=1, page_size=50,
        )

    @pytest.mark.asyncio
    async def test_pagination_forwarded(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await list_reconciliation_candidates(
                server_version="0", model_id="tm-001",
                page=3, page_size=25,
            )
        mock.composition_reconciliation.assert_awaited_once_with(
            "tm-001", page=3, page_size=25,
        )

    @pytest.mark.asyncio
    async def test_invalid_page_rejected(self) -> None:
        with pytest.raises(ToolError):
            await list_reconciliation_candidates(
                server_version="0", model_id="tm-001", page=0,
            )

    @pytest.mark.asyncio
    async def test_invalid_page_size_rejected(self) -> None:
        with pytest.raises(ToolError):
            await list_reconciliation_candidates(
                server_version="0", model_id="tm-001", page_size=0,
            )

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty(self) -> None:
        mock = _mock_client(
            composition_reconciliation=AsyncMock(
                return_value=_FLAG_OFF_RECONCILIATION,
            ),
        )
        with _patch_client(mock):
            result = await list_reconciliation_candidates(
                server_version="0", model_id="tm-001",
            )
        assert result["flag_enabled"] is False
        assert result["total"] == 0
        assert result["candidates"] == []

    @pytest.mark.asyncio
    async def test_404_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            composition_reconciliation=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await list_reconciliation_candidates(
                    server_version="0", model_id="tm-missing",
                )


def _apply_match(**kwargs):
    return decide_reconciliation_candidate(decision="apply", **kwargs)


def _reject_match(**kwargs):
    return decide_reconciliation_candidate(decision="reject", **kwargs)


def _unreject_match(**kwargs):
    return decide_reconciliation_candidate(decision="unreject", **kwargs)


def _apply_undo(**kwargs):
    return undo_composition_event(dry_run=False, **kwargs)


class TestDecideReconciliationCandidate:
    @pytest.mark.asyncio
    async def test_an_unknown_decision_is_refused(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="decision must be one of"):
                await decide_reconciliation_candidate(
                    server_version="0", model_id="tm-001", decision="merge",
                    kind="assets", own_qid="child:A1", inherited_qid="parent:A1",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()
        mock.reject_reconciliation_candidate.assert_not_awaited()
        mock.unreject_reconciliation_candidate.assert_not_awaited()


class TestApplyCertainReconciliationMatch:
    @pytest.mark.asyncio
    async def test_happy_path_names_the_model_and_keeps_the_rest(self) -> None:
        envelope = {
            "model": {"id": "tm-001", "version": 4, "assets": [{"id": "A1"}]},
            "controls_carried": 2,
            "controls_orphaned": 1,
            "orphaned_control_ids": ["CTRL-09"],
        }
        mock = _mock_client(
            apply_certain_reconciliation_match=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await _apply_match(
                server_version="0",
                model_id="tm-001",
                kind="assets",
                own_qid="child:A1",
                inherited_qid="parent:A1",
            )
        assert result == {**envelope, "model": {"id": "tm-001", "version": 4}}
        mock.apply_certain_reconciliation_match.assert_awaited_once_with(
            "tm-001", "assets", "child:A1", "parent:A1",
            confirm_heuristic=False,
        )

    @pytest.mark.asyncio
    async def test_confirm_heuristic_is_forwarded_to_client(self) -> None:
        """The `confirm_heuristic` tool arg must reach the client so the
        backend applies a heuristic-tier candidate despite its
        structural divergence."""
        mock = _mock_client()
        with _patch_client(mock):
            await _apply_match(
                server_version="0",
                model_id="tm-001",
                kind="attackers",
                own_qid="child:T1",
                inherited_qid="parent:T1",
                confirm_heuristic=True,
            )
        mock.apply_certain_reconciliation_match.assert_awaited_once_with(
            "tm-001", "attackers", "child:T1", "parent:T1",
            confirm_heuristic=True,
        )

    @pytest.mark.asyncio
    async def test_kinds_all_accepted(self) -> None:
        mock = _mock_client()
        for kind in ("assets", "attackers", "components"):
            with _patch_client(mock):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind=kind,
                    own_qid="child:X1",
                    inherited_qid="parent:X1",
                )

    @pytest.mark.asyncio
    async def test_invalid_kind_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="kind must be one of"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assumptions",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_trust_boundaries_kind_rejected_preflight(self) -> None:
        # Reconciliation auto-merge is limited to assets/attackers/components
        # by the backend route; the tool's pre-flight mirrors that exact
        # allowlist rather than the broader composition entity-kind set.
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="kind must be one of"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="trust_boundaries",
                    own_qid="child:TB1",
                    inherited_qid="parent:TB1",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_own_qid_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="own_qid is required"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="",
                    inherited_qid="parent:A1",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_inherited_qid_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="inherited_qid is required"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_own_qid_missing_colon_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="own_qid must be a qualified id"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="A1",
                    inherited_qid="parent:A1",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_inherited_qid_missing_colon_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="inherited_qid must be a qualified id"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="A1",
                )
        mock.apply_certain_reconciliation_match.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_400_heuristic_or_stale_surfaces_clean_tool_error(self) -> None:
        # The backend route maps both heuristic-tier candidates and stale
        # candidates (model moved since detection) to 400. The tool layer
        # surfaces whichever ``detail`` text the route returned.
        mock = _mock_client(
            apply_certain_reconciliation_match=AsyncMock(
                side_effect=_http_error(
                    400,
                    "Candidate is no longer a certain-tier match.",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="400"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )

    @pytest.mark.asyncio
    async def test_404_model_missing_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            apply_certain_reconciliation_match=AsyncMock(
                side_effect=_http_error(404, "Threat model not found.", method="POST"),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-missing",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            apply_certain_reconciliation_match=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await _apply_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )


class TestRejectReconciliationCandidate:
    @pytest.mark.asyncio
    async def test_happy_path_returns_persisted_record(self) -> None:
        persisted = {
            "id": "rej-001",
            "model_id": "tm-001",
            "kind": "assets",
            "own_qid": "child:A1",
            "inherited_qid": "parent:A1",
            "rejected_by": "user-1",
            "rejected_at": "2026-05-27T00:00:00+00:00",
        }
        mock = _mock_client(
            reject_reconciliation_candidate=AsyncMock(return_value=persisted),
        )
        with _patch_client(mock):
            result = await _reject_match(
                server_version="0",
                model_id="tm-001",
                kind="assets",
                own_qid="child:A1",
                inherited_qid="parent:A1",
            )
        assert result == persisted
        mock.reject_reconciliation_candidate.assert_awaited_once_with(
            "tm-001", "assets", "child:A1", "parent:A1",
        )

    @pytest.mark.asyncio
    async def test_kinds_all_accepted(self) -> None:
        mock = _mock_client()
        for kind in ("assets", "attackers", "components"):
            with _patch_client(mock):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind=kind,
                    own_qid="child:X1",
                    inherited_qid="parent:X1",
                )

    @pytest.mark.asyncio
    async def test_invalid_kind_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="kind must be one of"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assumptions",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )
        mock.reject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_own_qid_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="own_qid is required"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="",
                    inherited_qid="parent:A1",
                )
        mock.reject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_inherited_qid_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="inherited_qid is required"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="",
                )
        mock.reject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_own_qid_missing_colon_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="own_qid must be a qualified id"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="A1",
                    inherited_qid="parent:A1",
                )
        mock.reject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_inherited_qid_missing_colon_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="inherited_qid must be a qualified id"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="A1",
                )
        mock.reject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_400_partial_body_surfaces_clean_tool_error(self) -> None:
        # Pre-flight catches the common malformed-input cases, but the
        # server may still return 400 if its own validation drifts ahead
        # of the tool layer. Surface whichever detail the route returned.
        mock = _mock_client(
            reject_reconciliation_candidate=AsyncMock(
                side_effect=_http_error(
                    400,
                    "kind, own_qid, and inherited_qid are all required.",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="400"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )

    @pytest.mark.asyncio
    async def test_404_model_missing_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            reject_reconciliation_candidate=AsyncMock(
                side_effect=_http_error(404, "Threat model not found.", method="POST"),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-missing",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            reject_reconciliation_candidate=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await _reject_match(
                    server_version="0",
                    model_id="tm-001",
                    kind="assets",
                    own_qid="child:A1",
                    inherited_qid="parent:A1",
                )


class TestUnrejectReconciliationCandidate:
    @pytest.mark.asyncio
    async def test_happy_path_returns_ok_envelope(self) -> None:
        mock = _mock_client(
            unreject_reconciliation_candidate=AsyncMock(return_value={"ok": True}),
        )
        with _patch_client(mock):
            result = await _unreject_match(
                server_version="0",
                model_id="tm-001",
                rejection_id="rej-001",
            )
        assert result == {"ok": True}
        mock.unreject_reconciliation_candidate.assert_awaited_once_with(
            "tm-001", "rej-001",
        )

    @pytest.mark.asyncio
    async def test_empty_model_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="model_id is required"):
                await _unreject_match(
                    server_version="0",
                    model_id="",
                    rejection_id="rej-001",
                )
        mock.unreject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_rejection_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="rejection_id is required"):
                await _unreject_match(
                    server_version="0",
                    model_id="tm-001",
                    rejection_id="",
                )
        mock.unreject_reconciliation_candidate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_404_unknown_id_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            unreject_reconciliation_candidate=AsyncMock(
                side_effect=_http_error(
                    404, "Rejection not found.", method="DELETE",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await _unreject_match(
                    server_version="0",
                    model_id="tm-001",
                    rejection_id="rej-missing",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            unreject_reconciliation_candidate=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="DELETE",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await _unreject_match(
                    server_version="0",
                    model_id="tm-001",
                    rejection_id="rej-001",
                )


class TestListReconciliationRejections:
    @pytest.mark.asyncio
    async def test_happy_path_returns_rejections_list(self) -> None:
        payload = {
            "model_id": "tm-001",
            "flag_enabled": True,
            "rejections": [
                {
                    "id": "rej-001",
                    "model_id": "tm-001",
                    "kind": "assets",
                    "own_qid": "child:A1",
                    "inherited_qid": "parent:A1",
                    "rejected_by": "user-1",
                    "rejected_at": "2026-05-27T00:00:00+00:00",
                },
                {
                    "id": "rej-002",
                    "model_id": "tm-001",
                    "kind": "attackers",
                    "own_qid": "child:T1",
                    "inherited_qid": "parent:T1",
                    "rejected_by": "user-2",
                    "rejected_at": "2026-05-27T01:00:00+00:00",
                },
            ],
        }
        mock = _mock_client(
            list_reconciliation_rejections=AsyncMock(return_value=payload),
        )
        with _patch_client(mock):
            result = await list_reconciliation_candidates(
                server_version="0", model_id="tm-001", disposition="rejected",
            )
        assert result == payload
        assert len(result["rejections"]) == 2
        mock.list_reconciliation_rejections.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_flag_off_returns_empty_with_flag_false(self) -> None:
        # Flag-off shape from the backend: empty list + ``flag_enabled:
        # false`` so the caller renders the disabled state without a
        # separate code path.
        payload = {
            "model_id": "tm-001",
            "flag_enabled": False,
            "rejections": [],
        }
        mock = _mock_client(
            list_reconciliation_rejections=AsyncMock(return_value=payload),
        )
        with _patch_client(mock):
            result = await list_reconciliation_candidates(
                server_version="0", model_id="tm-001", disposition="rejected",
            )
        assert result["flag_enabled"] is False
        assert result["rejections"] == []

    @pytest.mark.asyncio
    async def test_empty_model_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="model_id is required"):
                await list_reconciliation_candidates(
                    server_version="0", model_id="", disposition="rejected",
                )
        mock.list_reconciliation_rejections.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_404_model_missing_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            list_reconciliation_rejections=AsyncMock(side_effect=_http_404()),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await list_reconciliation_candidates(
                    server_version="0", model_id="tm-missing", disposition="rejected",
                )


class TestLiftCompositionEntity:
    @pytest.mark.asyncio
    async def test_happy_path_names_the_models_and_keeps_the_rest(self) -> None:
        envelope = {
            "lift_id": "lift-XYZ",
            "lca_model": {"id": "tm-lca", "assets": [{"id": "A1"}]},
            "descendant_a_model": {"id": "tm-da", "assets": []},
            "descendant_b_model": {"id": "tm-db", "assets": []},
            "applied_migrations": [
                {"kind": "assets", "from": "tm-da#A1", "to": "tm-lca#A1"},
            ],
            "lift_event": {
                "lift_id": "lift-XYZ",
                "kind": "assets",
                "source_model_ids": ["tm-da", "tm-db"],
                "source_entity_ids": ["A1", "A1"],
                "lca_model_id": "tm-lca",
                "new_entity_id": "A1",
                "acknowledged_subtrees": [],
                "field_resolutions": {},
                "attached_state_migrations": [],
            },
        }
        mock = _mock_client(
            lift_composition_entity=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await lift_composition_entity(
                server_version="0",
                model_id="tm-ctx",
                kind="assets",
                local_id_a="A1",
                local_id_b="A1",
                descendant_a_id="tm-da",
                descendant_b_id="tm-db",
                lca_model_id="tm-lca",
            )
        assert result == {**envelope, "lca_model": {"id": "tm-lca"},
                          "descendant_a_model": {"id": "tm-da"},
                          "descendant_b_model": {"id": "tm-db"}}
        mock.lift_composition_entity.assert_awaited_once_with(
            "tm-ctx",
            "assets",
            "A1",
            "A1",
            "tm-da",
            "tm-db",
            "tm-lca",
            lca_descendant_ids=None,
            acknowledged_third_party_subtrees=None,
            field_resolutions=None,
            attached_state_resolutions=None,
            skip_overapplication_gate=False,
        )

    @pytest.mark.asyncio
    async def test_optional_args_forwarded(self) -> None:
        # The route accepts a rich set of operator-confirmation knobs.
        # When the agent supplies them, they all reach the client layer
        # unchanged so the server can run conflict re-detection +
        # over-application gating with the same data the operator saw.
        mock = _mock_client()
        with _patch_client(mock):
            await lift_composition_entity(
                server_version="0",
                model_id="tm-ctx",
                kind="components",
                local_id_a="C1",
                local_id_b="C1",
                descendant_a_id="tm-da",
                descendant_b_id="tm-db",
                lca_model_id="tm-lca",
                lca_descendant_ids=["tm-da", "tm-db", "tm-dc"],
                acknowledged_third_party_subtrees=["tm-dc"],
                field_resolutions={"description": "keep_both"},
                attached_state_resolutions={"state:assertions/AS1": "keep_b"},
                skip_overapplication_gate=True,
            )
        mock.lift_composition_entity.assert_awaited_once_with(
            "tm-ctx",
            "components",
            "C1",
            "C1",
            "tm-da",
            "tm-db",
            "tm-lca",
            lca_descendant_ids=["tm-da", "tm-db", "tm-dc"],
            acknowledged_third_party_subtrees=["tm-dc"],
            field_resolutions={"description": "keep_both"},
            attached_state_resolutions={"state:assertions/AS1": "keep_b"},
            skip_overapplication_gate=True,
        )

    @pytest.mark.asyncio
    async def test_kinds_all_accepted(self) -> None:
        mock = _mock_client()
        for kind in ("assets", "attackers", "components"):
            with _patch_client(mock):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind=kind,
                    local_id_a="X1",
                    local_id_b="X1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )

    @pytest.mark.asyncio
    async def test_invalid_kind_rejected_preflight(self) -> None:
        # Lift, like reconciliation, is restricted to the three entity
        # kinds the composition layer reconciles; trust boundaries +
        # assumptions are out-of-scope at the route layer.
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="kind must be one of"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="trust_boundaries",
                    local_id_a="TB1",
                    local_id_b="TB1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )
        mock.lift_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_local_id_a_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="local_id_a is required"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="",
                    local_id_b="A1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )
        mock.lift_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_local_id_b_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="local_id_b is required"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )
        mock.lift_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_descendant_a_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="descendant_a_id is required"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="A1",
                    descendant_a_id="",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )
        mock.lift_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_descendant_b_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="descendant_b_id is required"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="A1",
                    descendant_a_id="tm-da",
                    descendant_b_id="",
                    lca_model_id="tm-lca",
                )
        mock.lift_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_lca_model_id_rejected_preflight(self) -> None:
        # The server can derive the strict LCA from the two descendants,
        # but the tool surface still requires an explicit choice so the
        # agent / operator commits to a target ancestor before applying.
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="lca_model_id is required"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="A1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="",
                )
        mock.lift_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_400_stale_resolutions_surfaces_clean_tool_error(self) -> None:
        # Server returns 400 when conflict re-detection finds keys not
        # covered by the operator's resolution map.
        mock = _mock_client(
            lift_composition_entity=AsyncMock(
                side_effect=_http_error(
                    400,
                    "Conflict resolutions are stale or incomplete.",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="400"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="A1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )

    @pytest.mark.asyncio
    async def test_404_model_missing_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            lift_composition_entity=AsyncMock(
                side_effect=_http_error(404, "Threat model not found.", method="POST"),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-missing",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="A1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            lift_composition_entity=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await lift_composition_entity(
                    server_version="0",
                    model_id="tm-ctx",
                    kind="assets",
                    local_id_a="A1",
                    local_id_b="A1",
                    descendant_a_id="tm-da",
                    descendant_b_id="tm-db",
                    lca_model_id="tm-lca",
                )


class TestSplitCompositionEntity:
    @pytest.mark.asyncio
    async def test_happy_path_names_the_models_and_keeps_the_rest(self) -> None:
        envelope = {
            "split_id": "split-XYZ",
            "ancestor_model": {"id": "tm-anc", "assets": []},
            "descendant_models": [
                {"id": "tm-d1", "assets": [{"id": "A1"}]},
                {"id": "tm-d2", "assets": [{"id": "A1"}]},
            ],
            "applied_duplications": [
                {"kind": "assets", "from": "tm-anc#A1", "to": "tm-d1#A1"},
                {"kind": "assets", "from": "tm-anc#A1", "to": "tm-d2#A1"},
            ],
            "split_event": {
                "split_id": "split-XYZ",
                "kind": "assets",
                "ancestor_model_id": "tm-anc",
                "source_entity_id": "A1",
                "target_descendants": ["tm-d1", "tm-d2"],
                "new_entity_ids": {"tm-d1": "A1", "tm-d2": "A1"},
                "attached_state_duplications": [],
            },
        }
        mock = _mock_client(
            split_composition_entity=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await split_composition_entity(
                server_version="0",
                model_id="tm-anc",
                kind="assets",
                ancestor_local_id="A1",
                target_descendants=["tm-d1", "tm-d2"],
            )
        assert result == {**envelope, "ancestor_model": {"id": "tm-anc"},
                          "descendant_models": [{"id": "tm-d1"}, {"id": "tm-d2"}]}
        mock.split_composition_entity.assert_awaited_once_with(
            "tm-anc", "assets", "A1", ["tm-d1", "tm-d2"],
        )

    @pytest.mark.asyncio
    async def test_kinds_all_accepted(self) -> None:
        mock = _mock_client()
        for kind in ("assets", "attackers", "components"):
            with _patch_client(mock):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind=kind,
                    ancestor_local_id="X1",
                    target_descendants=["tm-d1"],
                )

    @pytest.mark.asyncio
    async def test_invalid_kind_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="kind must be one of"):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind="trust_boundaries",
                    ancestor_local_id="TB1",
                    target_descendants=["tm-d1"],
                )
        mock.split_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_ancestor_local_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="ancestor_local_id is required"):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind="assets",
                    ancestor_local_id="",
                    target_descendants=["tm-d1"],
                )
        mock.split_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_target_descendants_rejected_preflight(self) -> None:
        # A split with zero targets is structurally meaningless: there's
        # nowhere for the ancestor's entity to land before the soft-delete.
        # The tool refuses pre-flight to save a server round-trip.
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="target_descendants is required"):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind="assets",
                    ancestor_local_id="A1",
                    target_descendants=[],
                )
        mock.split_composition_entity.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_400_structural_refusal_surfaces_clean_tool_error(self) -> None:
        # Server returns 400 when the split itself is structurally
        # refused (e.g. the entity is referenced by an attached state
        # element whose duplication isn't supported).
        mock = _mock_client(
            split_composition_entity=AsyncMock(
                side_effect=_http_error(
                    400,
                    "Split refused: entity not present on ancestor.",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="400"):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind="assets",
                    ancestor_local_id="A1",
                    target_descendants=["tm-d1"],
                )

    @pytest.mark.asyncio
    async def test_404_target_missing_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            split_composition_entity=AsyncMock(
                side_effect=_http_error(
                    404, "Target descendant tm-missing not found.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind="assets",
                    ancestor_local_id="A1",
                    target_descendants=["tm-missing"],
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            split_composition_entity=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await split_composition_entity(
                    server_version="0",
                    model_id="tm-anc",
                    kind="assets",
                    ancestor_local_id="A1",
                    target_descendants=["tm-d1"],
                )


class TestPreviewUndoLiftComposition:
    @pytest.mark.asyncio
    async def test_happy_path_plan_returned(self) -> None:
        envelope = {
            "plan": {
                "kind": "lift",
                "original_event_id": "lift-XYZ",
                "state_ops": [
                    {"op": "tombstone", "model_id": "tm-lca", "kind": "assets", "id": "A1"},
                    {"op": "restore", "model_id": "tm-da", "kind": "assets", "id": "A1"},
                ],
            },
            "refusal": None,
        }
        mock = _mock_client(
            preview_lift_undo=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await undo_composition_event(
                server_version="0",
                model_id="tm-lca",
                event_type="lift", event_id="lift-XYZ",
            )
        assert result == envelope
        mock.preview_lift_undo.assert_awaited_once_with("tm-lca", "lift-XYZ")

    @pytest.mark.asyncio
    async def test_happy_path_refusal_returned(self) -> None:
        # The detector refusal block is returned without any
        # transformation so the agent can surface the structured
        # reasons to the operator.
        envelope = {
            "plan": None,
            "refusal": {
                "reasons": [
                    {"code": "downstream_assertion_present",
                     "model_id": "tm-da",
                     "details": "AS1 was submitted after the lift."},
                ],
            },
        }
        mock = _mock_client(
            preview_lift_undo=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await undo_composition_event(
                server_version="0",
                model_id="tm-lca",
                event_type="lift", event_id="lift-XYZ",
            )
        assert result == envelope
        assert result["refusal"]["reasons"][0]["code"] == "downstream_assertion_present"

    @pytest.mark.asyncio
    async def test_empty_model_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="model_id is required"):
                await undo_composition_event(
                    server_version="0",
                    model_id="",
                    event_type="lift", event_id="lift-XYZ",
                )
        mock.preview_lift_undo.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_lift_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="event_id is required"):
                await undo_composition_event(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="",
                )
        mock.preview_lift_undo.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_404_missing_event_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            preview_lift_undo=AsyncMock(
                side_effect=_http_error(
                    404, "Event lift-missing not found.", method="GET",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await undo_composition_event(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="lift-missing",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            preview_lift_undo=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="GET",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await undo_composition_event(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="lift-XYZ",
                )


class TestUndoLiftCompositionEvent:
    @pytest.mark.asyncio
    async def test_happy_path_names_the_models_and_keeps_the_rest(self) -> None:
        envelope = {
            "undone_event_id": "undo-001",
            "original_event_id": "lift-XYZ",
            "applied_state_ops": [
                {"op": "tombstone", "model_id": "tm-lca", "kind": "assets", "id": "A1"},
            ],
            "models": {
                "lca_model": {"id": "tm-lca", "version": 5, "assets": []},
                "source_descendant_models": [
                    {"id": "tm-da", "version": 7, "assets": [{"id": "A1"}]},
                    {"id": "tm-db", "version": 7, "assets": [{"id": "A1"}]},
                ],
            },
        }
        mock = _mock_client(
            undo_lift=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await _apply_undo(
                server_version="0",
                model_id="tm-lca",
                event_type="lift", event_id="lift-XYZ",
            )
        assert result == {**envelope, "models": {
            "lca_model": {"id": "tm-lca", "version": 5},
            "source_descendant_models": [{"id": "tm-da", "version": 7},
                                         {"id": "tm-db", "version": 7}]}}
        mock.undo_lift.assert_awaited_once_with("tm-lca", "lift-XYZ")

    @pytest.mark.asyncio
    async def test_empty_model_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="model_id is required"):
                await _apply_undo(
                    server_version="0",
                    model_id="",
                    event_type="lift", event_id="lift-XYZ",
                )
        mock.undo_lift.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_lift_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="event_id is required"):
                await _apply_undo(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="   ",
                )
        mock.undo_lift.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_409_divergence_surfaces_refusal_reasons(self) -> None:
        # The 409 body carries the structured refusal block under
        # ``detail``; the tool surfaces it via the standard API-error
        # path so the agent can present the reasons unchanged.
        import httpx
        req = httpx.Request("POST", "https://api/x")
        resp = httpx.Response(
            409,
            request=req,
            json={
                "detail": {
                    "message": (
                        "Lift undo refused: state has diverged "
                        "since the lift was applied."
                    ),
                    "refusal": {
                        "reasons": [
                            {"code": "downstream_assertion_present",
                             "model_id": "tm-da"},
                            {"code": "co_added_after_event",
                             "model_id": "tm-lca"},
                        ],
                    },
                },
            },
        )
        err = httpx.HTTPStatusError("409", request=req, response=resp)
        mock = _mock_client(undo_lift=AsyncMock(side_effect=err))
        with _patch_client(mock):
            with pytest.raises(ToolError) as excinfo:
                await _apply_undo(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="lift-XYZ",
                )
        msg = str(excinfo.value)
        assert "409" in msg
        # Refusal reasons must appear verbatim so the agent renders
        # them to the operator without parsing the wrapper text.
        assert "downstream_assertion_present" in msg
        assert "co_added_after_event" in msg

    @pytest.mark.asyncio
    async def test_404_missing_event_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            undo_lift=AsyncMock(
                side_effect=_http_error(
                    404, "Event lift-missing not found.", method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await _apply_undo(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="lift-missing",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            undo_lift=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await _apply_undo(
                    server_version="0",
                    model_id="tm-lca",
                    event_type="lift", event_id="lift-XYZ",
                )


class TestPreviewUndoSplitComposition:
    @pytest.mark.asyncio
    async def test_happy_path_plan_returned(self) -> None:
        envelope = {
            "plan": {
                "kind": "split",
                "original_event_id": "split-XYZ",
                "state_ops": [
                    {"op": "restore", "model_id": "tm-anc",
                     "kind": "assets", "id": "A1"},
                ],
            },
            "refusal": None,
        }
        mock = _mock_client(
            preview_split_undo=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await undo_composition_event(
                server_version="0",
                model_id="tm-anc",
                event_type="split", event_id="split-XYZ",
            )
        assert result == envelope
        mock.preview_split_undo.assert_awaited_once_with("tm-anc", "split-XYZ")

    @pytest.mark.asyncio
    async def test_happy_path_refusal_returned(self) -> None:
        envelope = {
            "plan": None,
            "refusal": {
                "reasons": [
                    {"code": "target_entity_edited",
                     "model_id": "tm-d1",
                     "details": "Description was edited after the split."},
                ],
            },
        }
        mock = _mock_client(
            preview_split_undo=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await undo_composition_event(
                server_version="0",
                model_id="tm-anc",
                event_type="split", event_id="split-XYZ",
            )
        assert result["refusal"]["reasons"][0]["code"] == "target_entity_edited"

    @pytest.mark.asyncio
    async def test_empty_model_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="model_id is required"):
                await undo_composition_event(
                    server_version="0",
                    model_id="",
                    event_type="split", event_id="split-XYZ",
                )
        mock.preview_split_undo.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_split_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="event_id is required"):
                await undo_composition_event(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="",
                )
        mock.preview_split_undo.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_404_missing_event_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            preview_split_undo=AsyncMock(
                side_effect=_http_error(
                    404, "Event split-missing not found.", method="GET",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await undo_composition_event(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="split-missing",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            preview_split_undo=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="GET",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await undo_composition_event(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="split-XYZ",
                )


class TestUndoSplitCompositionEvent:
    @pytest.mark.asyncio
    async def test_happy_path_names_the_models_and_keeps_the_rest(self) -> None:
        envelope = {
            "undone_event_id": "undo-002",
            "original_event_id": "split-XYZ",
            "applied_state_ops": [
                {"op": "restore", "model_id": "tm-anc",
                 "kind": "assets", "id": "A1"},
                {"op": "tombstone", "model_id": "tm-d1",
                 "kind": "assets", "id": "A1"},
            ],
            "models": {
                "ancestor_model": {"id": "tm-anc", "version": 8,
                                    "assets": [{"id": "A1"}]},
                "descendant_models": [
                    {"id": "tm-d1", "version": 6, "assets": []},
                    {"id": "tm-d2", "version": 6, "assets": []},
                ],
            },
        }
        mock = _mock_client(
            undo_split=AsyncMock(return_value=envelope),
        )
        with _patch_client(mock):
            result = await _apply_undo(
                server_version="0",
                model_id="tm-anc",
                event_type="split", event_id="split-XYZ",
            )
        assert result == {**envelope, "models": {
            "ancestor_model": {"id": "tm-anc", "version": 8},
            "descendant_models": [{"id": "tm-d1", "version": 6},
                                  {"id": "tm-d2", "version": 6}]}}
        mock.undo_split.assert_awaited_once_with("tm-anc", "split-XYZ")

    @pytest.mark.asyncio
    async def test_empty_model_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="model_id is required"):
                await _apply_undo(
                    server_version="0",
                    model_id="",
                    event_type="split", event_id="split-XYZ",
                )
        mock.undo_split.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_empty_split_id_rejected_preflight(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="event_id is required"):
                await _apply_undo(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="",
                )
        mock.undo_split.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_409_divergence_surfaces_refusal_reasons(self) -> None:
        import httpx
        req = httpx.Request("POST", "https://api/x")
        resp = httpx.Response(
            409,
            request=req,
            json={
                "detail": {
                    "message": (
                        "Split undo refused: state has diverged "
                        "since the split was applied."
                    ),
                    "refusal": {
                        "reasons": [
                            {"code": "target_entity_edited",
                             "model_id": "tm-d1"},
                        ],
                    },
                },
            },
        )
        err = httpx.HTTPStatusError("409", request=req, response=resp)
        mock = _mock_client(undo_split=AsyncMock(side_effect=err))
        with _patch_client(mock):
            with pytest.raises(ToolError) as excinfo:
                await _apply_undo(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="split-XYZ",
                )
        msg = str(excinfo.value)
        assert "409" in msg
        assert "target_entity_edited" in msg

    @pytest.mark.asyncio
    async def test_404_missing_event_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            undo_split=AsyncMock(
                side_effect=_http_error(
                    404, "Event split-missing not found.", method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="404"):
                await _apply_undo(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="split-missing",
                )

    @pytest.mark.asyncio
    async def test_503_flag_off_surfaces_clean_tool_error(self) -> None:
        mock = _mock_client(
            undo_split=AsyncMock(
                side_effect=_http_error(
                    503,
                    "Composition is not enabled on this instance.",
                    method="POST",
                ),
            ),
        )
        with _patch_client(mock):
            with pytest.raises(ToolError, match="503"):
                await _apply_undo(
                    server_version="0",
                    model_id="tm-anc",
                    event_type="split", event_id="split-XYZ",
                )


class TestVersionCheckMiddleware:
    """Cover the staleness-rejection path of ``VersionCheckMiddleware``.

    The middleware exists so the server can refuse calls under a stale
    tool catalog (renamed params, new required fields, removed tools).
    A bypass via empty ``server_version`` defeats that guarantee — the
    test below pins both the mismatch-rejection and the empty-rejection
    paths so any future short-circuit (e.g. ``if client_version and ...``)
    breaks CI loudly instead of silently re-opening the bypass.
    """

    def _make_context(self, server_version):
        # Minimal stub matching the ``context.message.arguments`` shape
        # the middleware reads.
        class _Msg:
            arguments = {"server_version": server_version}
        class _Ctx:
            message = _Msg()
        return _Ctx()

    @pytest.mark.asyncio
    async def test_matching_sha_passes_through(self) -> None:
        from mipiti_mcp.server import VersionCheckMiddleware, _SERVER_VERSION
        mw = VersionCheckMiddleware()
        called = AsyncMock(return_value="ok")
        result = await mw.on_call_tool(self._make_context(_SERVER_VERSION), called)
        called.assert_awaited_once()
        assert result == "ok"

    @pytest.mark.asyncio
    async def test_stale_sha_rejected_with_update_message(self) -> None:
        from mipiti_mcp.server import (
            VersionCheckMiddleware,
            _INSTRUCTIONS_UPDATE_MESSAGE,
        )
        mw = VersionCheckMiddleware()
        called = AsyncMock()
        with pytest.raises(ToolError) as exc:
            await mw.on_call_tool(
                self._make_context("stale-sha-0000"), called,
            )
        called.assert_not_awaited()
        assert _INSTRUCTIONS_UPDATE_MESSAGE in str(exc.value)

    @pytest.mark.asyncio
    async def test_empty_string_rejected_too(self) -> None:
        """Empty ``server_version`` must not bypass the check.

        Earlier shape was ``if client_version and client_version != _SV:``
        — the leading truthiness check let an agent skip the safety
        guarantee by sending ``server_version=""``. This test pins the
        rejection so the bypass cannot reappear silently.
        """
        from mipiti_mcp.server import (
            VersionCheckMiddleware,
            _INSTRUCTIONS_UPDATE_MESSAGE,
        )
        mw = VersionCheckMiddleware()
        called = AsyncMock()
        with pytest.raises(ToolError) as exc:
            await mw.on_call_tool(self._make_context(""), called)
        called.assert_not_awaited()
        assert _INSTRUCTIONS_UPDATE_MESSAGE in str(exc.value)

    @pytest.mark.asyncio
    async def test_missing_server_version_arg_rejected_too(self) -> None:
        """No ``server_version`` key at all is treated the same as empty."""
        from mipiti_mcp.server import VersionCheckMiddleware
        mw = VersionCheckMiddleware()
        # Build a context whose arguments dict has no server_version key.
        class _Msg:
            arguments = {"model_id": "tm-X"}
        class _Ctx:
            message = _Msg()
        called = AsyncMock()
        with pytest.raises(ToolError):
            await mw.on_call_tool(_Ctx(), called)
        called.assert_not_awaited()

    def test_update_message_does_not_anchor_on_one_client_name(self) -> None:
        """The update message MUST give the operator a recoverable path
        without hardcoding a specific MCP server name. ``Mipiti`` is the
        default (from public docs) but the message must explicitly tell
        the operator to substitute if they used a different name."""
        from mipiti_mcp.server import _INSTRUCTIONS_UPDATE_MESSAGE
        # Default name appears as a worked example.
        assert "Mipiti" in _INSTRUCTIONS_UPDATE_MESSAGE
        # And the message explicitly covers non-default cases.
        assert "substitute" in _INSTRUCTIONS_UPDATE_MESSAGE.lower()
        # The full teardown sequence — not just "reconnect".
        assert "exit" in _INSTRUCTIONS_UPDATE_MESSAGE.lower()
        assert "claude mcp remove" in _INSTRUCTIONS_UPDATE_MESSAGE
        assert "claude mcp add" in _INSTRUCTIONS_UPDATE_MESSAGE
        assert "reauthenticate" in _INSTRUCTIONS_UPDATE_MESSAGE.lower()
        # The corrected recovery: re-add under a NEW name — re-adding under the
        # same name reuses the pinned schemas — with a worked "-1" example.
        assert "new name" in _INSTRUCTIONS_UPDATE_MESSAGE.lower()
        assert "-1" in _INSTRUCTIONS_UPDATE_MESSAGE


class TestResumeControlGeneration:
    @pytest.mark.asyncio
    async def test_resume_tool_passes_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await resume_control_generation(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result == {"resumed": True, "status": "queued"}
        mock.resume_control_generation.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_a_refusal_is_returned_not_raised(self) -> None:
        refusal = {"resumed": False, "http_status": 503,
                   "code": "dependency_unavailable", "retry_after_seconds": 300}
        mock = _mock_client(resume_control_generation=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await resume_control_generation(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result == refusal

    def test_the_status_tool_explains_blocked(self) -> None:
        doc = get_control_generation_status.__doc__ or ""
        if not doc:
            fn = getattr(get_control_generation_status, "fn", None)
            doc = getattr(fn, "__doc__", "") or ""
        assert "blocked" in doc and "resume_control_generation" in doc
        assert "regenerate_controls" in doc
        # Both reasons a run pauses, so an agent does not tell a user a
        # service was down when it was not.
        assert "dependency_unavailable" in doc and "analysis_incomplete" in doc


class TestPauseControlGeneration:
    @pytest.mark.asyncio
    async def test_pause_tool_passes_through(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await pause_control_generation(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result == {"paused": True, "status": "pausing"}
        mock.pause_control_generation.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_nothing_to_pause_is_returned_not_raised(self) -> None:
        refusal = {"paused": False, "http_status": 409, "code": "not_running",
                   "status": "complete"}
        mock = _mock_client(pause_control_generation=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await pause_control_generation(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result == refusal

    def test_the_status_tool_explains_paused(self) -> None:
        """An agent told a run is paused must know it stays paused until a
        resume, and must not restart it by regenerating."""
        doc = get_control_generation_status.__doc__ or ""
        if not doc:
            fn = getattr(get_control_generation_status, "fn", None)
            doc = getattr(fn, "__doc__", "") or ""
        assert "pausing" in doc and "paused" in doc
        assert "resume_control_generation" in doc

    def test_resume_says_it_resumes_a_pause(self) -> None:
        doc = resume_control_generation.__doc__ or ""
        if not doc:
            fn = getattr(resume_control_generation, "fn", None)
            doc = getattr(fn, "__doc__", "") or ""
        assert "paused" in doc and "pause_in_progress" in doc


class TestControlGenerationStatus:
    def test_the_status_tool_says_the_round_account_is_a_sample(self) -> None:
        """The account of what a strengthening round is working on carries
        bounded lists beside their true totals. An agent told about the lists
        and not about the totals reads the array lengths, and reports a round
        working two hundred controls as working five — wrong exactly on the
        models where the number decides whether to keep waiting."""
        doc = get_control_generation_status.__doc__ or ""
        if not doc:
            fn = getattr(get_control_generation_status, "fn", None)
            doc = getattr(fn, "__doc__", "") or ""
        assert "selfheal_activity" in doc
        for total in ("refining_total", "authoring_total", "set_aside_total"):
            assert total in doc, f"{total} is not named, so it will not be read"
        assert "SAMPLE" in doc
        # ...and that an objective the pass gave up on is a decision waiting
        # for a person, not a failure to report as one.
        assert "set_aside" in doc and "NOT a failure" in doc

    @pytest.mark.asyncio
    async def test_the_round_account_reaches_the_caller(self) -> None:
        activity = {"round": 3, "open_objectives": 40, "selected_objectives": 12,
                    "refining": [{"control_id": "CTRL-07", "co_ids": ["CO-01"],
                                  "gap": "does not bound retries"}],
                    "refining_total": 9, "authoring": [], "authoring_total": 0,
                    "set_aside": [], "set_aside_total": 0}
        mock = _mock_client(get_control_generation_status=AsyncMock(
            return_value={"model_id": "tm-001", "status": "generating",
                          "phase": "refining", "selfheal_activity": activity}))
        with _patch_client(mock):
            result = await get_control_generation_status(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result["selfheal_activity"] == activity

    @pytest.mark.asyncio
    async def test_status_tool_passes_through(self) -> None:
        mock = _mock_client()
        ctx = _mock_ctx()
        with _patch_client(mock):
            result = await get_control_generation_status(
                server_version="0", model_id="tm-001", ctx=ctx)
        assert result["status"] == "queued" and result["mode"] == "fresh"
        assert result["elapsed_seconds"] == 3
        mock.get_control_generation_status.assert_awaited_once_with("tm-001")

    @pytest.mark.asyncio
    async def test_generate_surfaces_controls_status(self) -> None:
        from mipiti_mcp.types import GenerateResult, ThreatModel
        _tm = ThreatModel.model_validate(SAMPLE_THREAT_MODEL)
        proposal = {"mode": "fresh", "objective_ids": ["CO1"],
                    "objective_count": 4, "estimated_credits": 9.0,
                    "model_version": 1, "set_revision": 0}
        res = GenerateResult(threat_model=_tm, model_id="tm-001", version=1,
                             controls_status="proposed", controls_expected=4,
                             proposal=proposal)
        mock = _mock_client(generate_threat_model=AsyncMock(return_value=res))
        ctx = _mock_ctx()
        with _patch_client(mock):
            out = await generate_threat_model(
                server_version="0", feature_description="x", ctx=ctx, confirm_estimate=True)
        assert out["controls_status"] == "proposed"
        assert out["controls_expected"] == 4
        assert out["proposal"] == proposal

    @pytest.mark.asyncio
    async def test_generate_omits_controls_status_when_inline(self) -> None:
        mock = _mock_client()  # default result has no controls_status
        ctx = _mock_ctx()
        with _patch_client(mock):
            out = await generate_threat_model(
                server_version="0", feature_description="x", ctx=ctx, confirm_estimate=True)
        assert "controls_status" not in out


class TestStrengthenControls:
    @pytest.mark.asyncio
    async def test_estimate_is_the_default(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await strengthen_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result["started"] is False
        assert result["estimate"]["credits"] == 15.0
        mock.strengthen_controls.assert_awaited_once_with(
            "tm-001", co_ids=None, confirm_estimate=False,
            model_version=None, set_revision=None)

    @pytest.mark.asyncio
    async def test_confirm_and_scope_reach_the_client(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await strengthen_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                co_ids="CO2, CO5", confirm_estimate=True,
                model_version=4, set_revision=7)
        mock.strengthen_controls.assert_awaited_once_with(
            "tm-001", co_ids=["CO2", "CO5"], confirm_estimate=True,
            model_version=4, set_revision=7)

    @pytest.mark.asyncio
    async def test_a_refusal_is_returned_not_raised(self) -> None:
        refusal = {"started": False, "http_status": 409,
                   "code": "generation_active", "status": "generating"}
        mock = _mock_client(strengthen_controls=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await strengthen_controls(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                confirm_estimate=True)
        assert result == refusal

    def test_the_status_tool_names_the_diagnosis(self) -> None:
        """A completed generation that has not strengthened reads complete;
        an agent must learn from the status tool that strengthening is a
        separate, asked-for step and where its diagnosis is."""
        doc = get_control_generation_status.__doc__ or getattr(
            getattr(get_control_generation_status, "fn", None), "__doc__", "") or ""
        assert "strengthening" in doc and "diagnosis" in doc
        assert "strengthen_controls" in doc and "awaiting_assumption" in doc

    def test_the_tool_says_estimate_first(self) -> None:
        doc = strengthen_controls.__doc__ or getattr(
            getattr(strengthen_controls, "fn", None), "__doc__", "") or ""
        assert "confirm_estimate" in doc and "estimate" in doc
        assert "review queue" in doc


class TestJudgeObjectives:
    @pytest.mark.asyncio
    async def test_estimate_is_the_default(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await judge_objectives(
                server_version="0", model_id="tm-001", ctx=_mock_ctx())
        assert result["confirmed"] is False and result["queued"] == 0
        assert result["estimate"]["credits"] == 6.0
        assert result["ungrouped"] == ["CO9"]
        mock.judge_objectives.assert_awaited_once_with(
            "tm-001", co_ids=None, confirm_estimate=False)

    @pytest.mark.asyncio
    async def test_confirm_and_scope_reach_the_client(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await judge_objectives(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                co_ids="CO2, CO5", confirm_estimate=True)
        mock.judge_objectives.assert_awaited_once_with(
            "tm-001", co_ids=["CO2", "CO5"], confirm_estimate=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("refusal", [
        {"confirmed": False, "queued": 0, "http_status": 409,
         "code": "control_generation_in_progress", "message": "m"},
        {"confirmed": False, "queued": 0, "http_status": 402,
         "code": "insufficient_credits", "message": "m",
         "estimated_credits": 6.0},
    ])
    async def test_a_refusal_is_returned_not_raised(self, refusal: dict) -> None:
        mock = _mock_client(judge_objectives=AsyncMock(return_value=refusal))
        with _patch_client(mock):
            result = await judge_objectives(
                server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                confirm_estimate=True)
        assert result == refusal

    @pytest.mark.asyncio
    async def test_an_unknown_objective_raises(self) -> None:
        import httpx
        request = httpx.Request(
            "POST", "http://x/api/models/tm-001/control-objectives/judge")
        err = httpx.HTTPStatusError(
            "bad", request=request,
            response=httpx.Response(400, json={"detail": "Unknown objective CO99"},
                                    request=request))
        mock = _mock_client(judge_objectives=AsyncMock(side_effect=err))
        with _patch_client(mock):
            with pytest.raises(ToolError, match="400"):
                await judge_objectives(
                    server_version="0", model_id="tm-001", ctx=_mock_ctx(),
                    co_ids="CO99")

    def test_the_tool_says_estimate_first_and_names_ungrouped(self) -> None:
        doc = judge_objectives.__doc__ or getattr(
            getattr(judge_objectives, "fn", None), "__doc__", "") or ""
        assert "confirm_estimate" in doc and "estimate" in doc
        assert "not_judged" in doc and "ungrouped" in doc
        assert "not a repair" in doc

    def test_the_status_tool_sends_not_judged_here(self) -> None:
        """``not_judged`` means nothing is queued and nothing will judge it;
        ``judging`` means wait. An agent that cannot tell them apart either
        waits for ever or pays twice."""
        doc = get_control_generation_status.__doc__ or getattr(
            getattr(get_control_generation_status, "fn", None), "__doc__", "") or ""
        assert "judging" in doc and "judge_objectives" in doc
        assert "still being judged" not in doc


class TestApplyControlChangeset:
    @pytest.mark.asyncio
    async def test_forwards_parsed_ops_to_client(self) -> None:
        result = {
            "model_id": "tm-001", "model_version": 3,
            "change_reason": "dedup restatements onto originals",
            "applied": [
                {"op": "remap", "control_id": "CTRL-03", "co_ids": ["CO1", "CO2"]},
                {"op": "delete", "control_id": "CTRL-09"},
            ],
            "added_control_ids": [],
            "controls_changed": ["CTRL-03", "CTRL-09"],
        }
        mock = _mock_client()
        mock.apply_control_changeset = AsyncMock(return_value=result)
        ops = json.dumps([
            {"op": "remap", "control_id": "CTRL-03", "co_ids": ["CO1", "CO2"]},
            {"op": "delete", "control_id": "CTRL-09", "reason": "duplicate"},
        ])
        with _patch_client(mock):
            out = await apply_control_changeset(
                server_version="0", model_id="tm-001", ops=ops,
                change_reason="dedup restatements onto originals",
            )
        assert out["controls_changed"] == ["CTRL-03", "CTRL-09"]
        mock.apply_control_changeset.assert_awaited_once()
        args = mock.apply_control_changeset.await_args
        assert args.args[0] == "tm-001"
        assert isinstance(args.args[1], list) and len(args.args[1]) == 2
        assert args.args[1][0]["op"] == "remap"

    @pytest.mark.asyncio
    async def test_rejects_malformed_ops_json(self) -> None:
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError):
                await apply_control_changeset(
                    server_version="0", model_id="tm-001",
                    ops="{not json", change_reason="a valid reason here",
                )

    @pytest.mark.asyncio
    async def test_rejects_empty_ops(self) -> None:
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError):
                await apply_control_changeset(
                    server_version="0", model_id="tm-001",
                    ops="[]", change_reason="a valid reason here",
                )

    @pytest.mark.asyncio
    async def test_rejects_short_change_reason(self) -> None:
        ops = json.dumps([{"op": "delete", "control_id": "CTRL-09"}])
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError):
                await apply_control_changeset(
                    server_version="0", model_id="tm-001",
                    ops=ops, change_reason="short",
                )


class TestVerdictDivergenceTools:
    @pytest.mark.asyncio
    async def test_get_forwards_kind_and_dismissed(self) -> None:
        result = {
            "flag_enabled": True,
            "coverage": {"divergences": [
                {"control_id": "CTRL-03", "co_id": "CO-1",
                 "kind": "missing_mapping", "p_covers": 0.98, "rationale": "x"},
                {"control_id": "CTRL-04", "co_id": "CO-2",
                 "kind": "spurious_mapping", "p_covers": 0.01, "rationale": "y"},
            ]},
        }
        mock = _mock_client()
        mock.get_verdict_divergence = AsyncMock(return_value=result)
        with _patch_client(mock):
            out = await get_verdict_divergence(
                server_version="0", model_id="tm-001",
                kind="missing_mapping", include_dismissed=False,
            )
        assert out["coverage"]["divergences"][0]["kind"] == "missing_mapping"
        mock.get_verdict_divergence.assert_awaited_once()
        kwargs = mock.get_verdict_divergence.await_args.kwargs
        assert kwargs["kind"] == "missing_mapping"
        assert kwargs["include_dismissed"] is False

    @pytest.mark.asyncio
    async def test_get_empty_kind_becomes_none(self) -> None:
        mock = _mock_client()
        mock.get_verdict_divergence = AsyncMock(return_value={"flag_enabled": True})
        with _patch_client(mock):
            await get_verdict_divergence(server_version="0", model_id="tm-001")
        assert mock.get_verdict_divergence.await_args.kwargs["kind"] is None

    @pytest.mark.asyncio
    async def test_get_defaults_and_forwards_pagination(self) -> None:
        mock = _mock_client()
        mock.get_verdict_divergence = AsyncMock(return_value={"flag_enabled": True})
        with _patch_client(mock):
            await get_verdict_divergence(server_version="0", model_id="tm-001")
            default_kwargs = mock.get_verdict_divergence.await_args.kwargs
            assert default_kwargs["limit"] == 100
            assert default_kwargs["offset"] == 0
            await get_verdict_divergence(
                server_version="0", model_id="tm-001", limit=500, offset=100,
            )
        kwargs = mock.get_verdict_divergence.await_args.kwargs
        assert kwargs["limit"] == 500
        assert kwargs["offset"] == 100

    @pytest.mark.asyncio
    async def test_get_clamps_pagination_bounds(self) -> None:
        mock = _mock_client()
        mock.get_verdict_divergence = AsyncMock(return_value={"flag_enabled": True})
        with _patch_client(mock):
            await get_verdict_divergence(
                server_version="0", model_id="tm-001", limit=9000, offset=-5,
            )
        kwargs = mock.get_verdict_divergence.await_args.kwargs
        assert kwargs["limit"] == 500
        assert kwargs["offset"] == 0

    @pytest.mark.asyncio
    async def test_accept_forwards_parsed_items(self) -> None:
        result = {"applied": [{"control_id": "CTRL-03", "co_id": "CO-1"}],
                  "skipped": [], "controls_updated": ["CTRL-03"]}
        mock = _mock_client()
        mock.accept_coverage_divergences = AsyncMock(return_value=result)
        items = json.dumps([
            {"control_id": "CTRL-03", "co_id": "CO-1", "kind": "missing_mapping"},
        ])
        with _patch_client(mock):
            out = await resolve_verdict_divergences(
                server_version="0", model_id="tm-001", action="accept", items=items,
                reason="accept high-confidence coverage divergences",
            )
        assert out["controls_updated"] == ["CTRL-03"]
        args = mock.accept_coverage_divergences.await_args.args
        assert args[1][0]["kind"] == "missing_mapping"
        assert args[2] == "accept high-confidence coverage divergences"

    @pytest.mark.asyncio
    async def test_accept_rejects_bad_json_and_short_reason(self) -> None:
        mock = _mock_client()
        mock.accept_coverage_divergences = AsyncMock()
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await resolve_verdict_divergences(
                    server_version="0", model_id="tm-001", action="accept",
                    items="{bad", reason="a valid reason here",
                )
            with pytest.raises(ToolError, match="at least 10"):
                await resolve_verdict_divergences(
                    server_version="0", model_id="tm-001", action="accept",
                    items=json.dumps([{"control_id": "C", "co_id": "CO", "kind": "missing_mapping"}]),
                    reason="short",
                )
        mock.accept_coverage_divergences.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_dismiss_forwards_items_and_reason(self) -> None:
        mock = _mock_client()
        mock.dismiss_verdict_divergences = AsyncMock(
            return_value={"dismissed": [{"co_id": "CO-2"}], "skipped": []})
        mock.accept_coverage_divergences = AsyncMock()
        items = json.dumps([
            {"kind": "spurious_mapping", "co_id": "CO-2", "control_id": "CTRL-04"},
        ])
        with _patch_client(mock):
            out = await resolve_verdict_divergences(
                server_version="0", model_id="tm-001", action="dismiss", items=items,
                reason="ok",
            )
        assert out["dismissed"][0]["co_id"] == "CO-2"
        mock.dismiss_verdict_divergences.assert_awaited_once()
        mock.accept_coverage_divergences.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_dismiss_rejects_empty_reason(self) -> None:
        items = json.dumps([{"kind": "spurious_mapping", "co_id": "CO-2", "control_id": "C"}])
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError):
                await resolve_verdict_divergences(
                    server_version="0", model_id="tm-001", action="dismiss",
                    items=items, reason="  ",
                )

    @pytest.mark.asyncio
    async def test_an_unknown_action_is_refused(self) -> None:
        items = json.dumps([{"kind": "spurious_mapping", "co_id": "CO-2", "control_id": "C"}])
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError, match="action must be"):
                await resolve_verdict_divergences(
                    server_version="0", model_id="tm-001", action="reject",
                    items=items, reason="a valid reason here",
                )


# ------------------------------------------------------------------
# Agent work orders, reconcile, proposals, design leverage, provenance
# ------------------------------------------------------------------


class TestGetControlWorkOrder:
    @pytest.mark.asyncio
    async def test_returns_work_order_verbatim(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_control_work_order(
                server_version="0", model_id="tm-001", control_id="CTRL-01")
        assert result["control"]["id"] == "CTRL-01"
        assert result["assertion_contract"]["submit_with"] == "submit_assertions"
        assert result["delegation"]["agent"] == "ci-agent"
        mock.get_control_work_order.assert_awaited_once_with("tm-001", "CTRL-01")


_COUNTS = {"since": "ab" * 20, "files": 3, "in_none": 1, "components": {"C1": 2}}


class TestReconcileModel:
    @pytest.mark.asyncio
    async def test_success_parses_paths_and_observations(self) -> None:
        mock = _mock_client()
        obs = json.dumps([
            {"kind": "mechanism_named", "subject_id": "CTRL-01",
             "evidence": {"paths": ["auth/limiter.py"], "note": "token bucket"}},
            {"kind": "component_present",
             "proposal": {"name": "worker", "path": "worker/"}},
        ])
        with _patch_client(mock):
            result = await reconcile_model(
                server_version="0", model_id="tm-001",
                changed=json.dumps(_COUNTS),
                repo_url="https://github.com/org/repo", observations=obs,
            )
        assert result["model_id"] == "tm-001"
        mock.reconcile_model.assert_awaited_once()
        args, kwargs = mock.reconcile_model.await_args
        assert args[0] == "tm-001"
        assert args[1] == _COUNTS
        assert kwargs["repo_url"] == "https://github.com/org/repo"
        assert kwargs["observations"][0]["kind"] == "mechanism_named"
        assert kwargs["observations"][1]["proposal"]["name"] == "worker"

    @pytest.mark.asyncio
    async def test_counts_only_and_never_paths(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await reconcile_model(
                server_version="0", model_id="tm-001", changed=json.dumps(_COUNTS))
            args, kwargs = mock.reconcile_model.await_args
            assert args[1] == _COUNTS
            assert kwargs["observations"] == []
            for bad in ("a.py", '["a.py"]', json.dumps({**_COUNTS, "paths": ["a.py"]}),
                        json.dumps({**_COUNTS, "in_none": -1}),
                        json.dumps({**_COUNTS, "since": "main"}),
                        json.dumps({**_COUNTS, "components": {"C1": "a.py"}})):
                with pytest.raises(ToolError, match="counts, never paths"):
                    await reconcile_model(
                        server_version="0", model_id="tm-001", changed=bad)
        assert mock.reconcile_model.await_count == 1

    @pytest.mark.asyncio
    async def test_bad_json_raises_tool_error(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await reconcile_model(
                    server_version="0", model_id="tm-001", observations="{bad")
            with pytest.raises(ToolError):
                await reconcile_model(
                    server_version="0", model_id="tm-001",
                    observations=json.dumps({"kind": "mechanism_named"}))
            with pytest.raises(ToolError):
                await reconcile_model(
                    server_version="0", model_id="tm-001",
                    observations=json.dumps([{"kind": "not_a_kind"}]))
        mock.reconcile_model.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_discrepancy_with_a_sentence_or_a_claim_is_sent(self) -> None:
        mock = _mock_client()
        obs = [{"kind": "description_drift", "direction": "code_does_more",
                "quote": "Operators may reset the counter"},
               {"kind": "description_drift", "direction": "code_does_less",
                "claim": {"path": "README.md", "line": 12,
                          "quote": "always builds the latest tag"}}]
        with _patch_client(mock):
            await reconcile_model(server_version="0", model_id="tm-001",
                                  observations=json.dumps(obs))
        assert mock.reconcile_model.await_args.kwargs["observations"] == obs
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await reconcile_model(
                    server_version="0", model_id="tm-001",
                    observations=json.dumps([{"kind": "description_drift",
                                              "claim": "README.md"}]))

    @pytest.mark.asyncio
    async def test_nothing_to_reconcile_raises(self) -> None:
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError):
                await reconcile_model(server_version="0", model_id="tm-001")


class TestCreateProposal:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await create_proposal(
                server_version="0", model_id="tm-001", kind="add_component",
                payload=json.dumps({"name": "worker", "path": "worker/"}),
                rationale="A worker process exists in the repo.",
                evidence=json.dumps({"paths": ["worker/main.py"]}),
            )
        assert result["created"] is True
        mock.create_proposal.assert_awaited_once_with(
            "tm-001", "add_component", {"name": "worker", "path": "worker/"},
            "A worker process exists in the repo.",
            evidence={"paths": ["worker/main.py"]},
        )

    @pytest.mark.asyncio
    async def test_empty_evidence_sends_empty_object(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await create_proposal(
                server_version="0", model_id="tm-001", kind="remove_component",
                payload=json.dumps({"component_id": "C1"}), rationale="No code.")
        assert mock.create_proposal.await_args.kwargs["evidence"] == {}

    @pytest.mark.asyncio
    async def test_bad_json_raises_tool_error(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError):
                await create_proposal(
                    server_version="0", model_id="tm-001", kind="add_component",
                    payload="{bad", rationale="r")
            with pytest.raises(ToolError):
                await create_proposal(
                    server_version="0", model_id="tm-001", kind="add_component",
                    payload=json.dumps(["not", "an", "object"]), rationale="r")
            with pytest.raises(ToolError):
                await create_proposal(
                    server_version="0", model_id="tm-001", kind="add_component",
                    payload=json.dumps({"name": "x"}), rationale="r", evidence="{bad")
            with pytest.raises(ToolError):
                await create_proposal(
                    server_version="0", model_id="tm-001", kind="bogus",
                    payload=json.dumps({"name": "x"}), rationale="r")
        mock.create_proposal.assert_not_awaited()


class TestAssumptionProposals:
    @pytest.mark.asyncio
    async def test_assumption_kind_is_accepted(self) -> None:
        mock = _mock_client()
        payload = {"co_id": "CO3", "group_id": 1,
                   "precondition": "Traffic to the API is carried over TLS."}
        with _patch_client(mock):
            await create_proposal(
                server_version="0", model_id="tm-001", kind="assumption",
                payload=json.dumps(payload),
                rationale="Only the hosting environment can guarantee this.")
        assert mock.create_proposal.await_args.args[1] == "assumption"
        assert mock.create_proposal.await_args.args[2] == payload


class TestListProposals:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_proposals(
                server_version="0", model_id="tm-001", status="proposed")
        assert result["count"] == 0
        mock.list_proposals.assert_awaited_once_with("tm-001", status="proposed")


class TestDecideProposal:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await decide_proposal(
                server_version="0", model_id="tm-001", proposal_id="P-1",
                decision="accept", note="ok")
        assert result["effect"] == "applied"
        mock.decide_proposal.assert_awaited_once_with(
            "tm-001", "P-1", "accept", note="ok", expires_at="")

    @pytest.mark.asyncio
    async def test_expiry_reaches_the_client(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await decide_proposal(
                server_version="0", model_id="tm-001", proposal_id="P-2",
                decision="accept", expires_at="2027-03-29T00:00:00Z")
        mock.decide_proposal.assert_awaited_once_with(
            "tm-001", "P-2", "accept", note="", expires_at="2027-03-29T00:00:00Z")

    @pytest.mark.asyncio
    async def test_reconsider_reaches_the_client(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await decide_proposal(
                server_version="0", model_id="tm-001", proposal_id="P-3",
                decision="reconsider", note="rejected in error")
        mock.decide_proposal.assert_awaited_once_with(
            "tm-001", "P-3", "reconsider", note="rejected in error", expires_at="")

    @pytest.mark.asyncio
    async def test_amended_text_reaches_the_client_on_an_acceptance(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await decide_proposal(
                server_version="0", model_id="tm-001", proposal_id="P-4",
                decision="accept", amended_text="  The reworded precondition.  ")
        mock.decide_proposal.assert_awaited_once_with(
            "tm-001", "P-4", "accept", note="", expires_at="",
            amended_text="The reworded precondition.")

    @pytest.mark.asyncio
    async def test_amended_text_is_refused_beside_another_decision(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="amended_text"):
                await decide_proposal(
                    server_version="0", model_id="tm-001", proposal_id="P-4",
                    decision="reject", amended_text="Other words.")
        mock.decide_proposal.assert_not_awaited()

    def test_the_corrections_are_documented(self) -> None:
        doc = decide_proposal.__doc__ or getattr(
            getattr(decide_proposal, "fn", None), "__doc__", "") or ""
        assert "reconsider" in doc and "proposal_reconsidered" in doc
        assert "amended_text" in doc and "amendment_breaks_edit" in doc

    def test_accepting_an_assumption_is_its_own_decision(self) -> None:
        """An agent holding a rule for proposal acceptance must not read it as
        covering an assumption proposal, which accepts the assumption."""
        doc = decide_proposal.__doc__ or getattr(
            getattr(decide_proposal, "fn", None), "__doc__", "") or ""
        assert "assumption_accepted" in doc and "expires_at" in doc

    @pytest.mark.asyncio
    async def test_bad_decision_raises(self) -> None:
        with _patch_client(_mock_client()):
            with pytest.raises(ToolError):
                await decide_proposal(
                    server_version="0", model_id="tm-001", proposal_id="P-1",
                    decision="maybe")

    @pytest.mark.asyncio
    async def test_refusal_surfaces_escalation_id(self) -> None:
        import httpx
        resp = httpx.Response(
            403, json={"detail": {"message": "not delegated", "escalation_id": "ESC-9"}},
            request=httpx.Request("POST", "https://api.mipiti.io/x"))
        err = httpx.HTTPStatusError("403", request=resp.request, response=resp)
        mock = _mock_client(decide_proposal=AsyncMock(side_effect=err))
        with _patch_client(mock):
            with pytest.raises(ToolError) as ei:
                await decide_proposal(
                    server_version="0", model_id="tm-001", proposal_id="P-1",
                    decision="accept")
        assert "ESC-9" in str(ei.value)


class TestGetDesignLeverage:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await get_design_leverage(
                server_version="0", model_id="tm-001", include_design_moves=True, top=3)
        assert result["ranked"][0]["kind"] == "attacker"
        mock.get_design_leverage.assert_awaited_once_with(
            "tm-001", include_design_moves=True, top=3)


class TestGenerateThreatModelProvenance:
    @pytest.mark.asyncio
    async def test_forwards_provenance_when_kind_set(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await generate_threat_model(
                server_version="0", feature_description="x", ctx=_mock_ctx(),
                confirm_estimate=True,
                provenance_kind="code",
                provenance_repo_url="https://github.com/org/repo",
                provenance_commit_sha="abc123", provenance_ref="main")
        prov = mock.generate_threat_model.await_args.kwargs["provenance"]
        assert prov == {
            "kind": "code", "repo_url": "https://github.com/org/repo",
            "commit_sha": "abc123", "ref": "main", "source_ref": "", "source_url": "",
        }

    @pytest.mark.asyncio
    async def test_omits_provenance_when_kind_empty(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await generate_threat_model(
                server_version="0", feature_description="x", ctx=_mock_ctx(),
                confirm_estimate=True)
        assert mock.generate_threat_model.await_args.kwargs["provenance"] is None


class TestListDecisions:
    @pytest.mark.asyncio
    async def test_success(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            result = await list_decisions(
                server_version="0", model_id="tm-001", agent_only=True,
                outside_policy_only=True, decision="proposal_rejected", limit=10)
        assert result["total"] == 1
        assert result["items"][0]["decision"] == "proposal_rejected"
        assert result["items"][0]["agent"] is None
        mock.list_decisions.assert_awaited_once_with(
            "tm-001", agent_only=True, outside_policy_only=True,
            decision="proposal_rejected", limit=10)

    @pytest.mark.asyncio
    async def test_any_kind_the_platform_records_is_passed_through(self) -> None:
        # The platform names the kinds: a kind added there filters here with
        # no release of this package.
        mock = _mock_client()
        with _patch_client(mock):
            await list_decisions(
                server_version="0", model_id="tm-001", decision="coherence_overridden")
        mock.list_decisions.assert_awaited_once_with(
            "tm-001", agent_only=False, outside_policy_only=False,
            decision="coherence_overridden", limit=0)

    @pytest.mark.asyncio
    async def test_defaults_not_sent(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            await list_decisions(server_version="0", model_id="tm-001")
        mock.list_decisions.assert_awaited_once_with(
            "tm-001", agent_only=False, outside_policy_only=False, decision="", limit=0)


class TestJustificationLengthLimit:
    """AI-gated justifications are bounded at 10 to 2000 characters, checked
    before the call so an out-of-range value names the limit."""

    @pytest.mark.asyncio
    async def test_set_mitigation_groups_rejects_over_limit(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="at most 2000 characters"):
                await set_mitigation_groups(
                    server_version="0", model_id="tm-001", co_id="CO1",
                    groups='{"1": ["CTRL-01"]}', ctx=_mock_ctx(),
                    justification="x" * 2001,
                )
        mock.start_set_mitigation_groups.assert_not_called()

    @pytest.mark.asyncio
    async def test_set_mitigation_groups_accepts_limit(self) -> None:
        envelope = {"accepted": True, "co_id": "CO1"}
        mock = _mock_client()
        mock.start_set_mitigation_groups = AsyncMock(return_value={"job_id": "job-mg"})
        mock.get_operation = AsyncMock(return_value={"status": "completed", "result": envelope})
        with _patch_client(mock):
            result = await set_mitigation_groups(
                server_version="0", model_id="tm-001", co_id="CO1",
                groups='{"1": ["CTRL-01"]}', ctx=_mock_ctx(),
                justification="x" * 2000,
            )
        assert result == envelope

    @pytest.mark.asyncio
    async def test_refine_control_rejects_over_limit(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="at most 2000 characters"):
                await refine_control(
                    server_version="0", model_id="tm-001", control_id="CTRL-01",
                    ctx=_mock_ctx(), description="New desc.", justification="x" * 2001,
                )

    @pytest.mark.asyncio
    async def test_set_control_assumption_groups_rejects_over_limit(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="at most 2000 characters"):
                await set_control_assumption_groups(
                    server_version="0", model_id="tm-001", control_id="CTRL-01",
                    groups='{"1": ["AS1"]}', ctx=_mock_ctx(),
                    justification="x" * 2001,
                )

    @pytest.mark.asyncio
    async def test_set_control_assumption_groups_clear_rejects_over_limit(self) -> None:
        mock = _mock_client()
        with _patch_client(mock):
            with pytest.raises(ToolError, match="at most 2000 characters"):
                await set_control_assumption_groups(
                    server_version="0", model_id="tm-001", control_id="CTRL-01",
                    groups="{}", ctx=_mock_ctx(), justification="x" * 2001,
                )
