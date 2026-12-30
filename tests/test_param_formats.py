"""Declared parameter formats: one definition, applied before a submission leaves."""

import json
import re

import pytest

from mipiti_mcp import code_refs
from mipiti_mcp.assertion_types import (
    ASSERTION_TYPES,
    MECHANISM_KINDS,
    MECHANISM_PATTERN,
    SAFE_FORMS,
    SCOPE_ENTRY_PATTERN,
    SINK_KINDS,
    describe_types,
    missing_required_params,
    undeclared_errors,
    undeclared_params,
    validate_param_formats,
)

SITE = "cd" * 32 + "@7.1-9.4"
GOOD = [
    "app/auth.py::require_token",
    "app/auth.py::Auth.require_token",
    "rtl/alu.sv::module:alu",
    "rtl/fsm.sv::always:seq_logic",
    "hdl/ctl.vhd::process:p_ctl",
    "src/lib.rs::impl:Limiter",
    "pkg/x.go::Limiter.Allow",
    "src/lib.rs::struct:Limiter",
    "rtl/bus_if.sv::interface:axi_if",
    "rtl/pkg.sv::package:types_pkg",
    "my dir/auth.py::require_token",
]
BAD = [
    "require_token",
    "app/auth.py",
    "app/auth.py::",
    "app/auth.py::module:",
    "app/auth.py::widget:thing",
    "../app/auth.py::require_token",
    "app/auth.py::require token",
    "app/auth.py::a.b.c",
    " app/auth.py::f",
    "app/auth.py ::f",
    "app/auth.py::Widget:f",
]


@pytest.mark.parametrize("value", GOOD)
def test_accepted_mechanism_forms(value):
    assert re.match(MECHANISM_PATTERN, value)
    assert validate_param_formats("test_attested", {"test": "t", "mechanism": value}) == []


@pytest.mark.parametrize("value", BAD)
def test_refused_mechanism_forms(value):
    assert not re.match(MECHANISM_PATTERN, value)
    errors = validate_param_formats("test_attested", {"test": "t", "mechanism": value})
    assert len(errors) == 1 and "mechanism" in errors[0] and "e.g." in errors[0]


def test_absent_or_unknown_params_are_not_judged():
    assert validate_param_formats("test_attested", {"test": "t"}) == []
    assert validate_param_formats("no_such_type", {"mechanism": "x"}) == []


def test_every_declared_pattern_matches_its_own_example():
    for t in ASSERTION_TYPES:
        for p in t.params:
            if p.pattern and p.example:
                assert re.match(p.pattern, p.example), (t.name, p.name)


async def test_submit_refuses_before_sending(monkeypatch):
    from fastmcp.exceptions import ToolError

    from mipiti_mcp import server

    called = []
    monkeypatch.setattr(server, "_get_client", lambda: called.append(1))
    body = json.dumps([{"type": "test_attested", "params": {"test": "t", "mechanism": "nope"}, "repo": "o/r"}])
    with pytest.raises(ToolError, match="mechanism"):
        await server.submit_assertions(server_version="x", model_id="m", assertions_json=body, control_id="c")
    with pytest.raises(ToolError, match="mechanism"):
        await server.submit_assertions(
            server_version="x", model_id="m", functional_test_id="f", assertions_json=body,
        )
    assert called == []


@pytest.mark.parametrize("kind", MECHANISM_KINDS)
def test_every_kind_is_accepted(kind):
    assert re.match(MECHANISM_PATTERN, f"src/a.sv::{kind}:name_1")


def test_kinds_are_distinct_lowercase_identifiers():
    assert len(set(MECHANISM_KINDS)) == len(MECHANISM_KINDS)
    assert all(k == k.lower() and k.isidentifier() for k in MECHANISM_KINDS)


# ---------------------------------------------------------------------------
# Array-valued params carry an item schema; both sides apply it.
# ---------------------------------------------------------------------------

_SDD = {
    "scope": ["src/db/**/*.py", "src/api/queries.py"],
    "sinks": [{"callee": "execute", "positions": [0]}, {"callee": "query", "kind": "macro"}],
    "safe_forms": ["parameter_binding", "literal"],
    "property": "Every SQL statement reaches the driver with data bound as parameters.",
}
_TB = {
    "scope": ["src/"],
    "sinks": [{"callee": "execute"}],
    "boundary_type": "sql.Identifier",
    "constructors": ["sql.Identifier", "SafeSql.literal"],
    "property": "Every identifier reaching the driver was built through the boundary type.",
}


def test_well_formed_witnesses_pass():
    assert validate_param_formats("sink_default_deny", _SDD) == []
    assert validate_param_formats("typed_boundary", _TB) == []


def _one(type_name, override):
    base = dict(_SDD if type_name == "sink_default_deny" else _TB)
    base.update(override)
    errors = validate_param_formats(type_name, base)
    assert len(errors) == 1, errors
    return errors[0]


@pytest.mark.parametrize("entry", ["src/**", "rtl/top.v", "my dir/x.py", "..foo/x", "a/.../b"])
def test_scope_entries_accepted(entry):
    assert re.match(SCOPE_ENTRY_PATTERN, entry)


@pytest.mark.parametrize("entry", ["../x", "a/../b", "/abs/x", " src", "src ", "", "a/..", "..", "x\ny"])
def test_scope_entries_refused(entry):
    assert not re.match(SCOPE_ENTRY_PATTERN, entry)
    assert "'scope'" in _one("sink_default_deny", {"scope": [entry]})


def test_scope_must_be_a_non_empty_array():
    assert "expected a JSON array" in _one("sink_default_deny", {"scope": "src/"})
    assert "at least 1" in _one("sink_default_deny", {"scope": []})


def test_sinks_need_a_callee_and_a_known_kind():
    assert "lacks 'callee'" in _one("sink_default_deny", {"sinks": [{"kind": "call"}]})
    assert "is not an object" in _one("sink_default_deny", {"sinks": ["execute"]})
    # A place that is stored into, or a module that is placed, is not called.
    for kind in ("assign", "instantiate", "store"):
        assert "'kind' is not one of" in _one("sink_default_deny", {"sinks": [{"callee": "x", "kind": kind}]})
    for kind in SINK_KINDS:
        assert validate_param_formats("sink_default_deny", {**_SDD, "sinks": [{"callee": "x", "kind": kind}]}) == []


def test_safe_forms_is_a_non_empty_subset_without_repeats():
    assert SAFE_FORMS == ("literal", "named_constant", "literal_concat", "parameter_binding")
    assert "at least 1" in _one("sink_default_deny", {"safe_forms": []})
    assert "is not one of" in _one("sink_default_deny", {"safe_forms": ["tainted"]})
    assert "repeats" in _one("sink_default_deny", {"safe_forms": ["literal", "literal"]})
    assert validate_param_formats("sink_default_deny", {**_SDD, "safe_forms": list(SAFE_FORMS)}) == []


def test_allowlist_entries_carry_a_reviewed_reason():
    entry = {"file": "src/db/admin.py", "site": SITE, "callee": "execute",
             "reason": "table name from a fixed enum", "reviewed_by": "a.reviewer"}
    assert validate_param_formats("sink_default_deny", {**_SDD, "allowlist": [entry]}) == []
    for missing in ("file", "site", "callee", "reason", "reviewed_by"):
        bad = {k: v for k, v in entry.items() if k != missing}
        assert f"lacks '{missing}'" in _one("sink_default_deny", {"allowlist": [bad]})
    assert "lacks 'reason'" in _one("sink_default_deny", {"allowlist": [{**entry, "reason": "  "}]})


def test_wrappers_and_constructors_are_names():
    assert validate_param_formats("sink_default_deny", {**_SDD, "wrappers": ["run_query", "db::run", "$readmemh"]}) == []
    assert "item 0" in _one("sink_default_deny", {"wrappers": ["run query"]})
    assert "item 1" in _one("typed_boundary", {"constructors": ["ok", "not ok"]})
    assert "at least 1" in _one("typed_boundary", {"constructors": []})


def test_boundary_type_and_property_are_scalars_with_a_form():
    assert "'boundary_type'" in _one("typed_boundary", {"boundary_type": "Safe Sql"})
    assert validate_param_formats("typed_boundary", {**_TB, "boundary_type": "pkg::safe_addr_t"}) == []
    assert "'property'" in _one("typed_boundary", {"property": "short"})
    assert "'property'" in _one("typed_boundary", {"property": "one line\nand another line of text"})
    assert "not a string" in _one("typed_boundary", {"property": ["a", "b"]})


def test_string_pattern_params_are_unchanged_by_the_array_branch():
    assert validate_param_formats("test_attested", {"test": "t", "mechanism": "app/a.py::f"}) == []
    errors = validate_param_formats("test_attested", {"test": "t", "mechanism": ["app/a.py::f"]})
    assert len(errors) == 1 and "not a string" in errors[0]


def test_every_array_example_validates_against_its_own_schema():
    for t in ASSERTION_TYPES:
        for p in t.params:
            if p.structure == "array":
                assert validate_param_formats(t.name, {p.name: json.loads(p.example)}) == [], (t.name, p.name)


def test_the_item_schema_is_exposed_as_data():
    (entry,) = describe_types(["sink_default_deny"])
    params = {p["name"]: p for p in entry["required_params"] + entry["optional_params"]}
    assert params["safe_forms"]["item_schema"] == {"min_items": 1, "enum": list(SAFE_FORMS)}
    assert params["sinks"]["item_schema"]["required_keys"] == ["callee"]
    assert params["sinks"]["item_schema"]["key_enums"] == {"kind": list(SINK_KINDS)}
    assert params["scope"]["item_schema"]["item_pattern"] == SCOPE_ENTRY_PATTERN
    assert params["property"]["pattern"]
    assert "structure" not in params["property"]


# ---------------------------------------------------------------------------
# Required params: a submission that omits one is refused before it is sent.
# ---------------------------------------------------------------------------


def test_a_complete_submission_requires_nothing_more():
    assert missing_required_params("sink_default_deny", _SDD) == []
    assert missing_required_params("typed_boundary", _TB) == []
    assert missing_required_params("file_exists", {"file": "a.py"}) == []


def test_the_absent_required_params_are_named_one_by_one():
    """A template that names one type and fills another type's parameter set
    is well-formed in every value it carries, so only the absence check sees
    it. Each missing key is named, in the words the API uses on arrival."""
    template = {k: v for k, v in _SDD.items()}
    errors = missing_required_params("typed_boundary", template)
    assert errors == [
        "Missing required param 'boundary_type' for type 'typed_boundary'",
        "Missing required param 'constructors' for type 'typed_boundary'",
    ]
    assert validate_param_formats("typed_boundary", template) == []


def test_an_optional_param_is_never_required():
    assert missing_required_params("sink_default_deny", {**_SDD, "allowlist": []}) == []
    without_optional = {k: v for k, v in _SDD.items()}
    assert "wrappers" not in without_optional
    assert missing_required_params("sink_default_deny", without_optional) == []


def test_a_platform_target_stands_in_for_a_file():
    """``target`` replaces ``file`` on the types that declare it, so a
    submission carrying one is not asked for the other."""
    assert missing_required_params("pattern_matches", {"pattern": "x"}) == [
        "Missing required param 'file' for type 'pattern_matches'"
    ]
    assert missing_required_params(
        "pattern_matches", {"pattern": "x", "target": "feature_description"}) == []


def test_an_unpublished_type_requires_nothing():
    assert missing_required_params("no_such_type", {}) == []
    assert missing_required_params("file_exists", None) == [
        "Missing required param 'file' for type 'file_exists'"
    ]


def test_every_declared_param_is_accepted():
    for t in ASSERTION_TYPES:
        assert undeclared_params(t.name, {p.name: "x" for p in t.params}) == [], t.name
    # Refused in words of its own, and nothing to refuse of an unknown type.
    assert undeclared_params("file_exists", {"file": "a.py", "covers": ["CO-01"]}) == []
    assert undeclared_params("no_such_type", {"file": "a.py"}) == []


def test_a_param_the_type_does_not_declare_is_refused_without_its_value():
    errors = undeclared_errors("file_exists", {"file": "a.py", "notes": "src/secret/place.py"})
    assert errors == ["Type 'file_exists' takes no param 'notes'"]


async def test_submit_refuses_an_undeclared_param_before_sending(monkeypatch):
    from fastmcp.exceptions import ToolError

    from mipiti_mcp import server

    called = []
    monkeypatch.setattr(server, "_get_client", lambda: called.append(1))
    body = json.dumps([{"type": "file_exists", "params": {"file": "a.py", "notes": "b"},
                        "repo": "o/r"}])
    with pytest.raises(ToolError, match="takes no param 'notes'"):
        await server.submit_assertions(
            server_version="x", model_id="m", assertions_json=body, control_id="c")
    assert called == []


async def test_submit_refuses_an_incomplete_submission_before_sending(monkeypatch):
    from fastmcp.exceptions import ToolError

    from mipiti_mcp import server

    called = []
    monkeypatch.setattr(server, "_get_client", lambda: called.append(1))
    body = json.dumps([{"type": "typed_boundary", "params": dict(_SDD), "repo": "o/r"}])
    with pytest.raises(ToolError, match="boundary_type"):
        await server.submit_assertions(
            server_version="x", model_id="m", assertions_json=body, control_id="c")
    assert called == []


def test_the_binding_form_is_read_from_the_value_not_the_position():
    """``parameter_binding`` is recorded from the shape of the value at the
    site, and what it establishes is that the statement is fixed. The
    published text has to say both, or an author admits it for a sink that
    reads one of the bound entries as the statement."""
    spec = next(t for t in ASSERTION_TYPES if t.name == "sink_default_deny")
    forms = next(p for p in spec.params if p.name == "safe_forms").description
    assert "read from the value's own shape, never from the position it occupies" in forms
    assert "takes the structure as data" in forms
    assert "a literal at the position with the data in a separate" not in forms


# --- an unfilled blank is refused, whatever format the param declares -------

def test_a_param_left_as_the_blank_is_refused_even_with_no_declared_format():
    """The guidance offers a skeleton whose values are questions. A param that
    declares a pattern refuses its own blank as a format error; a param that
    declares none would otherwise accept the question as an answer, and a
    submission that passes while saying nothing about the caller's code is
    recorded as a claim until some later check catches it."""
    errors = validate_param_formats("test_attested", {
        "test": "<test id that fails without the control>",
        "mechanism": "<file>::<symbol of the guard>",
    })
    assert any("'test'" in e for e in errors), errors
    assert any("'mechanism'" in e for e in errors), errors


def test_a_filled_submission_of_the_same_shape_passes():
    """So the refusal above is about the blank, not about the type."""
    assert validate_param_formats("test_attested", {
        "test": "tests/test_auth.py::test_rejects_expired_token",
        "mechanism": "app/auth.py::require_token",
    }) == []


def test_a_blank_inside_an_array_is_refused_and_named():
    errors = validate_param_formats("sink_default_deny", {
        "scope": ["<path of each component on the path>"],
        "sinks": [{"callee": "execute", "positions": [0]}],
        "safe_forms": ["parameter_binding"],
        "property": "Every statement reaches the driver with data bound as parameters.",
    })
    assert [e for e in errors if "'scope'" in e], errors
    assert not [e for e in errors if "'sinks'" in e or "'safe_forms'" in e], errors


@pytest.mark.parametrize("value", [
    "count < limit",
    "the handler rejects a token issued <before> the rotation",
    "a<b",
    "<",
    "<>",
])
def test_a_value_that_merely_carries_an_angle_bracket_is_not_a_blank(value):
    """A property sentence is prose, and prose contains comparisons. Only a
    whole value of the form ``<...>`` is the question copied across."""
    errors = validate_param_formats("sink_default_deny", {"property": value})
    assert not [e for e in errors if "blank" in e], errors


def test_a_blank_nested_in_an_object_is_refused_and_placed():
    """A param declaring an array of objects carries its questions one level
    further in than a plain array does. A check reading only the top of the
    value accepts the skeleton exactly where it is least filled."""
    errors = validate_param_formats("sink_default_deny", {
        "scope": ["services/api"],
        "sinks": [{"callee": "<the call that realises this clause>"}],
        "safe_forms": ["literal"],
        "property": "Every statement reaches the driver with data bound as parameters.",
    })
    sinks = [e for e in errors if "'sinks'" in e]
    assert sinks, errors
    assert "item 0.callee" in sinks[0], sinks[0]
    assert not [e for e in errors if "'scope'" in e or "'property'" in e], errors


def test_the_same_submission_with_the_blank_answered_passes():
    assert validate_param_formats("sink_default_deny", {
        "scope": ["services/api"],
        "sinks": [{"callee": "execute", "positions": [0]}],
        "safe_forms": ["literal"],
        "property": "Every statement reaches the driver with data bound as parameters.",
    }) == []


# --- the allowlist's site is the form a run can resolve ----------------------

def _allowlisted(site):
    return validate_param_formats("sink_default_deny", {
        "scope": ["src/db/**/*.py"],
        "sinks": [{"callee": "execute", "positions": [0]}],
        "safe_forms": ["literal"],
        "property": "Every statement reaches the driver with data bound as parameters.",
        "allowlist": [{"file": "src/db/a.py", "site": site, "callee": "execute",
                       "reason": "table name from a fixed enum", "reviewed_by": "a.reviewer"}],
    })


@pytest.mark.parametrize("site", [SITE, f" {SITE} ", "mp1.0a1b2c3d." + "A" * 16])
def test_the_code_around_a_call_locates_an_allowlisted_site(site):
    assert _allowlisted(site) == []


def test_the_form_published_is_the_form_encrypted():
    """What the schema takes in clear is what the path key encrypts."""
    pattern = dict(next(p for p in _schema_specs("sink_default_deny") if p.name == "allowlist").key_patterns)["site"]
    assert pattern.startswith(f"(?:{code_refs.SITE.pattern}|") and code_refs.SITE.fullmatch(SITE)


@pytest.mark.parametrize("site", ["42", "handle_request", "app.py::handle", "0", SITE[:64], SITE + "x", "", "  "])
def test_anything_else_is_refused_where_it_is_written(site):
    """A run resolves an allowlist entry against the code around the call, so
    an entry naming anything else matches no site and fails the check. Refusing it
    at submission names the key; refusing it at run time names a stale entry,
    which sends the reader to the wrong problem."""
    errors = [e for e in _allowlisted(site) if "'allowlist'" in e]
    assert errors, f"{site!r} was accepted"
    assert "'site'" in errors[0], errors[0]


def test_a_per_key_constraint_needs_object_items():
    """A key pattern on a param whose items are plain strings constrains
    nothing, and would read in the published schema as a rule that applies."""
    from mipiti_mcp.assertion_types import ParamSpec, _array_violation

    plain = ParamSpec("x", "d", structure="array", key_patterns=(("site", r"\d+$"),))
    # No required_keys, so items are strings and the per-key branch is unreachable.
    assert _array_violation(plain, ["anything"]) is None


def test_the_published_schema_carries_the_key_constraint():
    """A consumer reading the schema has to see the same rule the validator
    applies, or it learns the shape only by being refused."""
    spec = next(t for t in ASSERTION_TYPES if t.name == "sink_default_deny")
    described = describe_types([spec.name])
    assert "site" in json.dumps(described)
    param = next(
        p for p in _schema_params(spec.name) if p["name"] == "allowlist"
    )
    published = param["item_schema"]["key_patterns"]["site"]
    assert published == dict(next(p for p in spec.params if p.name == "allowlist")
                             .key_patterns)["site"]
    # The code around the call, or that encrypted; never a symbol or a line.
    for good in (SITE, "mp1.0a1b2c3d." + "A" * 16):
        assert re.match(published, good), good
    for bad in ("42", "render", "mp1.x", SITE + " "):
        assert not re.match(published, bad), bad


_GATED = {
    "file": "src/orders.py", "function": "Orders.approve", "check": "self.policy.check",
    "property": "An order is approved only after the approver's role has been checked.",
}


@pytest.mark.parametrize("extra", [
    {},
    {"argument": "0", "source": ["request.user"]},
    {"argument": "receiver", "source": ["parse", "request.cert", "[1]"]},
    {"argument": "user", "source": ["load", ".cert"], "passes": "true", "on_refusal": "nothing"},
    {"passes": "null", "on_refusal": "None", "before": ["log.info", "Clock::now", "ctx->trace"]},
    {"function": "Orders::approve", "check": "policy.valid?"},
    {"function": "Orders#approve", "check": "this?.policy?.check"},
    {"check": "$this->policy->check"},
])
def test_accepted_gate_claims(extra):
    params = {**_GATED, **extra}
    assert missing_required_params("function_gated", params) == []
    assert validate_param_formats("function_gated", params) == []
    assert undeclared_errors("function_gated", params) == []


@pytest.mark.parametrize("extra, named", [
    ({"function": "approve(order)"}, "function"),
    ({"function": ""}, "function"),
    ({"check": "check(user)"}, "check"),
    ({"check": "a b"}, "check"),
    ({"argument": "-1"}, "argument"),
    ({"argument": "request.user"}, "argument"),
    ({"source": []}, "source"),
    ({"source": "request.user"}, "source"),
    ({"source": ["a\nb"]}, "source"),
    ({"passes": "maybe"}, "passes"),
    ({"passes": "true\n"}, "passes"),
    ({"on_refusal": " "}, "on_refusal"),
    ({"before": ["log.info(x)"]}, "before"),
    ({"property": "short"}, "property"),
    ({"property": "<the property>"}, "property"),
])
def test_refused_gate_claims(extra, named):
    errors = validate_param_formats("function_gated", {**_GATED, **extra})
    assert len(errors) == 1 and f"'{named}'" in errors[0]


def test_a_gate_is_about_a_file_of_the_repository():
    without = {k: v for k, v in _GATED.items() if k != "file"}
    assert missing_required_params("function_gated", without)
    assert undeclared_errors("function_gated", {**without, "target": "feature_description"})


def test_the_example_of_a_gate_is_one_that_is_accepted():
    example = next(t for t in ASSERTION_TYPES if t.name == "function_gated").example
    assert missing_required_params("function_gated", example) == []
    assert validate_param_formats("function_gated", example) == []


def _schema_specs(type_name):
    return next(t for t in ASSERTION_TYPES if t.name == type_name).params


def _schema_params(type_name):
    from mipiti_mcp.assertion_types import _describe_param
    return [_describe_param(p) for p in _schema_specs(type_name)]
