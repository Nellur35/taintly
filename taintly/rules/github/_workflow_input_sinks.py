"""Shared executable-sink model for GitHub workflow inputs.

Both workflow-dispatch inputs and reusable-workflow inputs become dangerous
when Actions substitutes them into code.  Keep that classification in one
place so rules do not disagree about which YAML fields execute text.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from taintly.eventguard import event_guard_verdict
from taintly.parsers.gha_expr import (
    ExprSyntaxError,
    exact_result_provenance_segments,
    iter_expression_bodies,
    result_provenance_paths,
)
from taintly.parsers.structural import EventKind, walk_workflow
from taintly.workflow_aware_pattern import PredicateContext, WorkflowAwarePattern

_INPUTS_REF_FALLBACK_RE = re.compile(
    r"\b(?P<namespace>github\s*\.\s*event\s*\.\s*inputs|inputs)\s*"
    r"(?:\.\s*(?P<dot>[a-zA-Z_][a-zA-Z0-9_-]*)|"
    r"\[\s*['\"](?P<bracket>[^'\"]+)['\"]\s*\])",
    re.IGNORECASE,
)

_SAFE_INPUT_TYPES = frozenset({"boolean", "choice", "environment", "number"})
_DISPATCH_TEXT_INPUT_FIELDS = frozenset({"default", "description", "required", "type"})

# Action inputs whose values are interpreted as shell or script source.  This
# is deliberately action-specific: a generic ``with.command`` or
# ``with.script`` key is data unless the action's contract says it executes it.
SHELL_EXECUTING_ACTION_SLOTS: frozenset[tuple[str, str]] = frozenset(
    {
        ("actions/github-script", "script"),
        ("nick-fields/retry", "command"),
        ("nick-fields/retry", "new_command"),
        ("nick-fields/retry", "on_retry_command"),
        ("azure/cli", "inlinescript"),
        ("azure/powershell", "inlinescript"),
        ("appleboy/ssh-action", "script"),
        ("garygrossgarten/github-action-ssh", "command"),
        ("testdriverai/action", "prerun"),
    }
)


def _action_name(uses_value: str) -> str:
    if not uses_value:
        return ""
    head = uses_value.split("@", 1)[0].strip()
    parts = head.split("/")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}".lower()
    return head.lower()


def _declared_input_types(
    ctx: PredicateContext,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Return lower-cased dispatch and reusable-workflow input type maps."""
    by_namespace: dict[str, dict[str, set[str]]] = {
        "workflow_dispatch": {},
        "workflow_call": {},
    }
    for leaf in ctx.leaves:
        leaf_path = leaf.path
        if (
            len(leaf_path) == 5
            and leaf_path[0] == "on"
            and leaf_path[1] in by_namespace
            and leaf_path[2] == "inputs"
            and isinstance(leaf_path[3], str)
            and leaf_path[4] == "type"
            and leaf.value
        ):
            by_namespace[leaf_path[1]].setdefault(leaf_path[3].lower(), set()).add(
                leaf.value.lower()
            )
    return by_namespace["workflow_dispatch"], by_namespace["workflow_call"]


def _input_source_is_safe(
    source: str,
    dispatch_types: dict[str, set[str]],
    call_types: dict[str, set[str]],
) -> bool:
    """Whether every applicable declaration constrains this input's bytes."""
    source = source.lower()
    event_prefix = "github.event.inputs."
    if source.startswith(event_prefix):
        name = source[len(event_prefix) :].split(".", 1)[0]
        types = dispatch_types.get(name, set())
    elif source.startswith("inputs."):
        name = source[len("inputs.") :].split(".", 1)[0]
        types = dispatch_types.get(name, set()) | call_types.get(name, set())
    else:
        return False
    return bool(types) and types <= _SAFE_INPUT_TYPES


def _input_sources(value: str) -> list[str]:
    sources: list[str] = []
    for body in iter_expression_bodies(value or ""):
        try:
            sources.extend(result_provenance_paths(body))
        except ExprSyntaxError:
            for match in _INPUTS_REF_FALLBACK_RE.finditer(body):
                namespace = match.group("namespace").replace(" ", "").lower()
                name = match.group("dot") or match.group("bracket")
                sources.append(f"{namespace}.{name}")
    return [
        source
        for source in sources
        if source in {"inputs", "github.event.inputs"}
        or source.startswith("inputs.")
        or source.startswith("github.event.inputs.")
    ]


def has_data_bearing_input(value: str, ctx: PredicateContext) -> bool:
    """Return true when executable text contains an unconstrained input."""
    input_sources = _input_sources(value)
    if not input_sources:
        return False
    if any(source in {"inputs", "github.event.inputs"} for source in input_sources):
        return True

    dispatch_types, call_types = _declared_input_types(ctx)
    return any(
        not _input_source_is_safe(source, dispatch_types, call_types) for source in input_sources
    )


def _references_input(value: str, input_name: str) -> bool:
    expected = f"inputs.{input_name}".lower()
    return any(
        source.lower() in {"inputs", expected} or source.lower().startswith(expected + ".")
        for source in _input_sources(value)
    )


def _is_step_execution_path(path: tuple[object, ...], ctx: PredicateContext) -> bool:
    if (
        len(path) >= 5
        and path[0] == "jobs"
        and path[2] == "steps"
        and isinstance(path[3], int)
        and path[-1] == "run"
    ):
        return True
    if (
        len(path) == 6
        and path[0] == "jobs"
        and path[2] == "steps"
        and isinstance(path[3], int)
        and path[4] == "with"
        and isinstance(path[5], str)
    ):
        slot = (_action_name(ctx.step_uses(path) or ""), path[5].lower())
        return slot in SHELL_EXECUTING_ACTION_SLOTS
    return False


def _manual_input_names(value: str) -> set[str]:
    names = set()
    try:
        for body in iter_expression_bodies(value):
            for parts in exact_result_provenance_segments(body):
                if parts[:-1] in {("inputs",), ("github", "event", "inputs")}:
                    names.add(parts[-1])
    except ExprSyntaxError:
        return set()
    return names


@dataclass(frozen=True)
class _DispatchInputContext:
    notes: tuple[str, ...]


class WorkflowInputExecutablePattern(WorkflowAwarePattern):
    """Attach an owning manual-input declaration to direct shell findings."""

    def context_notes_for_matches(
        self, content: str, filepath: str, matches: list[tuple[int, str]]
    ) -> list[_DispatchInputContext | None] | None:
        if not matches:
            return None
        events = tuple(
            walk_workflow(filepath, content=content, include_keys=True, include_merge_origins=True)
        )
        if any(e.kind in {EventKind.ERROR, EventKind.CUTOFF} or e.merge_origins for e in events):
            return None
        keys = Counter(e.path for e in events if e.kind == EventKind.MAP_KEY)
        leaves = tuple(e for e in events if e.kind == EventKind.LEAF_SCALAR)
        leaf_paths = {e.path for e in leaves}
        if any(count > 1 for count in keys.values()) or len(leaf_paths) != len(leaves):
            return None
        ctx = PredicateContext(leaves)
        declaration_prefix = ("on", "workflow_dispatch", "inputs")
        declarations = [
            e
            for e in events
            if e.kind == EventKind.MAP_KEY
            and e.path[:-1] == declaration_prefix
            and isinstance(e.path[-1], str)
            and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]*", e.path[-1])
        ]
        name_counts = Counter(str(e.path[-1]).lower() for e in declarations)
        declared_fields: dict[tuple[object, ...], list[tuple[object, ...]]] = {}
        for path in keys:
            if len(path) == 5 and path[:3] == declaration_prefix:
                declared_fields.setdefault(path[:-1], []).append(path)
        free_text = {}
        for declaration in declarations:
            name = str(declaration.path[-1]).lower()
            type_path = declaration.path + ("type",)
            kind = ctx.get_value(type_path)
            fields = declared_fields.get(declaration.path)
            if name_counts[name] != 1 or not fields:
                continue
            if any(
                field[-1] not in _DISPATCH_TEXT_INPUT_FIELDS or field not in leaf_paths
                for field in fields
            ):
                continue
            if kind == "string" or (kind is None and type_path not in keys):
                free_text[name] = (declaration.line, kind)
        if not free_text:
            return None

        lines = {line for line, _ in matches}
        owners: Counter[int] = Counter()
        evidence: dict[int, _DispatchInputContext] = {}
        for leaf in leaves:
            step_execution = _is_step_execution_path(leaf.path, ctx)
            path = leaf.path
            caller_input = len(path) == 4 and path[0] == "jobs" and path[2] == "with"
            if not step_execution and not caller_input:
                continue
            run = step_execution and path[-1] == "run"
            guard_paths = (path[:2] + ("if",), path[:4] + ("if",)) if run else ()
            malformed_guard = any(
                guard in keys and guard not in leaf_paths for guard in guard_paths
            )
            guards = tuple(
                event_guard_verdict(ctx.get_value(guard), "workflow_dispatch")
                for guard in guard_paths
            )
            for line, value in leaf.block_lines or ((leaf.line, leaf.value or ""),):
                if line not in lines:
                    continue
                owners[line] += 1
                if not run or malformed_guard or False in guards:
                    continue
                names = _manual_input_names(value)
                notes = []
                for name in sorted(names & free_text.keys()):
                    source_line, kind = free_text[name]
                    source_type = (
                        "declared as string" if kind == "string" else "without an explicit type"
                    )
                    notes.append(
                        f"Manual workflow_dispatch input '{name}' ({source_type}, line {source_line}) "
                        "can be substituted into this step's executable source. This evidence applies "
                        "to the manual entry; inputs supplied by reusable callers are separate."
                    )
                if notes:
                    if None in guards:
                        notes.append(
                            "The owning conditions for this manual path require runtime evaluation."
                        )
                    evidence[line] = _DispatchInputContext(tuple(notes))
        return [evidence.get(line) if owners[line] == 1 else None for line, _ in matches]


def _resolve_local_workflow(
    ctx: PredicateContext, job_id: object, visited: frozenset[Path]
) -> Path | None:
    if not isinstance(job_id, str):
        return None
    uses = ctx.get_value(("jobs", job_id, "uses")) or ""
    if not uses.startswith("./.github/workflows/"):
        return None
    root = ctx.repo_root()
    if root is None:
        return None
    try:
        root = root.resolve()
        target = (root / uses[2:]).resolve()
        if not target.is_relative_to(root) or target in visited:
            return None
        if not target.is_file() or target.stat().st_size > 2 * 1024 * 1024:
            return None
    except (OSError, ValueError):
        return None
    return target


def _read_workflow_context(path: Path) -> PredicateContext | None:
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    leaves = []
    for event in walk_workflow(str(path), content=content, recover=True):
        if event.kind == EventKind.CUTOFF:
            return None
        if event.kind == EventKind.LEAF_SCALAR:
            leaves.append(event)
    return PredicateContext(tuple(leaves), filepath=str(path))


def _callee_input_reaches_execution(
    target: Path,
    input_name: str,
    visited: frozenset[Path],
    depth: int,
) -> bool:
    """Follow a named input through local reusable workflows, with hard caps."""
    if depth > 3:
        return False
    callee = _read_workflow_context(target)
    if callee is None or not callee.is_reusable_workflow():
        return False
    next_visited = visited | {target}
    for leaf in callee.leaves:
        if not _references_input(leaf.value or "", input_name):
            continue
        if _is_step_execution_path(leaf.path, callee) and has_data_bearing_input(
            leaf.value or "", callee
        ):
            return True
        path = leaf.path
        if (
            len(path) == 4
            and path[0] == "jobs"
            and path[2] == "with"
            and isinstance(path[3], str)
            and has_data_bearing_input(leaf.value or "", callee)
        ):
            nested = _resolve_local_workflow(callee, path[1], next_visited)
            if nested and _callee_input_reaches_execution(nested, path[3], next_visited, depth + 1):
                return True
    return False


def is_workflow_input_executable_sink(
    value: str,
    _value_kind: str,
    path: tuple[object, ...],
    ctx: PredicateContext,
) -> bool:
    """Classify direct shell bodies and known action-owned code slots."""
    meaningful_lines = [line.lstrip() for line in value.splitlines() if line.strip()]
    if meaningful_lines and all(line.startswith("#") for line in meaningful_lines):
        return False
    if _is_step_execution_path(path, ctx):
        return has_data_bearing_input(value, ctx)
    if (
        len(path) == 4
        and path[0] == "jobs"
        and path[2] == "with"
        and isinstance(path[3], str)
        and has_data_bearing_input(value, ctx)
    ):
        target = _resolve_local_workflow(ctx, path[1], frozenset())
        if target is None:
            return False
        cache_key = (str(target), path[3].lower())
        if cache_key not in ctx._workflow_input_sink_cache:
            ctx._workflow_input_sink_cache[cache_key] = _callee_input_reaches_execution(
                target, path[3], frozenset(), depth=1
            )
        return ctx._workflow_input_sink_cache[cache_key]
    return False
