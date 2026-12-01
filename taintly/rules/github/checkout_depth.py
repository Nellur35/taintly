"""Report the bounded checkout case where a numeric zero branch is discarded."""

import re
from collections import Counter
from dataclasses import dataclass

from taintly.models import IncompletePatternMatches, Platform, Rule, Severity
from taintly.parsers.gha_expr import (
    Binary,
    ExprSyntaxError,
    Lit,
    canonical_path,
    iter_expression_bodies,
    parse,
    structural_expr_enabled,
)
from taintly.parsers.structural import Event, EventKind, walk_workflow

_CHECKOUT = re.compile(
    r"actions/checkout@(?:v[0-9]+(?:\.[0-9]+){0,2}|[a-f0-9]{40})", re.ASCII | re.IGNORECASE
)
_DECIMAL_DEPTH = re.compile(r"[0-9]{1,9}", re.ASCII)
_DEPTH_FIELDS = ("with", "fetch-depth")


@dataclass(frozen=True)
class _ZeroBranch:
    """A proven discarded numeric zero branch with a possibly unknown fallback."""

    fallback: int | None


def _event_name_test(node: object) -> bool:
    if not isinstance(node, Binary) or node.op not in {"==", "!="}:
        return False
    return any(
        canonical_path(context) == "github.event_name"
        and isinstance(event, Lit)
        and event.kind == "string"
        and bool(event.value)
        for context, event in ((node.left, node.right), (node.right, node.left))
    )


def _resolve_choice(value: str) -> _ZeroBranch | None:
    """Evaluate the checkout input's bounded event-name && 0 || fallback form."""
    value = value.strip()
    if len(value) > 4096 or not value.startswith("${{") or not value.endswith("}}"):
        return None
    body = value[3:-2]
    if list(iter_expression_bodies(value)) != [body]:
        return None
    try:
        node = parse(body)
    except ExprSyntaxError:
        return None
    if not isinstance(node, Binary) or node.op != "||":
        return None
    left, fallback = node.left, node.right
    if (
        not isinstance(left, Binary)
        or left.op != "&&"
        or not _event_name_test(left.left)
        or not isinstance(left.right, Lit)
        or left.right.kind != "number"
        or left.right.value not in {"0", "-0"}
    ):
        return None

    # The condition is Boolean. A false condition selects false on the left
    # of ||, and a true condition selects numeric zero. Both are falsy.
    if (
        isinstance(fallback, Lit)
        and fallback.kind in {"number", "string"}
        and isinstance(fallback.value, str)
        and _DECIMAL_DEPTH.fullmatch(fallback.value)
    ):
        return _ZeroBranch(int(fallback.value))
    return _ZeroBranch(None)


def _is_depth_field(path: tuple[object, ...]) -> bool:
    return (
        len(path) == 6
        and path[0] == "jobs"
        and isinstance(path[1], str)
        and path[2] == "steps"
        and isinstance(path[3], int)
        and path[4:] == _DEPTH_FIELDS
    )


def _ambiguous(
    path: tuple[object, ...],
    keys: Counter[tuple[object, ...]],
    leaves: dict[tuple[object, ...], list[Event]],
) -> bool:
    return any(
        keys[path[:n]] > 1 or len(leaves.get(path[:n], ())) > 1 for n in range(1, len(path) + 1)
    )


@dataclass(frozen=True)
class _DepthContext:
    notes: tuple[str, ...]


class _DepthMatches(list[tuple[int, str]]):
    def __init__(self, matches: list[tuple[int, str]], contexts: list[_DepthContext]) -> None:
        super().__init__(matches)
        self.contexts = contexts


class _IncompleteDepthMatches(IncompletePatternMatches):
    def __init__(
        self, matches: list[tuple[int, str]], contexts: list[_DepthContext], *, reason: str
    ) -> None:
        super().__init__(matches, reason=reason)
        self.contexts = contexts


class CheckoutDepthChoicePattern:
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        if not structural_expr_enabled() or not all(
            field in content for field in ("fetch-depth", "&&", "||")
        ):
            return []
        events = tuple(
            walk_workflow(
                "workflow.yml", content=content, include_keys=True, include_merge_origins=True
            )
        )
        if any(event.kind in {EventKind.CUTOFF, EventKind.ERROR} for event in events):
            # The scan's structural diagnostic owns a stopped YAML read.
            return []
        keys = Counter(event.path for event in events if event.kind is EventKind.MAP_KEY)
        leaves: dict[tuple[object, ...], list[Event]] = {}
        for event in events:
            if event.kind is EventKind.LEAF_SCALAR and not any(
                base + (key,) in keys for base, key in event.merge_origins
            ):
                leaves.setdefault(event.path, []).append(event)

        matches: list[tuple[int, str]] = []
        contexts: list[_DepthContext] = []
        unresolved = []
        for path, settings in leaves.items():
            if not _is_depth_field(path):
                continue
            use_path = path[:-2] + ("uses",)
            uses = leaves.get(use_path, [])
            if not any(_CHECKOUT.fullmatch(event.value or "") for event in uses):
                continue
            for setting in settings:
                choice = _resolve_choice(setting.value or "")
                if choice is None:
                    continue
                if (
                    _ambiguous(path, keys, leaves)
                    or _ambiguous(use_path, keys, leaves)
                    or setting.alias_origin_line is not None
                    or uses[0].alias_origin_line is not None
                ):
                    unresolved.append(f"Checkout ownership is ambiguous at line {setting.line}.")
                elif choice.fallback is None:
                    unresolved.append(
                        f"At line {setting.line}, numeric zero is discarded, but the fallback "
                        "is outside the supported literal depth profile."
                    )
                elif choice.fallback > 0:
                    matches.append((setting.line, lines[setting.line - 1].strip()))
                    contexts.append(
                        _DepthContext(
                            (f"fetch-depth resolves to {choice.fallback} if the checkout runs.",)
                        )
                    )
        if unresolved:
            return _IncompleteDepthMatches(matches, contexts, reason=unresolved[0])
        return _DepthMatches(matches, contexts)

    def context_notes_for_matches(
        self, _content: str, _filepath: str, matches: list[tuple[int, str]]
    ) -> list[_DepthContext]:
        if isinstance(matches, (_DepthMatches, _IncompleteDepthMatches)):
            return matches.contexts
        return []


_TEST_PREFIX = (
    'on:\n  push:\n  schedule:\n    - cron: "0 9 * * 1"\n'
    "jobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n"
    "      - uses: actions/checkout@v6\n        with:\n"
)
RULES = [
    Rule(
        id="SEC10-GH-017",
        title="Checkout expression discards the full-history branch",
        severity=Severity.INFO,
        platform=Platform.GITHUB,
        owasp_cicd="CICD-SEC-10",
        finding_family="logging_visibility",
        description=(
            "Numeric zero is false in GitHub Actions. Both outcomes of the event-name test "
            "select the positive fallback for this checkout. Checks that need full Git "
            "history can miss older commits."
        ),
        pattern=CheckoutDepthChoicePattern(),
        remediation=(
            "If the selected event should fetch all history, use the string '0' in the "
            "true branch and verify the resolved depth for both events."
        ),
        reference="https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#operators",
        confidence="high",
        test_positive=[
            _TEST_PREFIX
            + "          fetch-depth: ${{ github.event_name == 'schedule' && 0 || 1 }}\n"
        ],
        test_negative=[
            _TEST_PREFIX
            + "          fetch-depth: ${{ github.event_name == 'schedule' && '0' || '1' }}\n",
            _TEST_PREFIX + "          fetch-depth: 1\n",
        ],
    ),
]
