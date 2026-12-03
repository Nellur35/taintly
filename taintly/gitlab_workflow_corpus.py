"""Cross-file GitLab CI corpus — GL parallel of :mod:`taintly.workflow_corpus`.

The per-file rule pipeline (``ContextPattern`` / ``RegexPattern`` /
``BlockPattern`` / ``PathPattern``) cannot answer questions whose
evidence requires reading the resolved ``include:`` graph as a whole —
"this MR-pipeline job runs a deploy command AND the project also
declares ``id_tokens:`` AND the include set is unpinned" needs the
entry file plus everything it pulls in via ``include: local:`` in
scope at once.

:class:`GitLabWorkflowCorpus` builds a one-time, per-scan index of
``.gitlab-ci.yml`` (the entry file) plus every ``include: local:``
target reachable from it, capped by depth/file-count/byte-budget.  It
exposes per-file:

  * ``triggers`` — fork-reachable / privileged / scheduled (mapped
    from ``$CI_PIPELINE_SOURCE`` / ``rules: if:`` clauses).
  * ``id_tokens_declared`` — whether the file declares ``id_tokens:``
    at workflow or job level (the GL analogue of "has write token";
    id_tokens grant OIDC to cloud providers).
  * ``protected_branch_only`` — whether the workflow gates execution
    to default/protected branches via ``rules: if:`` literal compares
    against ``$CI_COMMIT_BRANCH`` / ``$CI_COMMIT_REF_PROTECTED`` /
    ``$CI_COMMIT_TAG``.
  * ``bot_gate_pattern`` — whether ``rules: if:`` literal-equals-
    compares ``$GITLAB_USER_LOGIN`` to a known trusted bot.
  * ``cross_project_includes`` — unresolved (out-of-scope) include
    references: ``include: project:`` / ``template:`` / ``remote:`` /
    ``component:`` entries.  Recorded for trigger/permission
    analysis; bodies are NOT fetched (the composer's threat model is
    the local repo's surface).
  * ``unpinned_project_includes`` — subset of cross-project includes
    that lack a 40-char SHA ref.  Used by CHAIN-GL-102.

Design constraints:
  * Pure-Python extraction uses the structural reader for local include
    paths and bounded regex summaries for the remaining fields; no PyYAML.
  * Idempotent: extractors return value objects, no side-effects.
  * Bounded recursion (max depth, max files) to handle pathological
    ``include`` cycles safely.
  * Cap content size per file via ``_MAX_SAFE_TEXT_LEN`` from
    :mod:`taintly.models`.

This file is the data-extraction layer only.  Cross-file *rules* live
in :mod:`taintly.rules.gitlab.chain_compose` and consume the corpus
via the new :class:`GitLabCorpusPattern` shape declared below.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING

from .models import _MAX_SAFE_TEXT_LEN
from .parsers.structural import Event, EventKind, walk_workflow
from .parsers.structural.tokenizer import TokenizerError, TokenKind, tokenize
from .path_safety import is_within_repo, resolve_local_include
from .source_inventory import SourceIssue
from .workflow_corpus import TriggerFamily

if TYPE_CHECKING:
    from .ingestion.gitlab_registry_job import RegistryPath

# ---------------------------------------------------------------------------
# $CI_PIPELINE_SOURCE → TriggerFamily mapping
# ---------------------------------------------------------------------------
#
# GitLab's $CI_PIPELINE_SOURCE values are an enum-ish string.  The
# attacker-utility classification:
#
#   * merge_request_event / external_pull_request_event — fork-reachable.
#     An MR pipeline fires under the SOURCE project (the parent the fork
#     was opened against); the runner sees the source project's
#     unprotected CI/CD variables but executes the FORK's code.
#   * push — privileged when on default/protected branch; otherwise
#     still privileged but lower-trust (a contributor with a feature
#     branch in the same project).  Composer treats `push` as
#     PRIVILEGED conservatively.
#   * schedule — SCHEDULED (cron pipelines, maintainer-configured).
#   * web / api / trigger / pipeline / chat / external — PRIVILEGED
#     (initiated by a logged-in user, an API token, or an internal
#     pipeline-trigger token; not a fork-author primitive).
#   * parent_pipeline / pipeline — privileged (multi-project pipeline
#     trigger from a parent).
_GL_FORK_REACHABLE_SOURCES: frozenset[str] = frozenset(
    {
        "merge_request_event",
        "external_pull_request_event",
    }
)

_GL_PRIVILEGED_SOURCES: frozenset[str] = frozenset(
    {
        "push",
        "web",
        "api",
        "trigger",
        "pipeline",
        "chat",
        "external",
        "parent_pipeline",
    }
)

_GL_SCHEDULED_SOURCES: frozenset[str] = frozenset({"schedule"})

# ---------------------------------------------------------------------------
# Bot-gate detection — analogue of GH's _content_has_trusted_bot_gate
# ---------------------------------------------------------------------------
#
# A ``rules: if:`` clause that literal-equals-compares
# ``$GITLAB_USER_LOGIN`` (or ``$GITLAB_USER_NAME``) to one of these
# names is the canonical "bot gate" — author intended to allow only
# the named bot to bypass an access check.  We surface this so the
# composer can decide that a trusted-bot-only path doesn't carry the
# fork-attacker risk.
_TRUSTED_BOT_NAMES: frozenset[str] = frozenset(
    {
        "gitlab-bot",
        "renovate-bot",
        "dependabot-gitlab",
        "project_bot",
        "project-bot",
        "release-bot",
    }
)

# Bounded recursion — `include:` can cycle in pathological configs.
# These bounds match the shape `taintly.workflow_corpus` already uses
# for reusable-workflow walks (depth 5, total file count 64).  Cycles
# are also detected by tracking visited absolute paths.
_MAX_INCLUDE_DEPTH = 5
_MAX_INCLUDE_FILES = 64


# ---------------------------------------------------------------------------
# Per-feature value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GitLabJobSummary:
    """Per-job summary inside a GitLab CI file.

    :attr name: Job name (the YAML mapping key under top-level).
    :attr id_tokens_declared: ``True`` when this job declares
        ``id_tokens:`` (workflow-level id_tokens are tracked
        separately on :class:`GitLabWorkflowSummary`).
    :attr triggers: Trigger families that can reach this job after
        intersecting workflow and job ``rules:`` constraints.
    :attr protected_branch_only: Whether workflow or job rules restrict
        this job to protected/default branches.
    :attr bot_gate_pattern: Whether workflow or job rules restrict this
        job to a trusted bot identity.
    :attr line: 1-based line of the job's name key.
    :attr end_line: 1-based exclusive end of this job's top-level block.
    """

    name: str
    id_tokens_declared: bool
    line: int
    end_line: int
    triggers: frozenset[TriggerFamily] = field(default_factory=frozenset)
    protected_branch_only: bool = False
    bot_gate_pattern: bool = False


@dataclass(frozen=True)
class GitLabIncludeRef:
    """An unresolved ``include:`` reference.

    Local includes ARE resolved during the walk and become their own
    :class:`GitLabWorkflowSummary` in the corpus; only cross-project /
    remote / template / component refs land here.

    :attr kind: ``"project"`` | ``"remote"`` | ``"template"`` |
        ``"component"``.
    :attr target: A human-readable identifier — for ``project`` the
        ``project/path:ref:file`` triple; for ``remote`` the URL; for
        ``template`` / ``component`` the literal name.
    :attr ref: A project include's literal selector. An empty string means
        omitted (default branch); None means the selector is unresolved.
    :attr filepath: The file in which the include was declared (so
        composer findings can cite the call site, not the included
        body).
    :attr line: 1-based line.
    """

    kind: str
    target: str
    ref: str | None
    filepath: str
    line: int

    @property
    def is_unpinned_project(self) -> bool:
        return (
            self.kind == "project"
            and self.ref is not None
            and _SHA40_RE.fullmatch(self.ref) is None
        )


@dataclass
class GitLabWorkflowSummary:
    """Per-file summary of one resolved GitLab CI file.

    Carries the file body so composer rules can quote a snippet at
    finding-emit time without re-reading the file.

    :attr filepath: Absolute path on disk.
    :attr content: File body (capped at :data:`_MAX_SAFE_TEXT_LEN`).
    :attr lines: ``content.splitlines()`` — kept for parity with the
        GH ``WorkflowSummary`` shape.
    :attr triggers: Classified :class:`TriggerFamily` set derived from
        ``workflow: rules:`` + per-job ``rules:`` ``$CI_PIPELINE_SOURCE``
        compares.  When the file does NOT restrict triggers, every
        :class:`TriggerFamily` is included (worst-case assumption: the
        pipeline runs on whatever fires it).
    :attr raw_source_names: The raw ``$CI_PIPELINE_SOURCE`` literal
        values seen in compares — diagnostic.
    :attr id_tokens_declared: Whether ``id_tokens:`` appears anywhere
        (workflow- or job-level) in this file.
    :attr protected_branch_only: Whether ``rules: if:`` clauses gate
        execution to default/protected branches.
    :attr bot_gate_pattern: Whether ``rules: if:`` literal-equals a
        trusted-bot name against ``$GITLAB_USER_LOGIN`` /
        ``$GITLAB_USER_NAME``.
    :attr job_definitions: Per-job summaries (one per top-level
        non-keyword key with a mapping value).
    :attr cross_project_includes: ``include:`` refs whose body was NOT
        fetched (project / remote / template / component).
    :attr unpinned_project_includes: Subset of cross_project_includes
        where ``kind == "project"`` and ``ref`` is not a 40-char SHA.
    """

    filepath: str
    content: str
    lines: list[str]
    triggers: frozenset[TriggerFamily] = field(default_factory=frozenset)
    raw_source_names: frozenset[str] = field(default_factory=frozenset)
    id_tokens_declared: bool = False
    protected_branch_only: bool = False
    bot_gate_pattern: bool = False
    job_definitions: tuple[GitLabJobSummary, ...] = ()
    cross_project_includes: tuple[GitLabIncludeRef, ...] = ()
    unpinned_project_includes: tuple[GitLabIncludeRef, ...] = ()
    content_truncated: bool = False


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------


@dataclass
class GitLabWorkflowCorpus:
    """Collection of :class:`GitLabWorkflowSummary` keyed by filepath.

    Built once per scan from a repo root.  The corpus contains the
    entry file (``.gitlab-ci.yml`` or ``.gitlab/.gitlab-ci.yml``) PLUS
    every ``include: local:`` target reachable from it, bounded by
    :data:`_MAX_INCLUDE_DEPTH` / :data:`_MAX_INCLUDE_FILES`.

    Composer rules iterate via :meth:`all` or :meth:`by_trigger`.
    """

    repo_path: str
    workflows: dict[str, GitLabWorkflowSummary] = field(default_factory=dict)
    entry_filepath: str | None = None
    issues: set[SourceIssue] = field(default_factory=set)

    def all(self) -> list[GitLabWorkflowSummary]:
        return list(self.workflows.values())

    def by_trigger(self, family: TriggerFamily) -> list[GitLabWorkflowSummary]:
        """All summaries whose trigger set contains ``family``."""
        return [w for w in self.workflows.values() if family in w.triggers]

    def by_filepath(self, filepath: str) -> GitLabWorkflowSummary | None:
        return self.workflows.get(filepath)


# ---------------------------------------------------------------------------
# Loader — entry-point + include resolution
# ---------------------------------------------------------------------------


def build_gitlab_corpus(repo_path: str) -> GitLabWorkflowCorpus:
    """Walk a repo, locate ``.gitlab-ci.yml``, resolve local includes,
    and return a :class:`GitLabWorkflowCorpus`.

    Entry-file discovery: prefers ``./.gitlab-ci.yml``; falls back to
    ``./.gitlab/.gitlab-ci.yml`` (documented as a valid alternative
    location).  When neither exists, returns an empty corpus.

    Include resolution is bounded:

      * Depth ≤ :data:`_MAX_INCLUDE_DEPTH` (5).
      * Total visited files ≤ :data:`_MAX_INCLUDE_FILES` (64).
      * Per-file cycle detection by absolute path — once a file is in
        the corpus we don't re-walk its includes.

    Unreadable files and bounded portions of the graph are explicitly
    unassessed. Per-file rules still run against the discovered inventory.
    """
    corpus = GitLabWorkflowCorpus(repo_path=repo_path)
    entry = _locate_entry_file(repo_path)
    if entry is None:
        return corpus

    corpus.entry_filepath = entry
    _walk_includes(corpus, entry, depth=0)
    return corpus


def _locate_entry_file(repo_path: str) -> str | None:
    """Return the absolute path of the entry ``.gitlab-ci.yml``, or
    ``None`` when the repo has neither standard location.

    Order: ``./.gitlab-ci.yml`` first, then
    ``./.gitlab/.gitlab-ci.yml``.  Symlinks are followed (``os.path.isfile``).
    """
    for candidate in (
        os.path.join(repo_path, ".gitlab-ci.yml"),
        os.path.join(repo_path, ".gitlab", ".gitlab-ci.yml"),
    ):
        if os.path.isfile(candidate) and is_within_repo(repo_path, candidate):
            return candidate
    return None


def _read_include_source(filepath: str) -> tuple[str, bool]:
    """Read the bounded local config, checking whether its prefix is complete."""
    with open(filepath, encoding="utf-8", errors="replace") as source:
        content = source.read(_MAX_SAFE_TEXT_LEN + 1)
    return content[:_MAX_SAFE_TEXT_LEN], len(content) > _MAX_SAFE_TEXT_LEN


def _include_read_limit_issue(filepath: str) -> SourceIssue:
    return SourceIssue(
        filepath,
        f"GitLab include analysis reached its {_MAX_SAFE_TEXT_LEN}-character read limit; "
        "outgoing includes beyond the complete inspected block are unassessed.",
    )


def _walk_includes(
    corpus: GitLabWorkflowCorpus, filepath: str, depth: int, *, including: str | None = None
) -> None:
    """Add a summary and traverse its complete local include declarations."""
    norm = os.path.normpath(filepath)
    if norm in corpus.workflows:
        return
    if depth > _MAX_INCLUDE_DEPTH:
        corpus.issues.add(
            SourceIssue(
                including or norm,
                f"GitLab cross-file analysis reached its depth limit of {_MAX_INCLUDE_DEPTH}; "
                "some outgoing include branches from this config are unassessed.",
            )
        )
        return
    if len(corpus.workflows) >= _MAX_INCLUDE_FILES:
        # The remaining frontier could be large; record one count-limit issue.
        corpus.issues.add(
            SourceIssue(
                corpus.entry_filepath or norm,
                f"GitLab cross-file analysis reached its {_MAX_INCLUDE_FILES}-file limit; "
                "remaining include branches are unassessed.",
            )
        )
        return

    try:
        content, truncated = _read_include_source(norm)
    except OSError:
        corpus.issues.add(
            SourceIssue(
                norm,
                "GitLab cross-file analysis could not read this local config.",
            )
        )
        return

    summary = _summarize_gitlab_file(norm, content, truncated=truncated)
    summary.content_truncated = truncated
    corpus.workflows[norm] = summary
    if truncated:
        corpus.issues.add(_include_read_limit_issue(norm))

    for target in _extract_local_include_paths(content, truncated=truncated):
        if _GITLAB_DYNAMIC_INCLUDE_RE.search(target):
            continue
        for child in resolve_local_include(corpus.repo_path, target, expand_globs=True):
            _walk_includes(corpus, child, depth=depth + 1, including=norm)


# ---------------------------------------------------------------------------
# Include extraction — local vs cross-project
# ---------------------------------------------------------------------------

# Root-level include blocks are isolated before parsing so an unrelated
# unsupported YAML feature elsewhere in the file cannot hide local includes.
_ROOT_INCLUDE_LINE_RE = re.compile(r"^(?:include|'include'|\"include\")\s*:")
_ROOT_KEY_LINE_RE = re.compile(r"^(?:[A-Za-z_$][A-Za-z0-9_.-]*|\"[^\"]+\"|'[^']+')\s*:")
_DOCUMENT_BOUNDARY_LINE_RE = re.compile(r"^(?:---|\.\.\.)(?:\s+#.*)?\s*$")

_GITLAB_DYNAMIC_INCLUDE_RE = re.compile(r"\$\{|\$\[|\$[A-Za-z_]")

# The structural reader preserves scalar spelling. Reserve plain spellings
# that YAML readers may resolve as numbers or timestamps.
_GITLAB_INCLUDE_NONSTRING_RE = re.compile(
    r"(?:[+-]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)"
    r"(?:e[+-]?[0-9]+)?|[+-]?0(?:b[01_]+|o[0-7_]+|x[0-9a-f_]+)|[+-]?\.inf|\.nan"
    r"|[+-]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?"
    r"|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:(?:T|[ \t]+)"
    r"[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[+-][0-9]{1,2}(?::[0-9]{2})?))?)?)",
    re.IGNORECASE,
)
_GITLAB_INCLUDE_NONSTRING_WORDS = frozenset(
    {"null", "~", "true", "false", "yes", "no", "on", "off"}
)

_LOCAL_INCLUDE_PROVIDER_KEYS = frozenset({"project", "remote", "template", "component"})

# Detect 40-char hex SHA refs (matches GitLab's strictest pinning
# guidance, mirroring SEC3-GL-002's check).  Shorter abbreviated SHAs
# are allowed by Git but not considered pinned for supply-chain
# purposes because they collide more readily.
_SHA40_RE = re.compile(r"[a-fA-F0-9]{40}")


def _extract_local_include_paths(content: str, *, truncated: bool = False) -> list[str]:
    """Extract direct local include values from the first root include block.

    Accepted values are a bare include scalar, a bare scalar item in the
    include list, or a direct ``local:`` field on an include mapping. Nested
    values such as a project include's ``file: [..]`` are not local paths.
    Duplicate root include keys are invalid/unsupported. Cross-project refs
    are captured separately by :func:`_extract_cross_project_includes`.
    """
    # A prefix can end inside a scalar, a collection or an include item.
    # A complete physical line and an observed end of its include block
    # are both necessary before deriving any targets from a capped read.
    lines = (content.rpartition("\n")[0] if truncated else content).splitlines()
    at_document_start = True
    for start, line in enumerate(lines):
        if _DOCUMENT_BOUNDARY_LINE_RE.match(line):
            at_document_start = True
            continue
        visible = line.lstrip()
        if not visible or visible.startswith(("#", "%")):
            continue
        if at_document_start and visible.startswith("{"):
            # Inside a root flow map, a column-zero include key is not
            # a standalone block. Its trailing comma belongs to the map.
            return _local_paths_from_include_block(content) if not truncated else []
        at_document_start = False
        if _ROOT_INCLUDE_LINE_RE.match(line):
            end = _include_block_end(lines, start)
            if truncated and end == len(lines):
                return []
            block = "\n".join(lines[start:end])
            return _local_paths_from_include_block(block) if block else []
    # The whole-document reader also recognizes an indented root mapping
    # or a root flow map. This fallback requires a complete source.
    return (
        _local_paths_from_include_block(content) if not truncated and "include" in content else []
    )


def _include_block_end(lines: list[str], start: int) -> int:
    """Find the exclusive line bound of one root ``include`` block.

    Flow tokens keep keys inside multiline collections from looking like
    sibling root keys. The tokenizer skips document markers, so raw lines are
    checked only across gaps in its token stream.
    """
    flow_closers: list[TokenKind] = []
    suffix = "\n".join(lines[start:])
    last_line = 1
    current_token_line = 0
    line_has_root_dash = False

    def document_boundary(first: int, last: int) -> int | None:
        for suffix_line in range(first, last + 1):
            source_index = start + suffix_line - 1
            if source_index < len(lines) and _DOCUMENT_BOUNDARY_LINE_RE.match(lines[source_index]):
                return source_index
        return None

    try:
        for token in tokenize(suffix):
            boundary = document_boundary(last_line + 1, token.line - 1)
            if boundary is not None:
                # A separator inside an open flow is invalid YAML. End the
                # isolated slice there so a later document cannot be treated
                # as a continuation of this include.
                return boundary
            if token.line != current_token_line:
                current_token_line = token.line
                line_has_root_dash = False
            if token.kind is TokenKind.SEQUENCE_DASH and token.indent == 0:
                line_has_root_dash = True
            if (
                token.line > 1
                and token.kind is TokenKind.KEY
                and token.indent == 0
                and not flow_closers
                and not line_has_root_dash
            ):
                return start + token.line - 1
            if token.kind is TokenKind.FLOW_OPEN_SEQ:
                flow_closers.append(TokenKind.FLOW_CLOSE_SEQ)
            elif token.kind is TokenKind.FLOW_OPEN_MAP:
                flow_closers.append(TokenKind.FLOW_CLOSE_MAP)
            elif token.kind in (TokenKind.FLOW_CLOSE_SEQ, TokenKind.FLOW_CLOSE_MAP):
                if flow_closers and flow_closers[-1] is token.kind:
                    flow_closers.pop()
            last_line = max(last_line, token.line)
    except TokenizerError as exc:
        boundary = document_boundary(last_line + 1, exc.line - 1)
        if boundary is not None:
            return boundary
        source_index = start + exc.line - 1
        if (
            not flow_closers
            and source_index > start
            and source_index < len(lines)
            and _ROOT_KEY_LINE_RE.match(lines[source_index])
        ):
            return source_index

    boundary = document_boundary(last_line + 1, len(lines) - start)
    return len(lines) if boundary is None else boundary


def _local_paths_from_include_block(block: str) -> list[str]:
    """Extract direct local/bare include scalars from an isolated block."""
    events = list(
        walk_workflow(
            ".gitlab-ci.yml",
            schema="gitlab_ci",
            content=block,
            include_keys=True,
        )
    )
    if sum(event.kind is EventKind.MAP_KEY and event.path == ("include",) for event in events) != 1:
        return []
    providers: dict[int | None, set[str]] = {}
    local_key_counts: dict[int | None, int] = {}

    def direct_item(path: tuple[object, ...]) -> tuple[bool, int | None]:
        if path and path[0] == "include":
            if len(path) == 2 and isinstance(path[1], str):
                return True, None
            if len(path) == 3 and isinstance(path[1], int) and isinstance(path[2], str):
                return True, path[1]
        return False, None

    for event in events:
        if event.kind is not EventKind.MAP_KEY or event.value_kind == "merge_key":
            continue
        if not event.path or event.path[0] != "include" or not isinstance(event.value, str):
            continue
        is_direct, item = direct_item(event.path)
        if not is_direct:
            continue
        if event.value == "local":
            local_key_counts[item] = local_key_counts.get(item, 0) + 1
        elif event.value in _LOCAL_INCLUDE_PROVIDER_KEYS:
            providers.setdefault(item, set()).add(event.value)

    paths: list[str] = []
    for event in events:
        if event.kind is not EventKind.LEAF_SCALAR or event.value is None:
            continue
        path = event.path
        if path == ("include",):
            item = None
        elif len(path) == 2 and path[0] == "include" and isinstance(path[1], int):
            item = path[1]
        elif (
            len(path) == 3
            and path[0] == "include"
            and isinstance(path[1], int)
            and path[2] == "local"
        ):
            item = path[1]
            if local_key_counts.get(item, 0) != 1:
                continue
        elif path == ("include", "local"):
            item = None
            if local_key_counts.get(item, 0) != 1:
                continue
        else:
            continue
        if providers.get(item):
            continue
        value = event.value.strip()
        if value and "://" not in value:
            paths.append(value)
    return paths


def inspect_gitlab_include_refs(
    filepath: str,
    content: str,
    *,
    truncated: bool = False,
    inventory_kinds: frozenset[str] | None = None,
) -> tuple[list[GitLabIncludeRef], bool]:
    """Read owned includes and report unresolved declaration shapes for selected kinds."""
    declaration_kinds = inventory_kinds if inventory_kinds is not None else {"project"}
    if "include" not in content:
        return [], False
    if truncated:
        content = content.rpartition("\n")[0]
    events = tuple(
        walk_workflow(filepath, content=content, include_keys=True, include_merge_origins=True)
    )
    root = ("include",)
    keys = Counter(
        event.path
        for event in events
        if event.kind is EventKind.MAP_KEY and not event.merge_origins
    )
    if keys[root] > 1:
        return [], True

    fields: dict[tuple[object, ...], dict[str, list[Event]]] = {}
    include_errors = []
    include_open = False
    last_item = None
    cut_off = truncated
    for event in events:
        path = event.path
        if event.kind is EventKind.CUTOFF:
            cut_off = True
        elif event.kind is EventKind.MAP_KEY and len(path) == 1:
            include_open = path == root
        elif event.kind is EventKind.ERROR and path[:1] == root:
            include_errors.append(path)
        if path[:1] == root and len(path) > 1 and isinstance(path[1], int):
            last_item = path[1]
        if event.kind not in {EventKind.LEAF_SCALAR, EventKind.MAP_KEY} or path[:1] != root:
            continue
        if not (len(path) == 2 or (len(path) == 3 and isinstance(path[1], int))):
            continue
        key = path[-1]
        if not isinstance(key, str) or key not in (_LOCAL_INCLUDE_PROVIDER_KEYS | {"ref", "file"}):
            continue
        if any(base + (name,) in keys for base, name in event.merge_origins):
            continue
        slot = fields.setdefault(path[:-1], {}).setdefault(key, [])
        if event.kind is EventKind.LEAF_SCALAR:
            slot.append(event)

    # A later root key establishes the include block ended before a cutoff.
    unfinished = cut_off and (not keys[root] or include_open)
    unresolved = unfinished or bool(include_errors)
    refs: list[GitLabIncludeRef] = []
    for owner, values in fields.items():
        kinds = [kind for kind in values if kind in _LOCAL_INCLUDE_PROVIDER_KEYS]
        if len(kinds) != 1 or keys[owner + ("local",)]:
            unresolved |= bool(declaration_kinds.intersection(kinds))
            continue
        kind = kinds[0]
        provider_path = owner + (kind,)
        providers = values[kind]
        if len(providers) != 1 or keys[provider_path] > 1:
            unresolved |= kind in declaration_kinds
            continue
        provider = providers[0]
        target = (provider.value or "").strip()
        invalid_inventory_scalar = (
            inventory_kinds is not None
            and kind in inventory_kinds
            and provider.value_kind == "plain"
            and (
                target.lower() in _GITLAB_INCLUDE_NONSTRING_WORDS
                or _GITLAB_INCLUDE_NONSTRING_RE.fullmatch(target) is not None
            )
        )
        if not target or invalid_inventory_scalar:
            unresolved |= kind in declaration_kinds
            continue
        ref: str | None = ""
        if kind == "project":
            selectors = values.get("ref", [])
            ref_path = owner + ("ref",)
            if (
                (unfinished and (owner == root or owner[1] == last_item))
                or keys[ref_path] > 1
                or len(selectors) > 1
                or any(error[: len(owner)] == owner or error == root for error in include_errors)
                or _GITLAB_DYNAMIC_INCLUDE_RE.search(target)
            ):
                ref = None
            elif selectors:
                selector = selectors[0]
                value = selector.value or ""
                ambiguous_scalar = selector.value_kind == "plain" and value.lower() in {
                    "null",
                    "~",
                    "true",
                    "false",
                }
                ref = (
                    value
                    if value
                    and not ambiguous_scalar
                    and not any(char.isspace() for char in value)
                    and not _GITLAB_DYNAMIC_INCLUDE_RE.search(value)
                    else None
                )
            elif keys[ref_path]:
                ref = None
            files = values.get("file", [])
            if len(files) == 1 and files[0].value:
                target = f"{target}:{files[0].value}"
            if ref:
                target = f"{target}@{ref}"
            if inventory_kinds is None:
                unresolved |= ref is None
        refs.append(GitLabIncludeRef(kind, target, ref, filepath, provider.line))
    return refs, unresolved


def _extract_cross_project_includes(filepath: str, content: str) -> list[GitLabIncludeRef]:
    return inspect_gitlab_include_refs(filepath, content)[0]


# ---------------------------------------------------------------------------
# Per-file summarisation
# ---------------------------------------------------------------------------


def _summarize_gitlab_file(
    filepath: str, content: str, *, truncated: bool = False
) -> GitLabWorkflowSummary:
    """Run every extractor against a single GitLab CI file and return
    the assembled :class:`GitLabWorkflowSummary`."""
    lines = content.splitlines()
    raw_sources = _extract_pipeline_sources(content)
    triggers = _classify_gitlab_triggers(raw_sources, content)
    id_tokens = _detect_id_tokens(content)
    protected = _detect_protected_branch_only(content)
    bot_gate = _detect_bot_gate(content)
    workflow_content = _top_level_block(lines, "workflow")
    default_content = _top_level_block(lines, "default")
    workflow_triggers = _classify_gitlab_triggers(
        _extract_pipeline_sources(workflow_content), workflow_content
    )
    workflow_protected = _detect_protected_branch_only(workflow_content)
    workflow_bot_gate = _detect_bot_gate(workflow_content)
    default_id_tokens = _detect_id_tokens(default_content)
    job_defs = _extract_job_definitions(
        lines,
        workflow_triggers=workflow_triggers,
        workflow_protected=workflow_protected,
        workflow_bot_gate=workflow_bot_gate,
        default_id_tokens=default_id_tokens,
    )
    cross_project, _ = inspect_gitlab_include_refs(filepath, content, truncated=truncated)
    unpinned = tuple(r for r in cross_project if r.is_unpinned_project)
    return GitLabWorkflowSummary(
        filepath=filepath,
        content=content,
        lines=lines,
        triggers=triggers,
        raw_source_names=frozenset(raw_sources),
        id_tokens_declared=id_tokens,
        protected_branch_only=protected,
        bot_gate_pattern=bot_gate,
        job_definitions=tuple(job_defs),
        cross_project_includes=tuple(cross_project),
        unpinned_project_includes=unpinned,
    )


# ---------------------------------------------------------------------------
# Extractors — pipeline sources, triggers, id_tokens, protected, bot-gate
# ---------------------------------------------------------------------------

# Match a literal-equality `$CI_PIPELINE_SOURCE == 'value'` clause.
# Regex and inequality operators cannot prove that a source is reachable,
# so they must not become trigger evidence for an escalated chain.
_PIPELINE_SOURCE_COMPARE_RE = re.compile(
    r"\$CI_PIPELINE_SOURCE\s*==\s*['\"]([a-z_]+)['\"]",
)


def _extract_pipeline_sources(content: str) -> set[str]:
    """Return the set of literal $CI_PIPELINE_SOURCE values compared
    in ``rules: if:`` expressions throughout the file.

    Empty result means the file doesn't gate on pipeline source — the
    pipeline can fire from any source the project permits.
    """
    return {m.group(1) for m in _PIPELINE_SOURCE_COMPARE_RE.finditer(content)}


def _classify_gitlab_triggers(
    raw_sources: set[str],
    content: str,
) -> frozenset[TriggerFamily]:
    """Map a $CI_PIPELINE_SOURCE literal set to :class:`TriggerFamily`.

    When the file declares NO ``$CI_PIPELINE_SOURCE`` compares anywhere,
    we treat every family as potentially reachable — the absence of a
    gate means the pipeline runs on whatever fires it, which in a
    multi-developer project includes MR pipelines from forks.  This is
    the conservative worst-case the composer needs to avoid missing
    real exposures behind an "I'll add rules later" empty-gates
    configuration.

    Heuristic refinement: if the content does NOT contain the literal
    string ``$CI_PIPELINE_SOURCE`` at all, the file is genuinely
    ungated and gets ALL families.  If the literal string IS present
    but no compare extracted (e.g. the author put it in a comment or a
    different operator we don't parse), we still credit the families
    that the recognised compares cover.
    """
    out: set[TriggerFamily] = set()
    for src in raw_sources:
        if src in _GL_FORK_REACHABLE_SOURCES:
            out.add(TriggerFamily.FORK_REACHABLE)
        if src in _GL_PRIVILEGED_SOURCES:
            out.add(TriggerFamily.PRIVILEGED)
        if src in _GL_SCHEDULED_SOURCES:
            out.add(TriggerFamily.SCHEDULED)
    if not raw_sources and "$CI_PIPELINE_SOURCE" not in content:
        # Truly ungated — assume every family is reachable.
        return frozenset(
            {
                TriggerFamily.FORK_REACHABLE,
                TriggerFamily.PRIVILEGED,
                TriggerFamily.SCHEDULED,
            }
        )
    return frozenset(out)


_ID_TOKENS_RE = re.compile(r"(?m)^\s*id_tokens\s*:\s*$")


def _detect_id_tokens(content: str) -> bool:
    """Return True when ``id_tokens:`` appears as a YAML key anywhere
    in the file.  Block-form only (the standard shape per the GitLab
    docs); a hypothetical inline mapping is conservatively ignored
    here because the standard pattern is multi-line.
    """
    return bool(_ID_TOKENS_RE.search(content))


# Default-branch / protected-branch gate patterns.  These are the
# canonical compare shapes from the GitLab CI docs ("Run jobs only for
# the default branch") and the protected-ref family.
_PROTECTED_BRANCH_RE = re.compile(
    r"\$CI_COMMIT_BRANCH\s*==\s*\$CI_DEFAULT_BRANCH"
    r"|\$CI_DEFAULT_BRANCH\s*==\s*\$CI_COMMIT_BRANCH"
    r"|\$CI_COMMIT_REF_PROTECTED\s*==\s*['\"]true['\"]"
    r"|\$CI_COMMIT_TAG\b"
    r"|\$CI_COMMIT_REF_NAME\s*==\s*\$CI_DEFAULT_BRANCH",
)


def _detect_protected_branch_only(content: str) -> bool:
    """Return True when the file gates execution to default/protected
    branches via a ``rules: if:`` clause that compares against the
    canonical protected-ref CI variables.
    """
    return bool(_PROTECTED_BRANCH_RE.search(content))


def _detect_bot_gate(content: str) -> bool:
    """Return True when any ``rules: if:`` clause literal-equals
    ``$GITLAB_USER_LOGIN`` (or ``$GITLAB_USER_NAME``) against one of
    the known trusted-bot names in :data:`_TRUSTED_BOT_NAMES`.

    Reads compares in either direction
    (``$GITLAB_USER_LOGIN == 'renovate-bot'`` or
    ``'renovate-bot' == $GITLAB_USER_LOGIN``) since both are valid YAML.
    """
    pattern = re.compile(
        r"\$GITLAB_USER_(?:LOGIN|NAME)\s*==\s*['\"]([\w_-]+)['\"]"
        r"|['\"]([\w_-]+)['\"]\s*==\s*\$GITLAB_USER_(?:LOGIN|NAME)",
    )
    for m in pattern.finditer(content):
        name = m.group(1) or m.group(2)
        if name and name in _TRUSTED_BOT_NAMES:
            return True
    return False


# A top-level job key is any indent-0 mapping key that is NOT a
# GitLab reserved keyword.  See https://docs.gitlab.com/ci/yaml/
# for the keyword list; we keep the common subset.
_GITLAB_RESERVED_KEYS: frozenset[str] = frozenset(
    {
        "default",
        "include",
        "stages",
        "variables",
        "workflow",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
        "interruptible",
        "retry",
        "timeout",
        "pages",  # actually a job, but its presence is benign here
    }
)


def _top_level_block(lines: list[str], name: str) -> str:
    """Return the source for a named top-level mapping block."""
    for i, line in enumerate(lines):
        if re.match(rf"^{re.escape(name)}\s*:\s*(?:#.*)?$", line):
            end = i + 1
            while end < len(lines):
                candidate = lines[end]
                stripped = candidate.lstrip()
                if (
                    stripped
                    and not stripped.startswith("#")
                    and not candidate.startswith((" ", "\t"))
                ):
                    break
                end += 1
            return "\n".join(lines[i:end])
    return ""


def _extract_job_definitions(
    lines: list[str],
    *,
    workflow_triggers: frozenset[TriggerFamily],
    workflow_protected: bool,
    workflow_bot_gate: bool,
    default_id_tokens: bool,
) -> list[GitLabJobSummary]:
    """Return one :class:`GitLabJobSummary` per top-level job key.

    Walks indent-0 mapping keys, skips reserved keywords + hidden jobs
    (names starting with ``.``), and probes the job's body for an
    ``id_tokens:`` declaration.
    """
    out: list[GitLabJobSummary] = []
    n = len(lines)
    i = 0
    while i < n:
        line = lines[i]
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(line) - len(stripped)
        if indent != 0:
            i += 1
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*:\s*(?:#.*)?$", stripped)
        if not m:
            i += 1
            continue
        name = m.group(1)
        if name in _GITLAB_RESERVED_KEYS or name.startswith("."):
            i += 1
            continue
        j = i + 1
        while j < n:
            nxt = lines[j]
            nxt_stripped = nxt.lstrip()
            if not nxt_stripped or nxt_stripped.startswith("#"):
                j += 1
                continue
            nxt_indent = len(nxt) - len(nxt_stripped)
            if nxt_indent == 0:
                break
            j += 1
        job_content = "\n".join(lines[i:j])
        job_triggers = _classify_gitlab_triggers(
            _extract_pipeline_sources(job_content), job_content
        )
        out.append(
            GitLabJobSummary(
                name=name,
                id_tokens_declared=default_id_tokens or _detect_id_tokens(job_content),
                line=i + 1,
                end_line=j + 1,
                triggers=workflow_triggers & job_triggers,
                protected_branch_only=workflow_protected
                or _detect_protected_branch_only(job_content),
                bot_gate_pattern=workflow_bot_gate or _detect_bot_gate(job_content),
            )
        )
        i = j
    return out


# ---------------------------------------------------------------------------
# GitLabCorpusPattern — the cross-file pattern shape consumed by the engine
# ---------------------------------------------------------------------------


GitLabCorpusFindings = list[tuple[str, int, str]]


class GitLabCorpusMatches(list[tuple[str, int, str]]):
    """Findings with evidence qualified for the exact source match."""

    def __init__(
        self,
        matches: GitLabCorpusFindings,
        *,
        notes: Mapping[tuple[str, int, str], tuple[str, ...]],
        registry_paths: Mapping[tuple[str, int, str], RegistryPath] | None = None,
    ) -> None:
        super().__init__(matches)
        self.notes = MappingProxyType({key: tuple(value) for key, value in notes.items()})
        self.registry_paths = MappingProxyType(dict(registry_paths or {}))


@dataclass
class GitLabCorpusPattern:
    """A cross-file GitLab CI pattern that consumes a
    :class:`GitLabWorkflowCorpus`.

    Use this shape when the rule's evidence requires reading the
    resolved include graph as a whole.  Per-file scanning silently
    yields nothing for these rules (``check`` returns ``[]``); the
    engine's GitLab corpus pass invokes :meth:`check_corpus`.

    The callback returns ``(filepath, line, snippet)`` triples — one
    per finding to emit.  The engine wraps each triple in a
    :class:`taintly.models.Finding` using the rule's metadata.
    """

    callback: Callable[[GitLabWorkflowCorpus], GitLabCorpusFindings]

    def check(
        self,
        content: str,  # noqa: ARG002 — required for PatternProtocol shape
        lines: list[str],  # noqa: ARG002
    ) -> list[tuple[int, str]]:
        # Per-file scan path is a no-op for corpus rules.
        return []

    def check_corpus(self, corpus: GitLabWorkflowCorpus) -> GitLabCorpusFindings:
        return self.callback(corpus)
