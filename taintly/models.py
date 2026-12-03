"""Core data models for taintly."""

from __future__ import annotations

import os
import re
import signal
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum
from functools import cached_property
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .parsers.structural import Event
    from .shell_use import ShellUseEvidence

# Structural ``${{ }}`` expression parser — used to OPTIONALLY normalise an
# attacker-context ``requires`` regex over its documented-equivalent encodings
# (index/bracket access, context-name case). ``gha_expr`` is a leaf module
# (no taintly imports) so this top-level import introduces no cycle.
from .parsers.gha_expr import (
    ExprSyntaxError,
    context_paths,
    iter_expression_bodies,
    structural_expr_enabled,
)


class _PatternTimeout(Exception):
    """Raised when a pattern match exceeds the safety timeout."""


class _IncompleteRegexSearch:
    """Falsey sentinel distinguishing bounded coverage from a clean miss."""

    def __bool__(self) -> bool:
        return False


_INCOMPLETE_REGEX_SEARCH = _IncompleteRegexSearch()
_REGEX_SEARCH_INCOMPLETE: ContextVar[bool] = ContextVar(
    "taintly_regex_search_incomplete", default=False
)
_JOB_SEGMENT_CACHE: ContextVar[dict[int, tuple[list[str], list[tuple[int, list[str]]]]] | None] = (
    ContextVar("taintly_job_segment_cache", default=None)
)
_JOB_SEGMENT_CONTENT_CACHE: ContextVar[dict[str, list[tuple[int, list[str]]]] | None] = ContextVar(
    "taintly_job_segment_content_cache", default=None
)
_SHELL_USE_PROFILE_CACHE: ContextVar[dict[tuple[str, str, int], object] | None] = ContextVar(
    "taintly_shell_use_profile_cache", default=None
)
_GITLAB_SHELL_PROFILE_CACHE: ContextVar[dict[tuple[str, str, str], object] | None] = ContextVar(
    "taintly_gitlab_shell_profile_cache", default=None
)


@dataclass
class _GroovyCommentView:
    # Detaching the dictionary also closes copies of the context on exit.
    cache: dict[str, str] | None = field(default_factory=dict)


_GROOVY_COMMENT_VIEW: ContextVar[_GroovyCommentView | None] = ContextVar(
    "taintly_groovy_comment_view", default=None
)
_MAX_GROOVY_VIEW_CHARS = 65_536


@dataclass
class _CommentExclusionView:
    results: dict[str, bool] | None = field(default_factory=dict)


_COMMENT_EXCLUSION_VIEW: ContextVar[_CommentExclusionView | None] = ContextVar(
    "taintly_comment_exclusion_view", default=None
)
_LINE_COMMENT_PATTERN = re.compile(r"^\s*#")
_MAX_COMMENT_EXCLUSION_ENTRIES = 512
_MAX_COMMENT_EXCLUSION_LINE_CHARS = 512


@dataclass
class _GitLabRowSlot:
    entry: _GitLabRowMasks | None = None


@dataclass
class _GitLabRowView:
    # In-flight readers may finish with a detached slot after the session exits.
    slot: _GitLabRowSlot | None = field(default_factory=_GitLabRowSlot)


_GITLAB_ROW_VIEW: ContextVar[_GitLabRowView | None] = ContextVar(
    "taintly_gitlab_row_view", default=None
)
_MAX_GITLAB_VIEW_ROWS = 4096


_DEFER_CONTEXT_REGEX: ContextVar[bool] = ContextVar("taintly_defer_context_regex", default=False)


@contextmanager
def _defer_context_regex_compilation() -> Iterator[None]:
    """Defer secondary ContextPattern regexes while loading CLI scan rules.

    Ordinary constructors and validation modes remain eager. This affects only
    compilation time; matching, surface accounting and safety checks are shared.
    """
    token = _DEFER_CONTEXT_REGEX.set(True)
    try:
        yield
    finally:
        _DEFER_CONTEXT_REGEX.reset(token)


def _reset_regex_search_coverage() -> None:
    _REGEX_SEARCH_INCOMPLETE.set(False)


def _regex_search_coverage_incomplete() -> bool:
    return _REGEX_SEARCH_INCOMPLETE.get()


def _mark_regex_search_incomplete() -> _IncompleteRegexSearch:
    _REGEX_SEARCH_INCOMPLETE.set(True)
    return _INCOMPLETE_REGEX_SEARCH


_MAX_SAFE_TEXT_LEN = 65_536  # chars; skip regex beyond this to prevent ReDoS in threads.  Bumped 50_000 → 65_536 (2026-05-05) after astral-sh/uv's build-release-binaries.yml hit 50064 bytes — clean 64 KiB power-of-2 covers realistic GitHub Actions / GitLab CI / Jenkins files with margin while keeping per-regex worst-case bounded.

# YAML boolean representations per the YAML 1.1 spec (used by PyYAML / most CI parsers).
# GitHub Actions convention is true/false, but rules should tolerate all valid forms.
# Uses (?i:...) inline-group syntax so these can be safely embedded in larger patterns.
_YAML_BOOL_TRUE = r"(?i:true|yes|on|y|1|'true'|\"true\"|'yes'|\"yes\"|'on'|\"on\"|'1'|\"1\")"
_YAML_BOOL_FALSE = r"(?i:false|no|off|n|0|'false'|\"false\"|'no'|\"no\"|'off'|\"off\"|'0'|\"0\")"


def _pattern_timeout_handler(signum, frame):
    raise _PatternTimeout()


class scan_session:
    """Install the SIGALRM timeout handler for the duration of a scan.

    Use as a context manager around a loop that calls _safe_search many
    times (engine.scan_file does this). Inside the session, _safe_search
    detects our handler is already installed and skips the per-call
    swap — a measurable win on scans of many rules × many files.

    Outside the session, _safe_search falls back to its own
    swap-and-restore path so ad-hoc callers still get correctness.

    Job segmentation and Groovy comment views are scoped to this context and do
    not retain workflow contents after the file's rule loop completes.

    The SIGALRM timeout optimization is a no-op off POSIX main-thread; the
    context-local job-segment cache remains active on every platform.
    """

    def __enter__(self):
        self._installed = False
        self._job_segment_cache_token = _JOB_SEGMENT_CACHE.set({})
        self._job_segment_content_cache_token = _JOB_SEGMENT_CONTENT_CACHE.set({})
        self._shell_use_profile_cache_token = _SHELL_USE_PROFILE_CACHE.set({})
        self._gitlab_shell_profile_cache_token = _GITLAB_SHELL_PROFILE_CACHE.set({})
        self._gitlab_row_view = _GitLabRowView()
        self._gitlab_row_view_token = _GITLAB_ROW_VIEW.set(self._gitlab_row_view)
        self._groovy_comment_view = _GroovyCommentView()
        self._groovy_comment_view_token = _GROOVY_COMMENT_VIEW.set(self._groovy_comment_view)
        self._comment_exclusion_view = _CommentExclusionView()
        self._comment_exclusion_view_token = _COMMENT_EXCLUSION_VIEW.set(
            self._comment_exclusion_view
        )
        if os.name != "posix":
            return self
        try:
            self._old_handler = signal.signal(signal.SIGALRM, _pattern_timeout_handler)  # type: ignore[attr-defined,unused-ignore]
        except (ValueError, OSError):
            return self
        self._installed = True
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            if self._installed:
                signal.alarm(0)  # type: ignore[attr-defined,unused-ignore]
                signal.signal(signal.SIGALRM, self._old_handler)  # type: ignore[attr-defined,unused-ignore]
        finally:
            self._comment_exclusion_view.results = None
            _COMMENT_EXCLUSION_VIEW.reset(self._comment_exclusion_view_token)
            self._groovy_comment_view.cache = None
            _GROOVY_COMMENT_VIEW.reset(self._groovy_comment_view_token)
            self._gitlab_row_view.slot = None
            _GITLAB_ROW_VIEW.reset(self._gitlab_row_view_token)
            _GITLAB_SHELL_PROFILE_CACHE.reset(self._gitlab_shell_profile_cache_token)
            _SHELL_USE_PROFILE_CACHE.reset(self._shell_use_profile_cache_token)
            _JOB_SEGMENT_CONTENT_CACHE.reset(self._job_segment_content_cache_token)
            _JOB_SEGMENT_CACHE.reset(self._job_segment_cache_token)


_MATCH_TEXT_MAX_LEN = 200


def _compute_match_text(snippet: str) -> str:
    """Strip inline YAML comments from ``snippet`` and bound the length.

    The result is intended for downstream tooling that passes finding
    data into LLM contexts (the AI-triage workflow): YAML comments
    are author-controlled bytes that an LLM has no way to distinguish
    from user instructions, so removing them at the serialization
    boundary keeps untrusted text out of the LLM's prompt context.

    The helper handles single- and double-quoted strings and GitHub
    Actions ``${{ ... }}`` expressions correctly via the existing
    :func:`taintly.yaml_path._strip_inline_comment` parser.  Multi-
    line snippets are handled line by line; the result is bounded
    to ``_MATCH_TEXT_MAX_LEN`` characters.
    """
    if not snippet:
        return ""
    # Late import: ``yaml_path`` and ``models`` are sibling modules
    # and the strip helper is cheap, but keeping the import lazy
    # avoids a circular-import risk if ``yaml_path`` ever needs to
    # consult ``models``.
    from taintly.yaml_path import _strip_inline_comment

    cleaned_lines: list[str] = []
    for line in snippet.splitlines() or [snippet]:
        cleaned = _strip_inline_comment(line).rstrip()
        if cleaned:
            cleaned_lines.append(cleaned)
    cleaned = " ".join(cleaned_lines).strip()
    if len(cleaned) > _MATCH_TEXT_MAX_LEN:
        cleaned = cleaned[: _MATCH_TEXT_MAX_LEN - 1] + "…"
    return cleaned


def _safe_search_chunked(compiled_pattern, content: str):
    """Run a compiled regex search across ``content`` with ReDoS
    protection AND length-cap safety.

    Scan line windows within the per-search cap. A match can still be
    returned after skipping an oversized line or timing out on a chunk.
    In the absence of a match, any skipped or interrupted window makes
    the result incomplete. The separate coverage flag survives a later
    match so the engine can still report the analysis gap.

    Overlap of ``_CHUNK_OVERLAP_LINES`` lines preserves matches
    that span the chunk boundary; in practice every requires
    regex in the rule pack matches within a single line (or a
    small bounded range), so the overlap is generous belt-and-
    suspenders rather than load-bearing.
    """
    if len(content) <= _MAX_SAFE_TEXT_LEN:
        return _safe_search(compiled_pattern, content)
    # Line-windowed chunking.  splitlines(keepends=True) preserves
    # newline boundaries so reassembly produces the original text.
    import time as _time

    lines = content.splitlines(keepends=True)
    pos = 0
    n = len(lines)
    chunks_scanned = 0
    incomplete = False
    deadline = _time.monotonic() + _CHUNKED_WALLCLOCK_BUDGET_S
    while pos < n:
        # Adversarial-input safety: two bounds, either of which
        # short-circuits the scan.
        # (a) Chunk-count cap: real workflows fit in single-digit
        #     chunks; ~_MAX_CHUNKS × cap bytes is far above any
        #     realistic CI config.
        # (b) Wallclock budget: pathological inputs (deeply-indented
        #     fuzz fixtures, regex shapes that backtrack hard on
        #     each 50KB chunk of nested whitespace) can multiply
        #     per-chunk SIGALRM ceilings.  An overall wall-clock
        #     budget contains the worst case end-to-end.
        if chunks_scanned >= _MAX_CHUNKS:
            return _mark_regex_search_incomplete()
        if _time.monotonic() >= deadline:
            return _mark_regex_search_incomplete()
        # Grow the window until either we hit the line budget or
        # adding the next line would exceed the byte cap.
        end = pos
        size = 0
        while (
            end < n and end - pos < _CHUNK_LINES and (size + len(lines[end]) <= _MAX_SAFE_TEXT_LEN)
        ):
            size += len(lines[end])
            end += 1
        if end == pos:
            # Later windows can still establish a match.
            _mark_regex_search_incomplete()
            incomplete = True
            pos += 1
            continue
        chunk = "".join(lines[pos:end])
        m = _safe_search(compiled_pattern, chunk)
        chunks_scanned += 1
        if m:
            return m
        if m is _INCOMPLETE_REGEX_SEARCH:
            incomplete = True
        if end == n:
            break
        pos = max(pos + 1, end - _CHUNK_OVERLAP_LINES)
    return _INCOMPLETE_REGEX_SEARCH if incomplete else None


# Chunk-scan tuning constants for ``_safe_search_chunked``.
# _CHUNK_LINES caps the per-chunk line count even when the byte
# cap would allow more — protects against pathological files made
# of trivially-short lines.  _CHUNK_OVERLAP_LINES is the trailing
# context carried into the next chunk so multi-line requires
# patterns straddling a boundary still resolve.  _MAX_CHUNKS bounds
# the total number of chunks scanned per call so adversarial inputs
# (e.g. deeply-indented YAML that produces ~250KB / 500 lines of
# nested keys) don't multiply per-chunk regex cost without bound.
# At default tuning, _MAX_CHUNKS × _MAX_SAFE_TEXT_LEN = ~1.3 MB —
# every realistic CI config fits.
_CHUNK_LINES = 2000
_CHUNK_OVERLAP_LINES = 50
# Bumped 20 -> 36 so a full ~2 MB file's file-scope rules are scanned
# window-by-window rather than truncated: 36 * _MAX_SAFE_TEXT_LEN (64 KiB)
# = ~2.36 MB coverage ceiling (_CHUNK_COVERAGE_CEILING tracks it). The new
# per-file wall-clock budget in engine.scan_file is the real worst-case cap.
_MAX_CHUNKS = 36
_CHUNKED_WALLCLOCK_BUDGET_S = 3.0

# Byte-derived lower bound for an up-front coverage warning. A file past this
# size cannot fit within ``_MAX_CHUNKS`` even with byte-full chunks. Files below
# it may still exhaust the line-count or wall-clock bounds; runtime tracking in
# ``_safe_search_chunked`` discloses those cases separately.
_CHUNK_COVERAGE_CEILING = _MAX_CHUNKS * _MAX_SAFE_TEXT_LEN


def _safe_search(compiled_pattern, text: str):
    """Run a compiled regex search with ReDoS / CPU-exhaustion protection.

    (1) A text-length cap applies on every platform. Longer input is
        skipped, which leaves the search incomplete.

      (2) SIGALRM-backed 5-second timeout on POSIX main-thread. The handler
          is a module-level function (not a per-call closure), so the hot
          path avoids repeatedly allocating a new callable. We still
          save/restore the previous handler so we coexist with outer
          SIGALRM users (pytest-timeout's signal method, uvicorn workers,
          supervisors) rather than stomping their handler.

    A completed miss returns None. Timeouts and length-cap hits return
    a distinct falsey sentinel and record incomplete coverage.
    """
    # (1) Length cap applies unconditionally.
    if len(text) > _MAX_SAFE_TEXT_LEN:
        return _mark_regex_search_incomplete()

    if os.name != "posix":
        return compiled_pattern.search(text)

    # (2) SIGALRM timeout on POSIX main-thread. signal.signal() raises
    # ValueError outside main-thread; fall through to unprotected search
    # (length cap in (1) already bounded the input).
    #
    # Optimisation: only swap the handler if the currently-installed one
    # is not already ours. Inside a tight scan loop this elides two
    # syscalls per regex call after the first, without breaking outer
    # SIGALRM users (pytest-timeout's signal mode, uvicorn, supervisors)
    # because we still observe and restore their handler on the first
    # call into each entry.
    try:
        current = signal.getsignal(signal.SIGALRM)  # type: ignore[attr-defined,unused-ignore]
    except (ValueError, OSError):
        return compiled_pattern.search(text)

    need_swap = current is not _pattern_timeout_handler
    old_handler = current
    if need_swap:
        try:
            signal.signal(signal.SIGALRM, _pattern_timeout_handler)  # type: ignore[attr-defined,unused-ignore]
        except (ValueError, OSError):
            return compiled_pattern.search(text)
    signal.alarm(5)  # type: ignore[attr-defined,unused-ignore]
    try:
        return compiled_pattern.search(text)
    except _PatternTimeout:
        return _mark_regex_search_incomplete()
    finally:
        signal.alarm(0)  # type: ignore[attr-defined,unused-ignore]
        if need_swap:
            signal.signal(signal.SIGALRM, old_handler)  # type: ignore[attr-defined,unused-ignore]


# =============================================================================
# Enums
# =============================================================================


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    def __ge__(self, other):
        return self.rank >= other.rank

    def __gt__(self, other):
        return self.rank > other.rank

    def __le__(self, other):
        return self.rank <= other.rank

    def __lt__(self, other):
        return self.rank < other.rank


class Platform(str, Enum):
    GITHUB = "github"
    GITLAB = "gitlab"
    JENKINS = "jenkins"
    CODEBUILD = "codebuild"


class Confidence(str, Enum):
    """Rule precision hint.

    Used by the reporter and scorer to weigh findings whose underlying rule
    is known to be noise-prone (secret detection, shallow taint analysis,
    context-free triggers) against rules with exact syntactic matches.
    """

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def weight(self) -> float:
        return {
            Confidence.HIGH: 1.0,
            Confidence.MEDIUM: 0.6,
            Confidence.LOW: 0.3,
        }[self]


# =============================================================================
# Pattern Types — declarative matching logic
# =============================================================================


def _required_line_present(line: str, required: tuple[str, ...]) -> bool:
    # The old guard owns overlength and its incomplete-search result.
    if len(line) > _MAX_SAFE_TEXT_LEN:
        return True
    if len(required) == 1:
        return required[0] in line
    return any(text in line for text in required)


@dataclass
class RegexPattern:
    """Match a regex against individual lines.

    Line-level excludes (`exclude=[...]`) handle most same-line
    suppressions (YAML comment lines, single/double-quoted contexts).

    Multi-line heredoc context is handled via `heredoc_aware=True`.
    When set, the check method pre-scans `lines` for quoted heredoc
    openers (`<<'EOF'` / `<<"EOF"` / `<<\\EOF`) and masks the body
    lines before applying the regex — per Bash manual §3.6.6, quoted-
    marker heredocs suppress parameter/command/arithmetic expansion
    on the body, so any rule targeting expansion shapes (unquoted
    `$VAR` etc.) must ignore those lines. Unquoted heredocs (`<<EOF`)
    DO expand; their bodies are not masked.

    GitLab ``rules.*.if:`` block-scalar context is handled via
    ``gitlab_if_block_aware=True``.  When set, the check method
    pre-scans ``lines`` for ``if:`` keys whose value spans multiple
    lines (block scalars `|` / `>` or implicit plain-scalar
    continuations indented under the ``if:`` line) and masks the
    continuation lines before applying the regex.  GitLab's
    ``rules.*.if:`` is a tiny boolean expression DSL evaluated by the
    GitLab CI engine — NOT a shell — so any rule targeting shell-
    expansion shapes (unquoted ``$VAR`` etc.) must ignore those lines
    even when the ``if:`` key itself is several lines above the
    matching continuation.
    """

    match: str
    exclude: list[str] = field(default_factory=list)
    heredoc_aware: bool = False
    gitlab_if_block_aware: bool = False
    github_with_env_block_aware: bool = False
    groovy_comment_aware: bool = False
    # Source ownership gates this rule's original exclusions; it does not prove safety.
    # Eligibility does not establish coverage or a receiving program's safety.
    gitlab_mapping_exclude: list[str] = field(default_factory=list)

    def __post_init__(self):
        self._compiled = re.compile(self.match)
        self._required_line_proof: tuple[re.Pattern[str], tuple[str, ...]] | None = None
        self._excludes = [re.compile(e) for e in self.exclude]
        self._mapping_excludes = [re.compile(e) for e in self.gitlab_mapping_exclude]
        self._leading_comment_exclusion = self._excludes[:1] == [_LINE_COMMENT_PATTERN]
        self._other_excludes = (
            self._excludes[1:] if self._leading_comment_exclusion else self._excludes
        )

    # CONTRACT: returns (line_num, snippet) where snippet is
    # ``lines[line_num-1].strip()`` — the line whose contents matched
    # ``self.match``.  See taintly._pattern_contract for the executable
    # form of this contract.
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        skip = _quoted_heredoc_body_lines(lines) if self.heredoc_aware else set()
        mapping_lines: frozenset[int] = frozenset()
        if self._mapping_excludes or self.gitlab_if_block_aware:
            mapping_lines, conditions = _gitlab_row_masks(
                content,
                lines,
                mapping=bool(self._mapping_excludes),
                conditions=self.gitlab_if_block_aware,
            )
            skip.update(conditions)
        if self.github_with_env_block_aware:
            skip = skip | _github_with_env_body_lines(lines)
        scan_lines = _groovy_code_view(content).splitlines() if self.groovy_comment_aware else lines
        exclusion_view = _COMMENT_EXCLUSION_VIEW.get() if self._leading_comment_exclusion else None
        excluded_lines = exclusion_view.results if exclusion_view is not None else None
        results = []
        proof = self._required_line_proof
        required = proof[1] if proof is not None and proof[0] is self._compiled else ()
        for i, line in enumerate(scan_lines):
            if i in skip:
                continue
            if i in mapping_lines and any(_safe_search(ex, line) for ex in self._mapping_excludes):
                continue
            if excluded_lines is None:
                if any(_safe_search(ex, line) for ex in self._excludes):
                    continue
            else:
                excluded = excluded_lines.get(line)
                if excluded is None:
                    check = _safe_search(_LINE_COMMENT_PATTERN, line)
                    excluded = bool(check)
                    if (
                        check is not _INCOMPLETE_REGEX_SEARCH
                        and len(line) <= _MAX_COMMENT_EXCLUSION_LINE_CHARS
                        and len(excluded_lines) < _MAX_COMMENT_EXCLUSION_ENTRIES
                    ):
                        excluded_lines[line] = excluded
                if excluded or (
                    self._other_excludes
                    and any(_safe_search(ex, line) for ex in self._other_excludes)
                ):
                    continue
            if required and not _required_line_present(line, required):
                continue
            if _safe_search(self._compiled, line):
                snippet = lines[i].strip() if i < len(lines) else line.strip()
                results.append((i + 1, snippet))
        return results


_QUOTED_HEREDOC_OPENER = re.compile(
    # <<'EOF' or <<"EOF" or <<\EOF — all three forms suppress
    # expansion per Bash §3.6.6. Optional leading `-` allowed
    # (tab-stripping variant <<-).
    r"<<-?\s*(?:'(\w+)'|\"(\w+)\"|\\(\w+))"
)


def _groovy_code_view(content: str) -> str:
    """Reuse one comment-stripped source during its rule evaluation."""
    scope = _GROOVY_COMMENT_VIEW.get()
    view = scope.cache if scope is not None else None
    if view is None or len(content) > _MAX_GROOVY_VIEW_CHARS:
        return _strip_groovy_comments(content)
    cached = view.get(content)
    if cached is not None:
        return cached
    stripped = _strip_groovy_comments(content)
    view.clear()
    view[content] = stripped
    return stripped


def _strip_groovy_comments(content: str) -> str:
    """Return ``content`` with Groovy ``//`` and ``/* */`` comments
    replaced by spaces (newlines preserved).

    Used by file-scope :class:`ContextPattern` checks so a
    documentation comment that mentions a gating token
    (``env.CHANGE_ID``, ``NPM_TOKEN``) doesn't satisfy the
    ``requires`` / ``requires_absent`` gate on a Jenkinsfile.

    Also used by regex/sequence Jenkins rules that opt in via
    ``groovy_comment_aware`` so documentation comments don't satisfy
    a line-level pattern.

    String literals (single, double, triple-single, triple-double) are
    preserved verbatim — a shell body that contains ``//`` or ``/*``
    inside a ``sh '''...'''`` block keeps its content.  YAML files
    don't carry these constructs, so the helper is a no-op on
    GitHub Actions / GitLab CI workflows in practice.

    Line numbers are preserved by replacing each stripped character
    with a space (newlines kept), so downstream line-number
    references remain valid.
    """
    if "//" not in content and "/*" not in content:
        return content
    out: list[str] = []
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        # String literals — copy through verbatim (no comment recognition
        # inside).  Order matters: check triple-quoted before single.
        if ch in ("'", '"'):
            triple = content.startswith(ch * 3, i)
            quote = ch
            if triple:
                end_marker = quote * 3
                end = content.find(end_marker, i + 3)
                end = n if end == -1 else end + 3
            else:
                j = i + 1
                while j < n:
                    if content[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if content[j] == quote:
                        j += 1
                        break
                    if content[j] == "\n":
                        break
                    j += 1
                end = j
            out.append(content[i:end])
            i = end
            continue
        if ch == "/" and i + 1 < n:
            nxt = content[i + 1]
            if nxt == "/" and (i == 0 or content[i - 1] != ":"):
                # Line comment — blank to end of line, keep the newline.
                # The ``i-1 != ':'`` guard avoids stripping ``://`` in a
                # URL scheme inside a YAML scalar value.
                end = content.find("\n", i)
                if end == -1:
                    out.append(" " * (n - i))
                    return "".join(out)
                out.append(" " * (end - i))
                i = end
                continue
            if nxt == "*":
                # Block comment — blank through closing ``*/``, but
                # preserve any newlines so line numbers stay aligned.
                end = content.find("*/", i + 2)
                end = n if end == -1 else end + 2
                for k in range(i, end):
                    out.append("\n" if content[k] == "\n" else " ")
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _quoted_heredoc_body_lines(lines: list[str]) -> set[int]:
    """Return 0-based indices of lines inside a quoted-marker heredoc body.

    Walks `lines` once, tracks whether we're inside a heredoc, and
    collects body line indices (not the opener, not the closer). Only
    quoted markers suppress expansion, so only their bodies are
    returned; an unquoted `<<EOF` opener is ignored.
    """
    skip: set[int] = set()
    marker: str | None = None
    for i, line in enumerate(lines):
        if marker is None:
            m = _QUOTED_HEREDOC_OPENER.search(line)
            if m:
                marker = m.group(1) or m.group(2) or m.group(3)
            continue
        if line.strip() == marker:
            marker = None
            continue
        skip.add(i)
    return skip


# Matches a YAML mapping key ``if:`` (optionally preceded by a list
# marker ``- ``) used by GitLab's ``rules:`` blocks.  ``key_prefix``
# captures everything up to (but not including) the ``if`` literal so
# its length gives the COLUMN at which the key starts.  In YAML, a
# list-item mapping like ``- if: ...\n  when: ...`` makes ``if`` and
# ``when`` siblings at the same column even though one has ``- ``
# before it — using leading-whitespace alone would incorrectly treat
# the sibling as a continuation.  ``value`` captures the text after
# the colon so we can detect block-scalar indicators (`|`, `>`, with
# optional `+`/`-` chomping) vs an inline expression vs an empty
# value.
_GITLAB_IF_KEY = re.compile(
    r"^(?P<key_prefix>[ \t]*(?:-[ \t]+)?)(?:if|'if'|\"if\")[ \t]*:(?P<value>.*)$"
)


def _gitlab_local_alias_errors(
    events: tuple[Event, ...], lines: list[str]
) -> dict[Event, tuple[object, ...] | None]:
    """Recognized local alias errors and independently source-bound slots.

    A bare alias does not damage the walker's stack. Mapping-value errors in
    the old reader omit their key, however: recover it only from one literal
    key on the same row and the exact intervening source. Unknown slots retain
    their reported enclosing scope as an uncertainty bound, not an exact owner.
    No alias value, expansion, branch choice or execution is inferred.
    """
    from .parsers.structural import EventKind

    keys_by_line: dict[int, list[Event]] = {}
    for event in events:
        if event.kind is EventKind.MAP_KEY:
            keys_by_line.setdefault(event.line, []).append(event)
    result: dict[Event, tuple[object, ...] | None] = {}
    for e in events:
        if (
            e.kind is not EventKind.ERROR
            or not (e.message or "").startswith(("bare alias not expanded: ", "unresolved alias: "))
            or not 0 < e.line <= len(lines)
            or e.column < 1
            or not re.match(r"\*[A-Za-z0-9_-]+", lines[e.line - 1][e.column - 1 :])
        ):
            continue
        keys = [
            k
            for k in keys_by_line.get(e.line, ())
            if k.column < e.column
            and k.path[:-1] == e.path
            and isinstance(k.value, str)
            and re.fullmatch(
                r"(?:"
                + re.escape(k.value)
                + r"|'"
                + re.escape(k.value)
                + r"'|\""
                + re.escape(k.value)
                + r"\")[ \t]*:[ \t]*",
                lines[e.line - 1][k.column - 1 : e.column - 1],
            )
        ]
        if len(keys) == 1:
            result[e] = keys[0].path
        elif (
            e.path
            and isinstance(e.path[-1], int)
            and re.fullmatch(r"[ \t]*-[ \t]+", lines[e.line - 1][: e.column - 1])
        ):
            result[e] = e.path
        else:
            result[e] = None
    return result


def _gitlab_alias_blocks_field(
    aliases: dict[Event, tuple[object, ...] | None], path: tuple[object, ...], line: int
) -> bool:
    for error, slot in aliases.items():
        bound = error.path if slot is None else slot
        if error.line <= line and path[: len(bound)] == bound:
            return True
    return False


@dataclass(frozen=True)
class _GitLabStructuralRows:
    events: tuple[Event, ...]
    alias_errors: dict[Event, tuple[object, ...] | None]
    stop: int
    key_lines: dict[tuple[object, ...], list[int]]
    declared_owners: dict[int, set[tuple[object, ...]]]
    continuation_owners: dict[int, set[tuple[object, ...]]]


def _gitlab_structural_rows(content: str, lines: list[str]) -> _GitLabStructuralRows:
    from .parsers.structural import EventKind, walk_workflow

    events = tuple(
        walk_workflow(
            ".gitlab-ci.yml",
            content=content,
            recover=True,
            include_keys=True,
            include_merge_origins=True,
        )
    )
    aliases = _gitlab_local_alias_errors(events, lines)
    stop = min(
        (
            e.line
            for e in events
            if e.kind in {EventKind.ERROR, EventKind.CUTOFF} and e not in aliases
        ),
        default=len(lines) + 1,
    )
    keys: dict[tuple[object, ...], list[int]] = {}
    owners: dict[int, set[tuple[object, ...]]] = {}
    body: dict[int, set[tuple[object, ...]]] = {}
    for event in events:
        if event.kind is EventKind.MAP_KEY:
            keys.setdefault(event.path, []).append(event.line)
        if event.kind in {EventKind.MAP_KEY, EventKind.LEAF_SCALAR}:
            owners.setdefault(event.line, set()).add(event.path)
            for line, _ in event.block_lines or ():
                body.setdefault(line, set()).add(event.path)
    return _GitLabStructuralRows(events, aliases, stop, keys, owners, body)


@dataclass(frozen=True)
class _GitLabRowMasks:
    content: str
    lines: tuple[str, ...]
    mapping: bool
    conditions: bool
    mapping_lines: frozenset[int]
    condition_lines: frozenset[int]


def _gitlab_row_masks(
    content: str, lines: list[str], *, mapping: bool, conditions: bool
) -> tuple[frozenset[int], frozenset[int]]:
    """Share the owned physical rows for the exact GitLab source view."""
    view = _GITLAB_ROW_VIEW.get()
    slot = (
        view.slot
        if view is not None
        and len(content) <= _MAX_SAFE_TEXT_LEN
        and len(lines) <= _MAX_GITLAB_VIEW_ROWS
        else None
    )
    line_key = tuple(lines) if slot is not None else ()
    prior = slot.entry if slot is not None else None
    if (
        prior is not None
        and prior.content == content
        and prior.lines == line_key
        and prior.mapping == mapping
        and prior.conditions == conditions
    ):
        return prior.mapping_lines, prior.condition_lines

    rows = _gitlab_structural_rows(content, lines)
    mapping_lines = frozenset(_gitlab_mapping_value_lines(rows)) if mapping else frozenset()
    condition_lines = (
        frozenset(
            _gitlab_rules_if_body_lines(lines, include_openers=True, rows=rows)
            | _gitlab_legacy_condition_lines(rows, lines)
        )
        if conditions
        else frozenset()
    )
    if slot is not None and sum(map(len, line_key)) <= _MAX_SAFE_TEXT_LEN:
        slot.entry = _GitLabRowMasks(
            content, line_key, mapping, conditions, mapping_lines, condition_lines
        )
    return mapping_lines, condition_lines


def _gitlab_mapping_value_lines(rows: _GitLabStructuralRows) -> set[int]:
    """Literal source-row ownership eligible for configured mapping exclusions.

    A colon inside a command scalar is not a YAML field. This helper does not
    exclude any value itself or assign a general consumer role: the rule's
    existing lexical policy must independently match the owned physical row.
    Unknown roles and completed coverage cannot be inferred from eligibility.
    """
    from .parsers.structural import EventKind

    return {
        e.line - 1
        for e in rows.events
        if e.kind is EventKind.LEAF_SCALAR
        and 0 < e.line < rows.stop
        and e.path
        and isinstance(e.path[-1], str)
        and not any(p in {"script", "before_script", "after_script"} for p in e.path)
        and not e.merge_origins
        and e.block_lines is None
        and "\n" not in (e.value or "")
        and not _gitlab_alias_blocks_field(rows.alias_errors, e.path, e.line)
        and rows.key_lines.get(e.path) == [e.line]
        and rows.declared_owners.get(e.line) == {e.path}
        and all(
            len(rows.key_lines.get(e.path[:d], [])) == 1
            for d in range(1, len(e.path) + 1)
            if not isinstance(e.path[d - 1], int)
        )
    }


def _gitlab_legacy_condition_lines(rows: _GitLabStructuralRows, lines: list[str]) -> set[int]:
    """Literal, sole-owned legacy job variable expressions, not shell input.

    An unrelated bare-alias error preserves the walker's structural stack;
    alias-dependent slots, other errors and cutoffs remain exclusion bounds.
    Mixed physical rows and unsupported scalar spans retain ordinary review.
    """
    from .parsers.structural import EventKind

    skip = set()
    for e in rows.events:
        p = e.path
        if (
            e.kind is not EventKind.LEAF_SCALAR
            or not 0 < e.line < rows.stop
            or len(p) != 4
            or not isinstance(p[0], str)
            or p[1] not in {"only", "except"}
            or p[2] != "variables"
            or not isinstance(p[3], int)
            or e.merge_origins
            or e.block_lines is not None
            or "\n" in (e.value or "")
            or rows.declared_owners.get(e.line) != {p}
            or (e.line in rows.continuation_owners and rows.continuation_owners[e.line] != {p})
            or any(len(rows.key_lines.get(p[:d], [])) != 1 for d in range(1, 4))
            or _gitlab_alias_blocks_field(rows.alias_errors, p, e.line)
        ):
            continue
        if re.fullmatch(r"[ \t]*-[ \t]+", lines[e.line - 1][: e.column - 1]):
            skip.add(e.line - 1)
    return skip


def _gitlab_rules_if_body_lines(
    lines: list[str],
    *,
    content: str | None = None,
    include_openers: bool = False,
    rows: _GitLabStructuralRows | None = None,
) -> set[int]:
    """Return 0-based indices of continuation lines belonging to a
    source-owned GitLab ``rules[*].if`` value.

    GitLab's ``rules:if:`` is a small boolean expression DSL evaluated
    by the GitLab CI engine — NOT a shell — so its continuation lines
    can contain shapes that look like shell ``$VAR`` references but
    have no shell-injection surface.  This helper walks ``lines`` and
    marks every continuation line that belongs to the value of an
    ``if:`` key, covering both block-scalar styles (``if: |`` /
    ``if: >`` with optional ``+``/``-`` chomping) and implicit
    plain-scalar continuations indented under the key.

    A continuation line belongs to the value when it is more deeply
    indented than the ``if:`` key line; the run stops at the first
    non-blank line indented at or below the key.  The opener line
    itself is included only when ``include_openers`` is set. Exact structural
    ownership prevents script text resembling ``if:`` from masking shell lines.
    A mixed flow line is not excluded wholesale. Other errors/cutoffs and
    earlier alias-dependent slots bound exclusion. An unrelated literal alias
    error does not erase positively owned conditions in another job.

    Comment-only and blank lines mid-block do not terminate the run
    (they're whitespace, not structural siblings) and ARE included in
    the mask so a comment inside a multi-line ``if:`` value is not
    matched on its own.
    """
    from .parsers.structural import EventKind

    if rows is None:
        if content is None:
            content = "\n".join(line.rstrip("\r\n") for line in lines)
        rows = _gitlab_structural_rows(content, lines)
    events = rows.events
    stop = max(0, rows.stop - 1)

    def is_condition(path: tuple[object, ...]) -> bool:
        return (
            len(path) in {3, 4}
            and path[-3] == "rules"
            and isinstance(path[-2], int)
            and path[-1] == "if"
        )

    owners = {
        event.line - 1: event.column
        for event in events
        if event.kind is EventKind.MAP_KEY
        and is_condition(event.path)
        and not event.merge_origins
        and not _gitlab_alias_blocks_field(rows.alias_errors, event.path, event.line)
        and all(
            len(rows.key_lines.get(event.path[:d], [])) == 1
            for d in range(1, len(event.path) + 1)
            if not isinstance(event.path[d - 1], int)
        )
    }
    for event in events:
        if (
            event.kind is EventKind.LEAF_SCALAR
            and is_condition(event.path)
            and event.value_kind == "quoted"
            and "\n" in (event.value or "")
        ):
            # Recovery may omit fields after a multiline quoted flow scalar.
            # Its start is not proof that the closing physical line is DSL-only.
            owners.pop(event.line - 1, None)
    other_lines: set[int] = set()
    for event in events:
        if event.kind in {EventKind.MAP_KEY, EventKind.LEAF_SCALAR} and not is_condition(
            event.path
        ):
            other_lines.add(event.line - 1)
            other_lines.update(line - 1 for line, _ in event.block_lines or ())
    skip: set[int] = set()
    n = len(lines)
    i = 0
    while i < min(n, stop):
        m = _GITLAB_IF_KEY.match(lines[i])
        if not m or i in other_lines or owners.get(i) != len(m.group("key_prefix")) + 1:
            i += 1
            continue
        if include_openers:
            skip.add(i)
        # ALWAYS check for deeper-indented continuation lines, regardless
        # of whether the value is a block-scalar (``|`` / ``>``), empty,
        # or inline.  The original implementation gated continuation
        # detection on block-scalar / empty values only, which missed
        # the YAML flow-style continuation idiom used widely in real
        # GitLab configs:
        #
        #     - if: $CI_PIPELINE_SOURCE == "push" &&
        #           $CI_PROJECT_NAMESPACE == "GNOME" &&
        #           $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
        #
        # Lines 2-3 are continuation of the ``if:`` expression but the
        # first-line value ``$CI_PIPELINE_SOURCE == "push" &&`` is
        # neither empty nor a block-scalar opener.  Indent comparison
        # alone is sufficient — sibling YAML keys (``when:``,
        # ``allow_failure:``) sit at the same indent as ``if:`` and
        # correctly terminate the continuation walk.  Surfaced by
        # 2026-05-18 audit on GNOME/glib.
        key_indent = len(m.group("key_prefix"))
        # Continuation lines must be indented strictly deeper than the
        # ``if:`` key line.  Walk forward, masking deeper-indented
        # lines (and intervening blanks/comments) until we hit a
        # non-blank line at the same or shallower indent.
        j = i + 1
        while j < min(n, stop):
            if j in other_lines:
                break  # A flow closing line can also contain a real script field.
            cont = lines[j]
            stripped = cont.lstrip(" \t")
            if not stripped:
                # Blank line — provisionally include but don't
                # terminate; YAML allows blank lines inside a block
                # scalar body.
                skip.add(j)
                j += 1
                continue
            cont_indent = len(cont) - len(stripped)
            if cont_indent <= key_indent:
                break
            skip.add(j)
            j += 1
        # Trim trailing blank lines from the mask: a blank line that
        # only appears between the last body line and the next sibling
        # is structurally outside the block and shouldn't be masked.
        # (Harmless either way for our usage, but keeps the contract
        # tight: skip only contains lines we actively want suppressed.)
        while j - 1 > i and lines[j - 1].strip() == "" and (j - 1) in skip:
            skip.discard(j - 1)
            j -= 1
        i = j if j > i else i + 1
    return skip


# Matches a GitHub Actions ``with:`` or ``env:`` mapping key (optionally
# preceded by a list marker ``- ``).  ``(?:with|env)\s*:`` matches the exact
# keys only — ``environment:``/``env_file:``/``with-x:`` do not match.
_GH_WITH_ENV_KEY = re.compile(r"^(?P<prefix>\s*(?:-\s+)?)(?:with|env)\s*:\s*.*$")


def _github_with_env_body_lines(lines: list[str]) -> set[int]:
    """Return 0-based indices of lines inside a GitHub Actions ``with:`` or
    ``env:`` block body.

    Mirrors :func:`_gitlab_rules_if_body_lines`: find the key, then mask every
    line indented strictly deeper than the key (inline children AND block-scalar
    continuations alike), stopping at the first non-blank line at or below the
    key's indent.  Values interpolated inside these blocks are action inputs or
    env-var assignments — passed to an action or set as an environment variable,
    NOT executed by this workflow's shell (``actions/github-script``'s
    ``script:`` is itself a ``with:`` input, so JS-context interpolations are
    covered too).  The key line itself is not masked (the rule's single-key-value
    exclude already covers the opener).  Blank/comment lines inside the block are
    masked but do not terminate the run; trailing blanks are trimmed.
    """
    skip: set[int] = set()
    n = len(lines)
    i = 0
    while i < n:
        m = _GH_WITH_ENV_KEY.match(lines[i])
        if not m:
            i += 1
            continue
        key_indent = len(m.group("prefix"))
        j = i + 1
        while j < n:
            cont = lines[j]
            stripped = cont.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                skip.add(j)
                j += 1
                continue
            cont_indent = len(cont) - len(stripped)
            if cont_indent <= key_indent:
                break
            skip.add(j)
            j += 1
        # Trim trailing blank/comment lines that don't belong to the block.
        while j - 1 > i and lines[j - 1].strip() == "" and (j - 1) in skip:
            skip.discard(j - 1)
            j -= 1
        i = j if j > i else i + 1
    return skip


@dataclass
class AbsencePattern:
    """Trigger when file does NOT contain a pattern."""

    absent: str
    scope: str = "file"  # "file" or "top_level"

    def __post_init__(self):
        self._compiled = re.compile(self.absent, re.MULTILINE)

    # CONTRACT: returns line_num=1 with a sentinel snippet because
    # absence has no per-line evidence — the rule fired because the
    # whole file lacks ``self.absent``.  The contract test treats this
    # as a documented exception.
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        # Chunked-safe: AbsencePattern is a file-scope check, so the
        # 50KB length cap previously caused FALSE absences (the
        # pattern was actually present but the cap returned None).
        # That inverted FP/TP for absence-style rules on big files.
        search = _safe_search_chunked(self._compiled, content)
        if search is _INCOMPLETE_REGEX_SEARCH:
            return []
        if not search:
            return [(1, f"(pattern not found: {self.absent})")]
        return []


_JENKINSFILE_MARKERS = (
    re.compile(r"^\s*pipeline\s*\{"),
    re.compile(r"^\s*node\s*[\({]"),
    re.compile(r"^#!\s*/?\S*\bgroovy\b"),
    re.compile(r"^#!\s*groovy\b"),
    # Column-0-only markers.  GitHub Actions workflows often embed
    # other languages (JavaScript via ``actions/github-script@v7``,
    # Python via inline ``run: |`` blocks) whose ``//`` comments,
    # ``/* */`` blocks, or ``def name(...):`` declarations live
    # inside ``script: |`` / ``run: |`` bodies and are always
    # indented under YAML structure.  Real Jenkinsfile top-level
    # ``def`` helpers and license-header comments are at column 0.
    re.compile(r"^def\s+\w+\s*[=\(]"),
    re.compile(r"^//"),
    re.compile(r"^/\*"),
)


def _looks_like_jenkinsfile(lines: list[str]) -> bool:
    """Heuristic: does ``lines`` look like Groovy / Jenkinsfile content?

    Looks for any of: a ``pipeline { ... }`` block opener, a ``node { ... }``
    or ``node('label') { ... }`` opener, a Groovy shebang
    (``#!/usr/bin/env groovy`` / ``#!groovy``), a top-level
    ``def name(...)`` / ``def name = ...`` declaration, or a column-0
    ``//`` / ``/* ... */`` comment.  Any one match is enough — these
    constructs don't appear in well-formed GitHub Actions or GitLab CI
    YAML (which uses ``#`` for comments and has no block structure).

    The ``//`` / ``/*`` markers require column 0 specifically so that
    indented JavaScript inside ``actions/github-script@v7`` ``script: |``
    blocks doesn't misclassify a GitHub workflow as a Jenkinsfile.
    """
    for line in lines:
        for marker in _JENKINSFILE_MARKERS:
            if marker.search(line):
                return True
    return False


def _compute_job_segments(lines: list[str]) -> list[tuple[int, list[str]]]:
    """Split a CI/CD config into per-job segments for scoped ContextPattern checks.

    Returns a list of (start_line_index, segment_lines) pairs where start_line_index
    is the 0-based index of the first line of the segment in the original file.

    Strategy:
    - GitHub Actions: job names live at 2-space indent directly under the ``jobs:``
      top-level key. Each 2-space-indented key inside that block starts a new segment.
    - GitLab CI: jobs are 0-indent keys that are not reserved keywords. Each such key
      starts a new segment.
    - Jenkinsfile (Groovy): single segment covering the whole file. A Jenkinsfile is
      one job by construction — splitting it on YAML-style heuristics would treat
      ``//`` line-comments that contain a colon (e.g. license-header URLs) as fake
      job boundaries.
    - Falls back to a single segment covering the whole file if no pattern is found.

    The pre-job content (``on:``, ``name:``, global ``permissions:``, etc.) is included
    in the first segment so that file-level context is preserved.
    """
    if _looks_like_jenkinsfile(lines):
        return [(0, lines)]
    _GITLAB_KEYWORDS = frozenset(
        [
            "stages",
            "variables",
            "include",
            "cache",
            "default",
            "workflow",
            "image",
            "services",
            "before_script",
            "after_script",
            # Pipeline-inputs block (GitLab 15.7+): declares typed inputs at
            # the top level of the file. Not a job — must not produce its own
            # segment or ContextPattern(scope=job) rules fire twice.
            "spec",
        ]
    )
    _JOB_KEY = re.compile(r"^(\s*)[a-zA-Z_][a-zA-Z0-9_-]*\s*:")

    # Detect GitHub Actions by presence of a top-level ``jobs:`` key.
    has_jobs_key = any(re.match(r"^jobs:\s*(#.*)?$", line) for line in lines)

    segments: list[tuple[int, list[str]]] = []
    current_start = 0
    current: list[str] = []

    if has_jobs_key:
        in_jobs_block = False
        job_indent: int | None = None  # auto-detected from first job line
        for idx, line in enumerate(lines):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)

            if re.match(r"^jobs:\s*(#.*)?$", line):
                in_jobs_block = True
                current.append(line)
                continue

            if in_jobs_block:
                if indent == 0 and stripped and not stripped.startswith("#"):
                    # Left the jobs block entirely (e.g. a trailing top-level key)
                    in_jobs_block = False
                    current.append(line)
                elif indent > 0 and stripped and not stripped.startswith("#"):
                    # Auto-detect job indent from the first non-comment key under jobs:
                    if job_indent is None:
                        job_indent = indent
                    if indent == job_indent:
                        # New job definition at the detected indent level
                        if current:
                            segments.append((current_start, current))
                        current_start = idx
                        current = [line]
                    else:
                        current.append(line)
                else:
                    current.append(line)
            else:
                current.append(line)

        if current:
            segments.append((current_start, current))

    else:
        # GitLab CI: split at 0-indent non-keyword job keys.
        # Hidden-job templates (`.build:`) are YAML anchors / extendable
        # fragments, not runnable jobs, and `spec:` is the pipeline-inputs
        # block. Neither must produce its own segment, or every
        # ContextPattern(scope=job) rule fires twice on every templated
        # pipeline. We track these so we can drop any segment whose own
        # first meaningful line is one of these non-job keys.
        def _is_non_job_key(k: str) -> bool:
            return k in _GITLAB_KEYWORDS or k.startswith(".")

        for idx, line in enumerate(lines):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if indent == 0 and stripped and not stripped.startswith("#") and ":" in stripped:
                key = stripped.split(":")[0].strip()
                if not _is_non_job_key(key):
                    if current:
                        segments.append((current_start, current))
                    current_start = idx
                    current = [line]
                    continue
            current.append(line)

        if current:
            segments.append((current_start, current))

        # Drop any segment whose first meaningful line is itself a
        # non-job key (e.g. a hidden template `.build:` or `spec:`
        # block that sat above the first real job).
        def _segment_is_job(seg: list[str]) -> bool:
            for line in seg:
                s = line.lstrip()
                if not s or s.startswith("#"):
                    continue
                indent = len(line) - len(s)
                if indent != 0 or ":" not in s:
                    return True
                key = s.split(":")[0].strip()
                return not _is_non_job_key(key)
            # Blank / comment-only segment — keep as-is (harmless).
            return True

        filtered = [(start, seg) for start, seg in segments if _segment_is_job(seg)]
        # If filtering dropped segments, trust the filtered list even at
        # length 1: the file really did contain only template / spec
        # content in the preamble plus exactly one real job.
        if filtered and len(filtered) != len(segments):
            return filtered
        segments = filtered

    return segments if len(segments) > 1 else [(0, lines)]


def _split_into_job_segments(lines: list[str]) -> list[tuple[int, list[str]]]:
    """Reuse a file's job segmentation only during its active scan session.

    ContextPattern rules repeatedly ask for the same segmentation while the
    engine evaluates many rules against one immutable ``lines`` list. Its
    consumers only read the returned segments. The scan-session cache is
    context-local and limited to the original plus anchor-expanded line lists;
    direct callers outside a session retain the uncached behavior.
    """
    cache = _JOB_SEGMENT_CACHE.get()
    if cache is None:
        return _compute_job_segments(lines)

    key = id(lines)
    cached = cache.get(key)
    if cached is not None and cached[0] is lines:
        return cached[1]

    segments = _compute_job_segments(lines)
    # A scan normally uses the original lines and, for anchor-aware rules,
    # one expanded copy. Bound retained content even if a caller uses this
    # session for additional independent line lists.
    if len(cache) >= 2:
        del cache[next(iter(cache))]
    cache[key] = (lines, segments)
    return segments


def _split_into_job_segments_for_content(content: str) -> list[tuple[int, list[str]]]:
    """Reuse job segmentation for equal content only during a scan session.

    ``for_each_job`` is content-oriented and creates fresh line lists on every
    call, so the identity-keyed cache above cannot help it. This bounded cache
    shares raw segmentation only within the current context. Direct callers
    outside a scan session retain the uncached behavior.
    """
    cache = _JOB_SEGMENT_CONTENT_CACHE.get()
    if cache is None:
        return _compute_job_segments(content.splitlines())

    cached = cache.get(content)
    if cached is not None:
        del cache[content]
        cache[content] = cached
        return cached

    segments = _compute_job_segments(content.splitlines())
    if len(cache) >= 2:
        del cache[next(iter(cache))]
    cache[content] = segments
    return segments


def _split_into_step_segments(content: str) -> list[tuple[int, list[str]]]:
    """Split a workflow file into per-step segments.

    Returns a list of (start_line_index, segment_lines) pairs, one
    per step across all jobs in the file.  ``start_line_index`` is
    the 0-based index of the first content line of the step in the
    original file; ``segment_lines`` is the slice of original lines
    bounded by the step's first and last leaf events as observed by
    the structural reader.

    Used by ``ContextPattern.anchor_step_exclude`` to scope
    safe-pattern co-location checks to the step containing the
    anchor match (rather than the whole job).  Mirrors the shape
    of ``_split_into_job_segments`` but at step granularity.

    Step enumeration goes through the structural reader so YAML
    anchors and merge keys are resolved correctly: a step inheriting
    its body via ``<<: *anchor`` is recognised as one step, not
    skipped.  Files with no ``jobs:`` block (or no ``steps:`` under
    any job) return an empty list.
    """
    from .parsers.structural import EventKind, walk_workflow

    lines = content.splitlines()
    # Map (job_id, step_idx) -> [min_line, max_line], 1-based as the
    # structural reader emits them.  Convert to 0-based indices on
    # output to match _split_into_job_segments's contract.
    step_bounds: dict[tuple[str, int], list[int]] = {}
    for event in walk_workflow(filepath="anonymous.yml", content=content, recover=True):
        if event.kind is not EventKind.LEAF_SCALAR:
            continue
        path = event.path
        if (
            len(path) >= 5
            and path[0] == "jobs"
            and isinstance(path[1], str)
            and path[2] == "steps"
            and isinstance(path[3], int)
        ):
            key = (path[1], path[3])
            slot = step_bounds.get(key)
            if slot is None:
                step_bounds[key] = [event.line, event.line]
            else:
                slot[0] = min(slot[0], event.line)
                slot[1] = max(slot[1], event.line)

    # Stable order: by job-id then step-index, mirroring file order.
    segments: list[tuple[int, list[str]]] = []
    for (_job_id, _step_idx), (start_1b, end_1b) in sorted(step_bounds.items()):
        start_0b = max(0, start_1b - 1)
        end_0b_inclusive = max(start_0b, end_1b - 1)
        # Absorb trailing block-scalar body lines.  The structural reader
        # reports a ``key: |`` / ``key: >`` leaf at the KEY line, but the
        # scalar's value text lives on the following MORE-indented lines
        # (e.g. ``claude_args: |`` on one line, ``--allowedTools "…"`` on
        # the next).  Those continuation lines belong to the step, so a
        # step-scope co-location / suppression check (``anchor_step_*``)
        # can see them: extend the segment past the last leaf to include
        # every following line that is blank or indented strictly deeper
        # than the step's first content line, stopping at the next line
        # that dedents to the step marker or shallower.
        step_indent = len(lines[start_0b]) - len(lines[start_0b].lstrip())
        ext = end_0b_inclusive
        j = end_0b_inclusive + 1
        while j < len(lines):
            ln = lines[j]
            if ln.strip() == "":
                j += 1
                continue
            indent = len(ln) - len(ln.lstrip())
            if indent <= step_indent:
                break
            ext = j
            j += 1
        segments.append((start_0b, lines[start_0b : ext + 1]))
    return segments


@dataclass(frozen=True, slots=True)
class _ContextRegexSources:
    anchor: str
    requires_absent: str
    exclude: tuple[str, ...]
    anchor_job_exclude: str
    anchor_step_exclude: str
    anchor_step_require: str


@dataclass
class ContextPattern:
    """Trigger when BOTH anchor AND requires patterns exist in the same file.

    Optionally, requires_absent can specify a pattern that must NOT be present
    in the file for the rule to fire (useful for "A without B" checks).

    When ``scope="job"`` the co-occurrence check is narrowed to individual job
    segments (identified by ``_split_into_job_segments``).  Use this for rules
    where both ``anchor`` and ``requires`` are job-level content — it prevents
    false positives from two unrelated jobs satisfying the pattern across a
    multi-job workflow.  Do NOT use ``scope="job"`` for rules where either
    pattern lives in the top-level ``on:`` / trigger section, as those patterns
    will not appear in any job segment and the rule will never fire.
    """

    anchor: str
    requires: str
    requires_absent: str = ""  # If set, file must NOT contain this for rule to fire
    exclude: list[str] = field(default_factory=list)
    scope: str = "file"  # "file" (default) or "job"
    anchor_job_exclude: str = (
        ""  # If set, suppress anchor matches found in a job segment that contains this pattern
    )
    # If set, suppress anchor matches found within a step whose body
    # matches this pattern.  Use when the safe-pattern signal must be
    # co-located with the matched line at step granularity rather
    # than spread across the job: a sibling step's content cannot
    # influence whether the matched step is suppressed.
    anchor_step_exclude: str = ""
    # If set, KEEP an anchor match only when the step containing it ALSO
    # matches this pattern.  The positive counterpart of
    # ``anchor_step_exclude``: the corroborating signal must be co-located
    # in the SAME step as the anchor, so a sibling step in the same job
    # can't satisfy it.  Use when ``scope="job"`` is too coarse — e.g. an
    # AI-agent step must carry ``continue-on-error: true`` on ITS OWN step,
    # not on an unrelated sibling step in the same job.  Anchor matches in
    # a file with no resolvable steps (no ``jobs:``/``steps:``) are dropped
    # when this is set, since the co-location requirement cannot be met.
    # Off by default → zero change for every existing rule.
    anchor_step_require: str = ""
    # GH-B1: route the ``requires`` match through the structural ``${{ }}``
    # expression parser, ADDITIVELY.  When the dot-literal ``requires`` regex
    # misses, every ``${{ }}`` body in the scoped text is parsed and each
    # context reference normalised to a canonical lowercased dotted path, then
    # the SAME ``requires`` regex is re-tested against that path.  This makes a
    # rule catch the documented-equivalent obfuscations the line regex is blind
    # to — index/bracket access (``github.event.pull_request['head']['sha']``)
    # and context-name case (``GITHUB.event…``) — without duplicating the
    # context list.  ONLY sound when ``requires`` is a pure GitHub-context-path
    # matcher: a flat-string or sequence ``requires`` (e.g. ``uses: …`` text or
    # ``A[\s\S]*?B``) will never match a single canonical path, so leave the
    # flag off for those (they stay regex-only).  Off by default → zero change
    # for every existing rule.
    expr_augment_requires: bool = False
    # Emit AT MOST ONE finding per file (the first anchor match that
    # survives the excludes/scope gates).  Use for rules whose verdict is
    # a single FILE-SCOPED fact rather than a per-occurrence one — e.g.
    # TAINT-GL-004 ("this CI Component takes caller-controlled inputs;
    # review every caller") repeats the identical advisory once per
    # ``$[[ inputs.X ]]`` reference, so a component template with 270 input
    # references emitted 270 byte-identical findings.  Collapsing to one
    # per file removes that noise with zero detection loss (the file is
    # still flagged).  Off by default → zero change for every existing rule.
    first_match_only: bool = False

    def __post_init__(self):
        # Snapshot construction-time values, as eager compiled attributes did.
        # Later mutation of public source fields must not alter their meaning.
        self._regex_sources = _ContextRegexSources(
            self.anchor,
            self.requires_absent,
            tuple(self.exclude),
            self.anchor_job_exclude,
            self.anchor_step_exclude,
            self.anchor_step_require,
        )
        if _DEFER_CONTEXT_REGEX.get():
            self._requires_re = re.compile(self.requires)
            self._platform: Platform | None = None
            return
        self._anchor_re = re.compile(self.anchor)
        self._requires_re = re.compile(self.requires)
        self._requires_absent_re = (
            re.compile(self.requires_absent) if self.requires_absent else None
        )
        self._excludes = [re.compile(e) for e in self.exclude]
        self._anchor_job_exclude_re = (
            re.compile(self.anchor_job_exclude) if self.anchor_job_exclude else None
        )
        self._anchor_step_exclude_re = (
            re.compile(self.anchor_step_exclude) if self.anchor_step_exclude else None
        )
        self._anchor_step_require_re = (
            re.compile(self.anchor_step_require) if self.anchor_step_require else None
        )
        # Platform of the owning rule.  Set by :meth:`Rule.__post_init__`
        # so platform-specific gating (the Groovy comment-strip in
        # :meth:`_check_file_scoped`) doesn't apply to GitHub / GitLab
        # rules — their YAML can carry inline ``//`` JavaScript comments
        # (``actions/github-script@v7`` blocks) that must not be blanked.
        self._platform = None

    @cached_property
    def _anchor_re(self) -> re.Pattern[str]:
        return re.compile(self._regex_sources.anchor)

    @cached_property
    def _requires_absent_re(self) -> re.Pattern[str] | None:
        source = self._regex_sources.requires_absent
        return re.compile(source) if source else None

    @cached_property
    def _excludes(self) -> list[re.Pattern[str]]:
        return [re.compile(source) for source in self._regex_sources.exclude]

    @cached_property
    def _anchor_job_exclude_re(self) -> re.Pattern[str] | None:
        source = self._regex_sources.anchor_job_exclude
        return re.compile(source) if source else None

    @cached_property
    def _anchor_step_exclude_re(self) -> re.Pattern[str] | None:
        source = self._regex_sources.anchor_step_exclude
        return re.compile(source) if source else None

    @cached_property
    def _anchor_step_require_re(self) -> re.Pattern[str] | None:
        source = self._regex_sources.anchor_step_require
        return re.compile(source) if source else None

    # CONTRACT: returns (line_num, snippet) where snippet is the
    # ``.strip()``'d anchor line — the line whose contents matched
    # ``self.anchor`` (NOT the requires line, NOT the requires_absent
    # line).  When ``scope='job'``, the line cited is the anchor line
    # within the job segment that satisfies both anchor and requires.
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        if self.scope == "job":
            return self._check_job_scoped(lines)
        return self._check_file_scoped(content, lines)

    def _requires_hit(self, text: str) -> bool:
        """Whether ``requires`` is satisfied within ``text``.

        Fast path: the dot-literal ``requires`` regex (chunk-safe for large
        content).  When that misses AND ``expr_augment_requires`` is set, parse
        every ``${{ }}`` body, normalise each context reference to a canonical
        lowercased dotted path, and re-test the SAME ``requires`` regex against
        it — so an index/bracket-encoded or context-cased attacker context
        satisfies the same gate its canonical form already does.  Purely
        ADDITIVE: the augmentation can only turn a miss into a hit, and a parse
        error simply leaves the regex-only result.  Mirrors the SEC4-GH-004
        predicate (``rules/github/sec3_sec4_supply_chain_ppe.py``) so the two
        consumers normalise expressions identically."""
        if _safe_search_chunked(self._requires_re, text):
            return True
        if self.expr_augment_requires and structural_expr_enabled():
            try:
                for body in iter_expression_bodies(text):
                    for path in context_paths(body):
                        # Test the canonical path both bare and re-wrapped in
                        # ``${{ }}``: a ``requires`` regex may be written against
                        # the bare context (``github\.event\.…`` — LOTP-GH-001)
                        # OR against the full interpolation
                        # (``\$\{\{\s*github\.…`` — AI-GH-021).  The wrapped form
                        # satisfies both, since a bare-context regex still finds
                        # its substring inside the wrapper.
                        if self._requires_re.search(path) or self._requires_re.search(
                            "${{ " + path + " }}"
                        ):
                            return True
            except ExprSyntaxError:
                return False
        return False

    def _check_file_scoped(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        # File-scope requires / requires_absent: chunked-safe so
        # legitimate large workflows (>50KB) don't silently lose
        # rule coverage to the ReDoS length cap.  See
        # ``_safe_search_chunked`` for the chunking semantics.
        #
        # On Jenkins rules, Groovy ``//`` and ``/* */`` comments are
        # blanked out before the requires / requires_absent checks so
        # a documentation comment that *mentions* a PR-context variable
        # (``env.CHANGE_ID``) or a credential name doesn't satisfy the
        # gate.  GitHub / GitLab rules skip the strip — their YAML can
        # carry inline ``//`` JavaScript comments (notably inside
        # ``actions/github-script@v7`` ``run:`` blocks) that must not
        # be blanked.  The per-line anchor pass below still sees the
        # original ``lines`` — the existing ``exclude`` patterns cover
        # leading-comment anchor matches.
        gated_content = (
            _groovy_code_view(content) if self._platform is Platform.JENKINS else content
        )
        if not self._requires_hit(gated_content):
            return []
        if self._requires_absent_re:
            absent_search = _safe_search_chunked(self._requires_absent_re, gated_content)
            if absent_search is _INCOMPLETE_REGEX_SEARCH or absent_search:
                return []

        # Build per-line job-segment content map if we need per-job anchor suppression.
        job_content_by_line: dict[int, str] = {}
        if self._anchor_job_exclude_re:
            for seg_start, seg_lines in _split_into_job_segments(lines):
                seg_content = "\n".join(seg_lines)
                for j in range(len(seg_lines)):
                    job_content_by_line[seg_start + j] = seg_content

        # Build per-line step-segment content map for step-scope
        # suppression / co-location.  Built lazily; rules without
        # ``anchor_step_exclude`` or ``anchor_step_require`` pay zero cost.
        step_content_by_line: dict[int, str] = {}
        if self._anchor_step_exclude_re or self._anchor_step_require_re:
            for seg_start, seg_lines in _split_into_step_segments(content):
                seg_content = "\n".join(seg_lines)
                for j in range(len(seg_lines)):
                    step_content_by_line[seg_start + j] = seg_content

        results = []
        for i, line in enumerate(lines):
            if any(_safe_search(ex, line) for ex in self._excludes):
                continue
            if _safe_search(self._anchor_re, line):
                if self._anchor_job_exclude_re:
                    seg_content = job_content_by_line.get(i, "")
                    if seg_content and _safe_search(self._anchor_job_exclude_re, seg_content):
                        continue
                # Step-scope suppression check.  When both job- and
                # step-scope are set on the same rule, both must
                # permit the match (i.e. neither suppresses it).
                if self._anchor_step_exclude_re:
                    seg_content = step_content_by_line.get(i, "")
                    if seg_content and _safe_search(self._anchor_step_exclude_re, seg_content):
                        continue
                # Step-scope co-location requirement: keep the anchor
                # match only when its OWN step also carries the required
                # signal.  A miss (no step segment for this line, or the
                # segment doesn't match) drops the match — the
                # corroborating signal must be in the same step, never a
                # sibling step.
                if self._anchor_step_require_re:
                    seg_content = step_content_by_line.get(i, "")
                    if not (
                        seg_content and _safe_search(self._anchor_step_require_re, seg_content)
                    ):
                        continue
                results.append((i + 1, line.strip()))
                if self.first_match_only:
                    break
        return results

    def _check_job_scoped(self, lines: list[str]) -> list[tuple[int, str]]:
        """Check co-occurrence within each job segment independently."""
        results = []
        for seg_start, seg_lines in _split_into_job_segments(lines):
            seg_content = "\n".join(seg_lines)
            # Chunked-safe: a single-job workflow over 50KB would
            # produce a >50KB segment; ``_safe_search`` returns None
            # outright in that case, silently disabling the rule.
            if not self._requires_hit(seg_content):
                continue
            if self._requires_absent_re:
                absent_search = _safe_search_chunked(self._requires_absent_re, seg_content)
                if absent_search is _INCOMPLETE_REGEX_SEARCH or absent_search:
                    continue
            for j, line in enumerate(seg_lines):
                if any(_safe_search(ex, line) for ex in self._excludes):
                    continue
                if _safe_search(self._anchor_re, line):
                    results.append((seg_start + j + 1, line.strip()))
                    if self.first_match_only:
                        return results
        return results

    def count_anchor_matches(self, content: str, lines: list[str]) -> int:
        """Return the number of lines whose content matches the rule's
        anchor regex, before any context-gating, exclusion, or
        suppression is applied.

        Distinct from :meth:`check`'s output: ``check`` only returns
        lines that pass the requires/requires_absent gates and the
        per-line excludes.  ``count_anchor_matches`` ignores those —
        it records whether this rule's anchor matched a line. This
        legacy telemetry cannot establish family-wide applicability or
        semantic completeness.
        """
        # Per-line anchor matching mirrors ``_check_file_scoped`` /
        # ``_check_job_scoped`` so the counting agrees with the
        # firing path on what counts as an anchor match.
        count = 0
        for line in lines:
            if _safe_search(self._anchor_re, line):
                count += 1
        return count


@dataclass
class SequencePattern:
    """Trigger when pattern_a appears WITHOUT pattern_b within N following lines."""

    pattern_a: str
    absent_within: str
    # Optional "context required" gate: when set, the rule fires only if this
    # pattern is ALSO present in the lookahead window. Scopes pattern_a to the
    # right block — e.g. an ``include: project:`` always carries ``file:``,
    # while a ``trigger:``/``needs: project:`` (branch-/job-pinned, legitimate)
    # does not, so requiring ``file:`` drops those false positives.
    requires_within: str = ""
    # Optional "absence is unknowable" suppressor: when set, a match is DROPPED
    # if this pattern appears in the lookahead window.  Unlike ``absent_within``
    # (which asks "is the expected key textually present here?"), this asks "is
    # the block's content supplied by reference, so its absence cannot be judged
    # from this text?".  GitLab ``!reference [job, key]`` tags and YAML aliases
    # (``*anchor`` / ``<<: *anchor``) inline a block defined elsewhere — the key
    # the rule looks for may live in that other block, so reporting it absent is
    # a false positive.  Off by default (empty) → zero change for every existing
    # rule.
    suppress_if_within: str = ""
    lookahead_lines: int = 10
    exclude: list[str] = field(default_factory=list)
    groovy_comment_aware: bool = False

    def __post_init__(self):
        self._a_re = re.compile(self.pattern_a)
        self._b_re = re.compile(self.absent_within)
        self._req_re = re.compile(self.requires_within) if self.requires_within else None
        self._suppress_re = re.compile(self.suppress_if_within) if self.suppress_if_within else None
        self._excludes = [re.compile(e) for e in self.exclude]

    # CONTRACT: returns (line_num, snippet) where snippet is the
    # ``.strip()``'d FIRST line of the matched sequence — the line
    # that matched ``self.pattern_a``.  The absent_within window
    # extends beyond it but is not cited.
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        scan_lines = _groovy_code_view(content).splitlines() if self.groovy_comment_aware else lines
        results = []
        for i, line in enumerate(scan_lines):
            if any(_safe_search(ex, line) for ex in self._excludes):
                continue
            if _safe_search(self._a_re, line):
                window = "\n".join(scan_lines[i : i + self.lookahead_lines])
                if self._req_re is not None and not _safe_search(self._req_re, window):
                    continue
                # Absence is unknowable when the block is supplied by reference
                # (``!reference``) or YAML alias (``*anchor``): the expected key
                # may be defined in the referenced block, not inline here.
                if self._suppress_re is not None and _safe_search(self._suppress_re, window):
                    continue
                if not _safe_search(self._b_re, window):
                    snippet = lines[i].strip() if i < len(lines) else line.strip()
                    results.append((i + 1, snippet))
        return results


@dataclass
class BlockPattern:
    """Trigger when pattern exists within the scope of a YAML block."""

    block_anchor: str
    match: str
    exclude: list[str] = field(default_factory=list)

    def __post_init__(self):
        self._anchor_re = re.compile(self.block_anchor)
        self._match_re = re.compile(self.match)
        self._excludes = [re.compile(e) for e in self.exclude]

    # CONTRACT: returns (line_num, snippet) where snippet is the
    # ``.strip()``'d line WITHIN the block that matched ``self.match``
    # (not the block_anchor line that opened the block).
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        results = []
        in_block = False
        block_indent = 0
        for i, line in enumerate(lines):
            if any(_safe_search(ex, line) for ex in self._excludes):
                continue
            stripped = line.lstrip()
            current_indent = len(line) - len(stripped)
            if _safe_search(self._anchor_re, line):
                in_block = True
                block_indent = current_indent
                continue
            if in_block:
                if stripped and current_indent <= block_indent:
                    in_block = False
                elif _safe_search(self._match_re, line):
                    results.append((i + 1, line.strip()))
        return results


@dataclass
class PathPattern:
    """Match against extracted YAML paths rather than raw text lines.

    Fires when a YAML key at a path matching ``path`` has a value matching
    ``value``.  Optionally fires only when no sibling key matching
    ``sibling_absent`` exists at the *same parent path* — enabling precise
    "key present but expected companion absent" checks without line-window
    heuristics.

    Example — unconstrained workflow_dispatch string input::

        PathPattern(
            path=r"on\\.workflow_dispatch\\.inputs\\.[^.]+\\.type",
            value=r"^string$",
            sibling_absent=r"options",   # fire only if .options is absent
        )

    The ``sibling_absent`` check is path-aware: it looks for
    ``<parent_path>.<sibling_absent>`` in the full extracted path list, not
    just in nearby lines.  This avoids false positives when another sibling
    block happens to contain the absent key.
    """

    path: str  # Regex matched against the dot-path string
    value: str  # Regex matched against the scalar value
    sibling_absent: str = ""  # Key name (regex) that must be absent from same parent path
    exclude: list[str] = field(default_factory=list)

    def __post_init__(self):
        self._path_re = re.compile(self.path)
        self._value_re = re.compile(self.value)
        self._sibling_re = re.compile(self.sibling_absent) if self.sibling_absent else None
        self._excludes = [re.compile(e) for e in self.exclude]

    # CONTRACT: returns (line_num, snippet) where line_num is the
    # ``yaml_path.extract_paths`` lineno for the matching key, and
    # snippet is ``lines[line_num-1].strip()`` (or the value itself
    # when the source line is blank).
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        from .yaml_path import extract_paths

        all_paths = extract_paths(content)
        # Build a set of all emitted paths for fast sibling lookup
        path_set = {p for p, _, _ in all_paths}

        results = []
        for path, value, lineno in all_paths:
            # Empty-value entries are block headers — skip for value matching
            # but they ARE in path_set for sibling-absence checks above.
            if not value:
                continue
            if not _safe_search(self._path_re, path):
                continue
            if not _safe_search(self._value_re, value):
                continue

            source_line = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
            if any(_safe_search(ex, source_line) for ex in self._excludes):
                continue

            # sibling_absent: fire only when the sibling key does NOT exist
            # at the same parent path level.
            if self._sibling_re:
                # Parent path = everything before the last dot-component
                parent = path.rsplit(".", 1)[0] if "." in path else ""
                sibling_exists = any(
                    p.startswith(parent + ".")
                    and _safe_search(self._sibling_re, p[len(parent) + 1 :].split(".")[0])
                    for p in path_set
                    if p != path and p.startswith(parent + ".")
                )
                if sibling_exists:
                    continue

            results.append((lineno, source_line.strip() or value))

        return results


# Pattern contract — any object exposing ``check(content, lines)``
# returning ``list[tuple[int, str]]``. Structural typing (Protocol) so
# TaintPattern instances from the per-platform taint modules qualify
# without circular imports.
class IncompletePatternMatches(list[tuple[int, str]]):
    """Matches found before a bounded pattern check stopped early.

    The instance remains list-compatible so callers keep all accumulated
    evidence. Its immutable reason distinguishes an incomplete miss from a
    complete empty result without relying on mutable singleton state.
    """

    __slots__ = ("_reason",)

    def __init__(self, matches: list[tuple[int, str]], *, reason: str) -> None:
        if not isinstance(reason, str):
            raise TypeError("reason must be a string")
        super().__init__(matches)
        self._reason = reason

    @property
    def reason(self) -> str:
        return self._reason

    def __setattr__(self, name: str, value: object) -> None:
        if name == "_reason" and hasattr(self, "_reason"):
            raise AttributeError("incomplete match reason is immutable")
        super().__setattr__(name, value)


@runtime_checkable
class PatternProtocol(Protocol):
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]: ...


# Union kept for explicit concrete references; Rule.pattern accepts
# any PatternProtocol implementor (including TaintPattern).
PatternType = (
    RegexPattern | AbsencePattern | ContextPattern | SequencePattern | BlockPattern | PathPattern
)


# =============================================================================
# CompromisedActionPattern — match `uses: <pkg>@<ref>` against the
# bundled compromised-actions advisory list.
# =============================================================================


_USES_REF_RE = re.compile(r"uses:\s*([^@\s]+)@(\S+)")
_USES_COMMENT_RE = re.compile(r"^\s*#")


@dataclass
class CompromisedActionPattern:
    """Fire when a workflow uses a specific known-compromised action@ref.

    Walks each line for ``uses: <pkg>@<ref>`` and checks the (pkg, ref)
    pair against ``advisories.load_bundled_advisories()``.  When the ref
    falls in an advisory's affected version range, the line is reported
    with the GHSA ID and CVE in the match text so the finding's ``Code:``
    field surfaces the advisory link directly.

    Refs that are not parseable as semver (branch names, full / short
    SHAs) do not fire — see ``advisories._parse_ref`` for the rejection
    rules.  ``SEC3-GH-001`` already warns about branch / tag pinning;
    this rule is specifically about exact known-bad refs.
    """

    exclude: list[str] = field(default_factory=list)

    def __post_init__(self):
        self._excludes = [re.compile(e) for e in self.exclude]

    # CONTRACT: returns (line_num, snippet) where snippet is the
    # ``.strip()``'d ``uses: <pkg>@<ref>`` line annotated with the
    # matching GHSA / CVE list — the line whose pinned reference fell
    # in an advisory's affected range.
    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        from .advisories import find_advisories_for

        results: list[tuple[int, str]] = []
        for i, line in enumerate(lines):
            if _USES_COMMENT_RE.match(line):
                continue
            if any(_safe_search(ex, line) for ex in self._excludes):
                continue
            m = _USES_REF_RE.search(line)
            if not m:
                continue
            pkg, ref = m.group(1), m.group(2).split("#", 1)[0].strip()
            advisories = find_advisories_for(pkg, ref)
            if not advisories:
                continue
            ghsa_list = ", ".join(f"{a.ghsa} ({a.cve})" if a.cve else a.ghsa for a in advisories)
            results.append((i + 1, f"{line.strip()}  [{ghsa_list}]"))
        return results


# =============================================================================
# Rule Definition
# =============================================================================


@dataclass
class Rule:
    """A single security audit rule."""

    id: str
    title: str
    severity: Severity
    platform: Platform
    owasp_cicd: str
    description: str
    pattern: PatternProtocol
    remediation: str
    reference: str
    test_positive: list[str] = field(default_factory=list)
    test_negative: list[str] = field(default_factory=list)
    # STRIDE threat-modelling metadata
    stride: list[str] = field(default_factory=list)
    """Primary STRIDE categories, primary first.
    S=Spoofing, T=Tampering, R=Repudiation, I=Information Disclosure,
    D=Denial of Service, E=Elevation of Privilege."""
    threat_narrative: str = ""
    """1-2 sentence attack story: what the attacker does and what the impact is."""
    incidents: list[str] = field(default_factory=list)
    """Real-world incidents or CVEs where this pattern was exploited."""
    # ------------------------------------------------------------------
    # Reporting v2 metadata
    # ------------------------------------------------------------------
    finding_family: str = ""
    """Optional root-cause cluster ID. When left blank, taintly.families
    falls back to an OWASP-derived default so the reporter can still group
    related findings. Set this explicitly on rules whose default grouping
    would be misleading (e.g., a logging rule whose real root cause is
    credential hygiene).

    REPORTING ONLY. This field drives :func:`taintly.families.cluster_findings`
    and the maintainer-downgrade table — never composer routing.  Renaming a
    family here is a presentation change and must not change which rules the
    composer pass runs; that lives on ``composition_tags`` (below)."""
    composition_tags: frozenset[str] = frozenset()
    """Composer-routing tags, decoupled from the reporting ``finding_family``.

    The engine's cross-file composer pass (``_run_corpus_rules`` with
    ``composer_only=True``) selects rules by membership in this set, not by
    their reporting family.  Composer rules tag themselves with
    ``"chain-composition"`` so a reporting-family rename can never silently
    re-route (or de-route) the composer.  Empty for every non-composer rule
    (the overwhelming majority)."""
    confidence: str = ""
    """Rule precision hint: explicit "high", "medium", or "low". Empty means
    use the family/grandfather default: new, unmapped rules resolve to MEDIUM.
    Existing rules declare their accepted confidence explicitly. Rules with a
    known false-positive profile — shallow taint analysis, secret-string
    heuristics, trigger-level rules that require design review — should set a
    lower confidence to communicate that uncertainty. The separate
    ``review_needed`` field marks findings that require analyst review."""
    review_needed: bool = False
    """When True, the reporter treats this rule as an analyst-review item
    rather than a confirmed risk. Useful for patterns that can be safe or
    dangerous depending on design intent (pull_request_target without
    obvious dangerous operations, workflow_dispatch with constrained
    inputs, etc.)."""
    anchor_aware: bool = False
    """When True, the engine cross-checks per-line matches against an
    anchor-merge expanded copy of the source.  If an anchor expansion
    suppresses the match (because the anchor body satisfies the rule's
    requires-absent constraint), the original match is dropped as an
    anchor-mediated false positive.  Opt-in per rule because the
    expanded scan adds cost and only matters for rules whose evidence
    can legitimately live behind a YAML anchor (e.g. SEC4-GH-005's
    ``persist-credentials: false`` lookahead)."""
    supersedes: list[str] = field(default_factory=list)
    """Rule IDs whose findings should be suppressed when *this* rule
    also fires on the same ``(file, line)``.  Used to collapse the
    common case where a specific high-severity rule and a generic
    catch-all both detect the same underlying bug — reporting both is
    noise.  Only declare a relationship when every shape the
    superseded rule detects on a given line is also detected by this
    rule (strict specificity superset).  The engine's
    ``_dedupe_supersedes`` post-processor reads this field; no
    runtime cost when the list is empty."""

    def __post_init__(self):
        # Propagate platform onto the pattern so platform-specific
        # gating (the Groovy comment-strip in
        # :meth:`ContextPattern._check_file_scoped`) doesn't apply to
        # GitHub / GitLab rules.  Patterns that don't carry a
        # ``_platform`` slot ignore this silently.
        if hasattr(self.pattern, "_platform"):
            self.pattern._platform = self.platform


# =============================================================================
# Finding & Report
# =============================================================================


@dataclass(frozen=True)
class CheckoutBuildWitness:
    """Same-content configured PR checkout/build/persisted-token path.

    This is static configuration evidence, not observed execution or effective
    provider authority. Only the bounded authority profile constructs it.
    Source identity and structural owners must be checked again at composition.
    """

    source_sha256: str
    file: str
    job: str
    checkout_step: int
    build_step: int
    checkout_line: int
    repository_line: int
    ref_line: int
    build_line: int
    command: str
    permission_line: int
    write_scopes: tuple[tuple[str, int], ...]
    persistence_line: int
    execution_kind: str = "build"
    script_path: str | None = None
    interpreter: str | None = None


@dataclass(frozen=True)
class EvidenceStep:
    """One source-bound point in an ordered, configured evidence path."""

    label: str
    file: str
    line: int
    relation_to_next: str = ""


@dataclass(frozen=True)
class EvidenceTrace:
    """Scan-local path for explanation, never a new security conclusion."""

    basis: str
    context: str
    steps: tuple[EvidenceStep, ...]
    unknowns: tuple[str, ...]
    runtime_status: str


@dataclass
class Finding:
    """A single finding from scanning a file or platform setting."""

    rule_id: str
    severity: Severity
    title: str
    description: str
    file: str
    line: int = 0
    snippet: str = ""
    remediation: str = ""
    reference: str = ""
    owasp_cicd: str = ""
    stride: list[str] = field(default_factory=list)
    threat_narrative: str = ""
    incidents: list[str] = field(default_factory=list)
    # Provenance of this finding.  "file" is the default for YAML-pattern
    # scans; platform posture checks set "platform"; taint / cross-workflow
    # analysis will set "taint" / "cross-workflow" in later v2 phases.
    origin: str = "file"
    # ------------------------------------------------------------------
    # Reporting v2 metadata (see taintly/families.py for the model)
    # ------------------------------------------------------------------
    finding_family: str = ""
    """Root-cause cluster ID (e.g. "supply_chain_immutability"). Populated
    by the engine from the originating rule or via families.classify() so
    the reporter can present one cluster in place of N correlated findings.
    REPORTING ONLY — composer-output identification reads ``composition_tags``.
    """
    composition_tags: frozenset[str] = frozenset()
    """Composer-routing tags copied from the originating rule's
    ``Rule.composition_tags``.  The engine's post-composition steps (e.g.
    guard-calibration propagation onto composites) identify composer output
    by membership here rather than by the reporting ``finding_family`` string,
    so a family rename can't silently change post-processing behaviour."""
    confidence: str = "high"
    """Rule precision hint: "high", "medium", or "low". Drives display
    ordering and scoring weight."""
    exploitability: str = "medium"
    """Context-derived exploitability tier: "high", "medium", or "low".
    Set by the engine using taintly.workflow_context.analyze() + the
    rule's finding family.  Distinct from ``severity``: severity is the
    baseline policy violation level (doesn't change across workflows);
    exploitability reflects whether the workflow this rule fires in
    actually offers attackers meaningful leverage."""
    review_needed: bool = False
    """True if this pattern deserves human review before strong conclusion
    (separates review-needed items from confirmed risks in the reporter)."""
    discovery_confidence: str = "high"
    """How confidently the FILE was identified as CI: "high" when admitted by
    an authoritative signal (canonical location, Jenkinsfile name, GitLab
    entry / ``*.gitlab-ci.yml`` filename, or an explicit ``include:``
    reference); "low" when admitted only by a weak path heuristic that the
    content gate let through (a ``.gitlab/**`` glob pickup, or a loose
    ``.groovy`` in a jenkins-named dir). Low-confidence findings are capped at
    review-needed — a file we only weakly believe is CI shouldn't drive a
    confident score."""
    context_notes: list[str] = field(default_factory=list)
    """Deployment-context interpretation notes. These do not change severity."""
    context_tags: list[str] = field(default_factory=list)
    """Stable tags explaining which deployment-context facts contributed notes."""
    triage_needed: bool = False
    """True when deployment context should be reviewed alongside this finding."""
    suppression_reason: str = ""
    """Reason a related finding was suppressed or neutralized, when reported."""
    calibration_reason: str = ""
    """Reason severity or exploitability presentation was calibrated."""
    _input_script_sink: tuple[str, int] | None = field(default=None, repr=False, compare=False)
    """Internal same-scan structural witness: github-script owning job and step.

    None means unknown. Populated only from the scanned content's actual
    with.script leaf; never reconstructed from display snippets or file reads.
    This bookkeeping is not serialized as finding metadata.
    """

    _checkout_build: CheckoutBuildWitness | None = field(default=None, repr=False, compare=False)
    """Internal static path from this scan; never reconstructed from prose/tags."""
    _shell_use: ShellUseEvidence | None = field(default=None, repr=False, compare=False)
    """Internal source-bound shell-role witness, excluded from serialized reports."""
    _evidence_trace: EvidenceTrace | None = field(default=None, repr=False, compare=False)
    """Rule-produced ordered evidence for text only; absent from JSON/SARIF conclusions."""
    _path_threat_narrative: bool = field(default=False, repr=False, compare=False)
    """When true, the threat narrative describes only this evidence path."""

    _source_acquisition_issue: bool = field(default=False, repr=False, compare=False)
    """Internal origin marker for reports of unavailable source."""

    _pattern_analysis_incomplete: bool = field(default=False, repr=False, compare=False)
    """The pattern provided a coverage reason for the retained partial results."""
    _pattern_analysis_rule_id: str = field(default="", repr=False, compare=False)
    """Internal owner of a pattern-analysis diagnostic."""

    def report_snippet(self) -> str:
        """Return the source preview intended for logs and reports."""
        from .evidence_redaction import redact_snippet

        return redact_snippet(self.snippet, self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        snippet = self.report_snippet()
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file": self.file,
            "line": self.line,
            "snippet": snippet,
            # ``match_text`` is the comment-stripped, length-bounded
            # form of ``snippet`` intended for downstream tooling that
            # passes finding data into LLM contexts (the AI-triage
            # workflow at ``docs/AI_TRIAGE.md``).  Stripping inline
            # YAML comments before serialization keeps workflow
            # comments from carrying through into untrusted LLM
            # context — comments are author-controlled bytes and an
            # LLM has no way to distinguish prose from instructions
            # otherwise. Both previews omit recognized credential values.
            "match_text": _compute_match_text(snippet),
            "remediation": self.remediation,
            "reference": self.reference,
            "owasp_cicd": self.owasp_cicd,
            "stride": self.stride,
            "threat_narrative": self.threat_narrative,
            "incidents": self.incidents,
            "origin": self.origin,
            "finding_family": self.finding_family,
            "composition_tags": sorted(self.composition_tags),
            "confidence": self.confidence,
            "exploitability": self.exploitability,
            "review_needed": self.review_needed,
            "context_notes": self.context_notes,
            "context_tags": self.context_tags,
            "triage_needed": self.triage_needed,
            "suppression_reason": self.suppression_reason,
            "calibration_reason": self.calibration_reason,
        }


@dataclass
class AuditReport:
    """Collection of findings from scanning a repo."""

    repo_path: str
    platform: str = ""
    files_scanned: int = 0
    rules_loaded: int = 0
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict[str, Any])
    # Legacy candidate telemetry for ContextPattern rules only. An anchor
    # is not proof that a security question was completely analyzed.
    families_with_surface: set[str] = field(default_factory=set)
    # Legacy subset of families with a ContextPattern rule. It cannot
    # establish whole-family applicability or a negative verdict.
    families_with_ctx_coverage: set[str] = field(default_factory=set)
    # Rule IDs excluded from the scan via ``.taintly.yml``'s
    # ``exclude-rules:`` list.  Surfaced in the summary so reviewers
    # can see which rules the local config disabled.  CLI-only
    # exclusions (``--exclude-rule``) are not included here — those
    # are operator choices, not artifacts of the repository's
    # checked-in config.
    excluded_rules_from_config: list[str] = field(default_factory=list)
    # Source of the static-guard ``WorkflowContext`` for this scan,
    # surfaced in the summary so reviewers can see whether
    # repo-mismatch suppression evaluated against an auto-detected
    # remote, an explicit ``--github-repo`` flag, or stayed
    # unconfigured.  Possible values: ``"explicit"`` (CLI flag),
    # ``"auto"`` (git remote detection succeeded), ``"unset"`` (no
    # source — repo-mismatch suppression disabled).  GitHub-only.
    repo_identity_source: str = "unset"
    # Repository identity actually resolved (``OWNER/REPO``) when
    # ``repo_identity_source`` is ``explicit`` or ``auto``.
    repo_identity_value: str = ""
    # GitLab CI predefined-variables that were auto-detected from
    # the environment (when taintly itself runs inside a GitLab CI
    # job).  Surfaced so reviewers can see which context drove
    # ``is_pipeline_whole_dead`` and the rule-chain evaluator.
    gitlab_ctx_detected: dict[str, str] = field(default_factory=dict)

    def add(self, finding: Finding):
        self.findings.append(finding)

    def summarize(self) -> dict[str, Any]:
        self.summary = {
            "total": len(self.findings),
            "CRITICAL": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "HIGH": sum(1 for f in self.findings if f.severity == Severity.HIGH),
            "MEDIUM": sum(1 for f in self.findings if f.severity == Severity.MEDIUM),
            "LOW": sum(1 for f in self.findings if f.severity == Severity.LOW),
            "INFO": sum(1 for f in self.findings if f.severity == Severity.INFO),
        }
        return self.summary

    def filter_severity(self, min_severity: Severity) -> None:
        # ENGINE-ERR findings represent silent coverage loss (file
        # unreadable, ReDoS cap hit, rule crashed) and must survive
        # every --min-severity filter — otherwise a CI gate set to
        # ``--min-severity HIGH`` would suppress the very signal that
        # tells the user the scan didn't actually run.
        self.findings = [
            f for f in self.findings if f.severity >= min_severity or f.rule_id == "ENGINE-ERR"
        ]
        self.summarize()

    def engine_errors(self) -> list[Finding]:
        """Return only the ENGINE-ERR findings.

        ENGINE-ERR is not a security finding; it's the scanner telling
        you it couldn't fully analyse a file.  Reporters surface this
        slice in dedicated channels (stderr, JSON ``errors`` array,
        SARIF ``invocations[*].toolExecutionNotifications``) so the
        signal reaches the user even when the regular findings stream
        is filtered or piped into a downstream tool that only knows
        about findings.
        """
        return [f for f in self.findings if f.rule_id == "ENGINE-ERR"]

    def semantic_coverage_status(self) -> str:
        """Report only what scan diagnostics establish about coverage.

        No ENGINE-ERR proves only that no engine error was reported. It does
        not prove every rule reached every relevant semantic path.
        """
        return "incomplete" if self.engine_errors() else "not_established"
