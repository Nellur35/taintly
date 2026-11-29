"""Path-tracking walker for the structural CI YAML reader.

Consumes the tokenizer's output, maintains a key/index stack, and
emits a stream of high-level events.  Public event types:

  * ``LEAF_SCALAR`` — a scalar value at a fully-resolved path.
  * ``CUTOFF`` — the tokenizer hit an unsupported construct in
    ``recover=True`` mode; events for what was parsed before this
    point are valid, no further events follow.
  * ``ERROR`` — a recoverable parse-time problem the walker chose
    to surface but continue past (e.g., dangling alias).

ENTER_MAPPING / LEAVE_MAPPING / ENTER_SEQUENCE / LEAVE_SEQUENCE are
internal walker state and intentionally NOT exposed.

Cutoff-recovery contract (load-bearing for the
``coverage warning`` exit-11 path):

  When ``recover=True`` and the tokenizer raises
  ``TokenizerError``, the walker yields events for every leaf it
  resolved BEFORE the cutoff line, then yields a single CUTOFF
  event whose ``line`` is the cutoff point's line number, then
  stops.  Consumers (rules) interpret CUTOFF as "structural
  coverage degraded for this file; my finding is
  could-not-evaluate, not no-finding-here".

Anchor merge-key behaviour: when a ``<<: *anchor`` reference
expands to a mapping, every merged leaf is emitted at the alias
line (not the anchor-definition line).
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import Enum

from .tokenizer import Token, TokenizerError, TokenKind, tokenize

MAX_ANCHOR_WORK = 100_000
# Bound recursive flow containers well below Python's recursion limit.
_MAX_FLOW_DEPTH = 128


class EventKind(Enum):
    LEAF_SCALAR = "leaf_scalar"
    # A mapping key was seen, emitted at the key's own path with
    # ``value`` = the key name and ``value_kind = "key"``.  OPT-IN ONLY:
    # emitted only when the walk is started with ``include_keys=True``
    # (default False keeps the event stream byte-identical for every
    # existing consumer).  This surfaces keys whose value is empty/null
    # or a nested map — e.g. ``on:\n  pull_request_target:`` or
    # ``on: { pull_request_target: {} }`` — which produce no LEAF_SCALAR
    # and were therefore invisible to leaf-only consumers.
    MAP_KEY = "map_key"
    CUTOFF = "cutoff"
    ERROR = "error"


@dataclass(frozen=True)
class Event:
    kind: EventKind
    path: tuple[object, ...]
    line: int
    column: int
    value: str | None = None
    value_kind: str | None = None
    message: str | None = None
    # For block-scalar leaves only: a per-body-line breakdown so
    # consumers can land findings at the specific line containing
    # a match rather than at the block-scalar header.  Tuple of
    # ``(source_line_number, body_text)`` pairs.  ``None`` for
    # non-block-scalar events; defaulted so existing call sites
    # (scalar emitter, flow handler, merge-key replay, error path)
    # continue to construct events without modification.
    block_lines: tuple[tuple[int, str], ...] | None = None
    # Opt-in provenance for YAML merge replay. Each pair identifies the
    # destination mapping and its immediate child key that introduced this
    # inherited leaf. The default stream remains unchanged for other readers.
    merge_origins: tuple[tuple[tuple[object, ...], object], ...] = ()
    # With provenance enabled, the original declaration of a replayed leaf.
    # The event line above remains the consumer's alias line.
    alias_origin_line: int | None = None


# ---------------------------------------------------------------------------
# Path glob matcher
# ---------------------------------------------------------------------------


_GLOB_INDEX_RE = re.compile(r"\[\*\]")


def _fold_block_scalar_lines(lines: list[str]) -> str:
    """Apply YAML folded-style line-break rules to indentation-stripped lines."""

    if not lines:
        return ""

    def more_indented(value: str) -> bool:
        return bool(value) and value[0].isspace()

    result = lines[0]
    index = 0
    while index < len(lines) - 1:
        current = lines[index]
        following = lines[index + 1]
        if current and following:
            separator = "\n" if more_indented(current) or more_indented(following) else " "
            result += separator + following
            index += 1
            continue

        if current and not following:
            end = index + 1
            while end < len(lines) and not lines[end]:
                end += 1
            blank_count = end - index - 1
            if end == len(lines):
                result += "\n" * blank_count
            else:
                preserve = more_indented(current) or more_indented(lines[end])
                result += "\n" * (blank_count + int(preserve)) + lines[end]
            index = end
            continue

        # A leading run of empty lines folds to the same number of newlines.
        end = index
        while end < len(lines) and not lines[end]:
            end += 1
        blank_count = end - index
        if end < len(lines):
            result += "\n" * blank_count + lines[end]
        else:
            result += "\n" * blank_count
        index = end

    return result


def _glob_to_segments(glob: str) -> list[str]:
    normalised = _GLOB_INDEX_RE.sub(".[*]", glob)
    return [s for s in normalised.split(".") if s]


def _path_match_recursive(path: tuple[object, ...], pi: int, segs: list[str], si: int) -> bool:
    while si < len(segs) and pi < len(path):
        seg = segs[si]
        if seg == "**":
            if si + 1 == len(segs):
                return True
            for j in range(pi, len(path) + 1):
                if _path_match_recursive(path, j, segs, si + 1):
                    return True
            return False
        comp = path[pi]
        if seg == "*":
            if not isinstance(comp, str):
                return False
        elif seg == "[*]":
            if not isinstance(comp, int):
                return False
        else:
            if not (isinstance(comp, str) and fnmatch.fnmatchcase(comp, seg)):
                return False
        pi += 1
        si += 1
    while si < len(segs) and segs[si] == "**":
        si += 1
    return pi == len(path) and si == len(segs)


def _path_matches(path: tuple[object, ...], segments: list[str]) -> bool:
    return _path_match_recursive(path, 0, segments, 0)


# ---------------------------------------------------------------------------
# Walker
# ---------------------------------------------------------------------------


@dataclass
class _Frame:
    """One level of the active path stack.

    ``key``: for mapping levels, the key whose value the frame
    represents.  ``None`` for the implicit root and for sequence
    levels.
    ``indent``: the indent level whose KEY tokens belong to THIS
    frame (so a deeper-indent KEY pushes a child frame).
    ``container``: ``"mapping"`` or ``"sequence"``.
    ``next_index``: for sequence frames, the next free index.
    """

    key: object
    indent: int
    container: str
    next_index: int = 0


@dataclass
class _Anchor:
    """Captured leaves under an anchor.

    Each entry retains its relative path, scalar, merge provenance and source line.
    When a ``<<: *anchor`` merge-key fires, leaves are replayed at
    the alias's line under the alias's current path.
    """

    leaves: list[
        tuple[
            tuple[object, ...],
            str,
            str,
            tuple[tuple[tuple[object, ...], object], ...],
            int,
        ]
    ] = field(default_factory=list)
    root_indent: int = -1
    root_kind: str | None = None


@dataclass(frozen=True)
class _Capture:
    """One active anchor capture; nested anchors keep their parent active."""

    name: str
    root_indent: int
    root_path_len: int


def walk(
    content: str,
    *,
    query: str | None = None,
    recover: bool = True,
    include_keys: bool = False,
    include_merge_origins: bool = False,
) -> Iterator[Event]:
    glob_segments = _glob_to_segments(query) if query else None
    walker = _Walker(
        content,
        recover=recover,
        include_keys=include_keys,
        include_merge_origins=include_merge_origins,
    )
    for ev in walker.run():
        # LEAF_SCALAR and (opt-in) MAP_KEY are path-addressable and so are
        # glob-filtered; CUTOFF/ERROR always pass through.  When
        # include_keys is False no MAP_KEY is ever emitted, so this branch
        # is behaviourally identical to the prior leaf-only filter.
        if ev.kind not in (EventKind.LEAF_SCALAR, EventKind.MAP_KEY) or glob_segments is None:
            yield ev
            continue
        if _path_matches(ev.path, glob_segments):
            yield ev


class _Walker:
    """Walker with explicit indent-driven frame management.

    State machine:
      * On KEY at indent > top.indent: push a mapping frame keyed
        by the open key (if any), then save this KEY as the open
        one for indent.
      * On KEY at indent == top.indent: replace the frame's key
        (siblings of the previous key at this level).
      * On scalar value: emit a leaf for the open key, clear it.
      * On SEQUENCE_DASH: convert / open a sequence frame at this
        indent; reserve the next index; the next KEY at deeper
        indent nests under it.
      * On SCALAR_BLOCK_HEADER: open a buffer; subsequent
        SCALAR_BLOCK_LINE tokens accumulate; flush at next
        non-block token or EOF.
    """

    def __init__(
        self,
        content: str,
        *,
        recover: bool,
        include_keys: bool = False,
        include_merge_origins: bool = False,
    ) -> None:
        self._content = content
        normalized_source = content.replace("\r\n", "\n").replace("\r", "\n")
        self._source_lines = normalized_source.split("\n")
        self._recover = recover
        self._include_keys = include_keys
        self._include_merge_origins = include_merge_origins
        self._stack: list[_Frame] = [_Frame(key=None, indent=-1, container="mapping")]
        self._open_key: Token | None = None
        # Block-scalar state.  Each buffer entry is
        # ``(source_line_number, body_text)`` so the flushed
        # Event can carry a per-line breakdown via
        # ``Event.block_lines`` — consumers (e.g.,
        # StructuralPattern's per-line emission for SEC4-GH-004)
        # can land findings at the specific source line a match
        # comes from rather than at the block-scalar header.
        self._block_buffer: list[tuple[int, str]] | None = None
        self._block_header: Token | None = None
        self._block_anchor_line = 0
        self._block_path: tuple[object, ...] = ()
        # Anchor capture.
        self._anchors: dict[str, _Anchor] = {}
        self._captures: list[_Capture] = []
        self._anchor_work = 0
        # Set immediately after a SEQUENCE_DASH: the next KEY (on
        # the same line as the dash) attaches to the element frame
        # regardless of its line-indent.  Cleared by the next
        # non-KEY non-COMMENT token.
        self._post_dash_attach: bool = False
        # ``_consume_flow`` writes the index AFTER the matching
        # close brace here so the outer caller (``run`` and the
        # recursive wrapper for nested flow) resume from the
        # right token.
        self._flow_end_idx: int = 0

    # ------------------------------------------------------------------

    def run(self) -> Iterator[Event]:
        try:
            yield from self._walk()
        except TokenizerError as e:
            if not self._recover:
                raise
            yield Event(EventKind.CUTOFF, (), e.line, 1, message=str(e))

    def _walk(self) -> Iterator[Event]:
        try:
            tokens = list(tokenize(self._content))
        except TokenizerError as e:
            if not self._recover:
                raise
            yield Event(EventKind.CUTOFF, (), e.line, 1, message=str(e))
            return

        # Group tokens by line so per-line semantics (e.g.
        # block-scalar header at end of line) are easy to detect.
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok.kind == TokenKind.EOF:
                if self._block_buffer is not None:
                    yield self._flush_block()
                break
            if tok.kind == TokenKind.COMMENT:
                i += 1
                continue
            if tok.kind == TokenKind.INDENT:
                # Block-scalar buffer ends when indent dips below
                # its anchor.
                if self._block_buffer is not None:
                    yield self._flush_block()
                # Look ahead at the next significant token kind so
                # _adjust_to_indent knows whether a same-indent
                # sequence frame should be popped (next is non-DASH
                # → the sequence is done) or kept (next is DASH →
                # sequence continues with another element).
                next_kind: TokenKind | None = None
                for la in tokens[i + 1 :]:
                    if la.kind in (TokenKind.INDENT, TokenKind.COMMENT):
                        continue
                    next_kind = la.kind
                    break
                self._adjust_to_indent(tok.indent, next_kind=next_kind)
                i += 1
                continue

            if tok.kind == TokenKind.SEQUENCE_DASH:
                self._enter_sequence(tok.indent)
                i += 1
                continue

            if tok.kind == TokenKind.KEY:
                yield from self._handle_key(tok)
                i += 1
                continue

            if tok.kind in (TokenKind.SCALAR_PLAIN, TokenKind.SCALAR_QUOTED):
                kind = "plain" if tok.kind == TokenKind.SCALAR_PLAIN else "quoted"
                ev = self._emit_value(tok, tok.value, kind)
                if ev is not None:
                    yield ev
                i += 1
                continue

            if tok.kind == TokenKind.SCALAR_BLOCK_HEADER:
                # Open a buffer; the path is the open-key's path.
                self._open_block_buffer(tok)
                i += 1
                continue

            if tok.kind == TokenKind.SCALAR_BLOCK_LINE:
                if self._block_buffer is not None:
                    self._block_buffer.append((tok.line, tok.value))
                i += 1
                continue

            if tok.kind == TokenKind.ANCHOR:
                # Begin capture rooted at the current open-key's
                # path (or the current frame if no open key).
                name = tok.value.lstrip("&")
                self._anchors[name] = _Anchor(root_indent=tok.indent)
                root_path_len = len(self._current_path())
                if self._open_key is not None:
                    root_path_len += 1
                self._captures.append(_Capture(name, tok.indent, root_path_len))
                i += 1
                continue

            if tok.kind == TokenKind.MERGE_KEY:
                # ``<<:`` followed by an alias.
                j = i + 1
                while j < len(tokens) and tokens[j].kind in (
                    TokenKind.INDENT,
                    TokenKind.COMMENT,
                ):
                    j += 1
                if j < len(tokens) and tokens[j].kind == TokenKind.ALIAS:
                    name = tokens[j].value.lstrip("*")
                    if self._open_key is not None and tok.indent > self._open_key.indent:
                        self._stack.append(
                            _Frame(key=self._open_key.value, indent=tok.indent, container="mapping")
                        )
                        self._open_key = None
                    if self._include_merge_origins:
                        yield Event(
                            EventKind.MAP_KEY,
                            self._current_path() + ("<<",),
                            tok.line,
                            tok.column,
                            value="<<",
                            value_kind="merge_key",
                        )
                    yield from self._replay_alias(name, self._current_path(), tok, merge=True)
                    i = j + 1
                    continue
                yield Event(
                    EventKind.ERROR,
                    self._current_path(),
                    tok.line,
                    tok.column,
                    message="merge key not followed by an alias",
                )
                i += 1
                continue

            if tok.kind == TokenKind.ALIAS:
                base = self._current_path()
                if self._open_key is not None:
                    base += (self._open_key.value,)
                    self._open_key = None
                yield from self._replay_alias(tok.value.lstrip("*"), base, tok)
                i += 1
                continue

            if tok.kind in (
                TokenKind.FLOW_OPEN_SEQ,
                TokenKind.FLOW_OPEN_MAP,
            ):
                # Flow handling: consume the bracketed run and emit
                # indexed/keyed leaves.  ``_consume_flow``
                # advances ``self._flow_end_idx`` to the token
                # AFTER the matching close brace (handling any
                # nested flow containers via recursion), so the
                # outer loop just reads that index.
                # A malformed collection can misclassify later keys as its
                # children. Publish its events only after the flow closes.
                yield from tuple(self._consume_flow(tokens, i))
                i = self._flow_end_idx
                continue

            i += 1

    # ------------------------------------------------------------------
    # Stack management
    # ------------------------------------------------------------------

    def _current_path(self) -> tuple[object, ...]:
        out: list[object] = []
        for f in self._stack[1:]:
            if f.key is not None:
                out.append(f.key)
        return tuple(out)

    def _adjust_to_indent(self, indent: int, *, next_kind: TokenKind | None = None) -> None:
        # Pop frames whose indent is STRICTLY DEEPER than the new
        # one.  A frame at indent N holds keys at indent N (its
        # children); a sibling KEY at the same indent stays inside
        # the same frame.  An open key without a value at the
        # dropping level becomes an implicit-null leaf; for Phase
        # 1 we simply drop it.
        #
        # Same-indent SEQUENCE frames are the one exception: a non-
        # DASH token at the same indent as an open sequence means
        # the sequence's last element has ended and the new token is
        # a sibling of the sequence's *parent* (not an element of the
        # sequence).  Pop the element-mapping frame (one level up) and
        # the sequence frame itself.  Without this pop, ``needs:``
        # (list value) silently swallows subsequent sibling keys like
        # ``runs-on:``, ``permissions:``, ``steps:`` — corpus oracle
        # quantified this at ~270 events across 16 files.
        while len(self._stack) > 1:
            top = self._stack[-1]
            if top.indent > indent:
                self._stack.pop()
                continue
            if (
                top.indent == indent
                and top.container == "sequence"
                and next_kind is not None
                and next_kind != TokenKind.SEQUENCE_DASH
            ):
                self._stack.pop()
                continue
            # Element mapping frame above a same-indent sequence
            # whose siblings we're about to address.  The element
            # frame's indent is dash+1 (one more than the sequence's),
            # so it's already caught by the ``top.indent > indent``
            # branch above; this comment exists for the reader who
            # asks "what about the element mapping?".
            break
        # Stop capturing under an anchor when we've returned to an
        # indent at or shallower than the anchor's defining line.
        # The anchor's body lives at deeper indents; once we reach
        # the anchor's level (or an ancestor), the body is over.
        while self._captures and indent <= self._captures[-1].root_indent:
            self._captures.pop()

    def _handle_key(self, tok: Token) -> Iterator[Event]:
        # Same-line-as-dash case: the dash just pushed an element
        # frame, and this KEY belongs INSIDE that element regardless
        # of its line-indent (which equals the dash's indent).
        if self._post_dash_attach:
            self._post_dash_attach = False
            self._open_key = tok
        else:
            # If there's an open key whose value side hasn't been seen,
            # the previous key's value is a mapping at deeper indent.
            if self._open_key is not None and tok.indent > self._open_key.indent:
                self._stack.append(
                    _Frame(
                        key=self._open_key.value,
                        indent=tok.indent,
                        container="mapping",
                    )
                )
                self._open_key = None
            else:
                # Same-indent KEY — pop frames deeper than this and
                # update the current frame's key for the new sibling.
                self._adjust_to_indent(tok.indent)
                self._open_key = None
            self._open_key = tok

        # Opt-in key visibility (default off → byte-identical event stream).
        # Emitted at the key's own resolved path so empty/null/nested-map
        # keys — which produce no LEAF_SCALAR — are still observable.
        if self._include_keys:
            yield Event(
                EventKind.MAP_KEY,
                self._current_path() + (tok.value,),
                tok.line,
                tok.column,
                value=tok.value,
                value_kind="key",
            )

    def _enter_sequence(self, indent: int) -> None:
        sequence_root_path = self._current_path()
        if self._open_key is not None:
            sequence_root_path += (self._open_key.value,)
        for capture in self._captures:
            if len(sequence_root_path) == capture.root_path_len:
                anchor = self._anchors.get(capture.name)
                if anchor is not None:
                    anchor.root_kind = "sequence"
        # If a previous element's mapping frame is open at deeper
        # indent than the new dash, pop it (the new dash starts a
        # sibling element).  An element frame's indent is dash+1
        # so any indent > dash pops it; sequence frames at indent
        # equal to the dash stay.
        while (
            len(self._stack) > 1
            and self._stack[-1].indent > indent
            and self._stack[-1].container != "sequence"
        ):
            self._stack.pop()

        # Open a sequence frame if we're not already inside one at
        # this indent.
        top = self._stack[-1]
        if not (top.container == "sequence" and top.indent == indent):
            # Standard YAML allows the dash to share indent with the
            # parent key (``steps:\n- foo\n- bar``) as well as sit
            # deeper (``steps:\n  - foo``).  Both shapes mean ``steps:
            # [foo, bar]``; both need the parent key recorded as the
            # sequence frame's ``key`` so events resolve at the
            # ``steps.[*]`` path rather than dropping the ``steps``
            # component.  Surfaced by tests/lab/test_yaml_parser_oracle.py
            # — 139 corpus files (12%) exhibited the dropped-parent-key
            # shape, all of them using the same-indent dash style.
            if self._open_key is not None and indent >= self._open_key.indent:
                self._stack.append(
                    _Frame(
                        key=self._open_key.value,
                        indent=indent,
                        container="sequence",
                    )
                )
                self._open_key = None
            else:
                self._stack.append(_Frame(key=None, indent=indent, container="sequence"))
            top = self._stack[-1]

        # Reserve the next sequence index and push a mapping
        # element frame.  Indent = dash+1 so KEYs at any indent >
        # dash nest under this element; same-line KEYs (with
        # tok.indent == dash) attach via the ``_post_dash_attach``
        # flag.
        idx = top.next_index
        top.next_index += 1
        self._stack.append(_Frame(key=idx, indent=indent + 1, container="mapping"))
        self._post_dash_attach = True

    def _emit_value(self, tok: Token, value: str, value_kind: str) -> Event | None:
        # Sequence-element scalar: when there's no open key and the
        # top frame is a mapping that was just opened at a sequence
        # element index whose body is a single bare scalar (e.g.,
        # ``- foo``), emit at the integer-indexed path.
        if self._open_key is None:
            top = self._stack[-1]
            if isinstance(top.key, int) and top.container == "mapping":
                # The mapping frame was opened speculatively for
                # the sequence element's body; if no key was seen,
                # this bare scalar IS the element's value.  Replace
                # the frame's key with the index path and emit.
                path = self._current_path()
                self._record_anchor_leaf(path, value, value_kind, tok.line)
                return Event(
                    EventKind.LEAF_SCALAR,
                    path,
                    tok.line,
                    tok.column,
                    value=value,
                    value_kind=value_kind,
                )
            return None

        path = self._current_path() + (self._open_key.value,)
        line = self._open_key.line
        self._open_key = None
        self._record_anchor_leaf(path, value, value_kind, line)
        return Event(
            EventKind.LEAF_SCALAR,
            path,
            line,
            tok.column,
            value=value,
            value_kind=value_kind,
        )

    # ------------------------------------------------------------------
    # Block scalars
    # ------------------------------------------------------------------

    def _open_block_buffer(self, tok: Token) -> None:
        if self._open_key is not None:
            self._block_path = self._current_path() + (self._open_key.value,)
            self._block_anchor_line = self._open_key.line
            self._open_key = None
        else:
            self._block_path = self._current_path()
            self._block_anchor_line = tok.line
        self._block_buffer = []
        self._block_header = tok

    def _flush_block(self) -> Event:
        buffer = self._block_buffer or []
        header = self._block_header
        header_text = header.value if header is not None else "|"
        style = header_text[:1]
        indent_indicator = next((int(char) for char in header_text[1:] if char.isdigit()), 0)
        chomp = next((char for char in header_text[1:] if char in "+-"), "")
        nonblank_source_lines = [
            self._source_lines[line_number - 1]
            for line_number, _text in buffer
            if 0 < line_number <= len(self._source_lines)
            and self._source_lines[line_number - 1].strip()
        ]
        scalar_lines: list[str] = []
        if indent_indicator:
            content_indent = (header.indent if header is not None else 0) + indent_indicator
        else:
            content_indent = next(
                (
                    len(raw) - len(raw.lstrip(" "))
                    for line_number, _text in buffer
                    if 0 < line_number <= len(self._source_lines)
                    and self._source_lines[line_number - 1].strip()
                    for raw in (self._source_lines[line_number - 1],)
                ),
                (header.indent + 1 if header is not None else 1),
            )
        if nonblank_source_lines or indent_indicator:
            for line_number, text in buffer:
                if 0 < line_number <= len(self._source_lines):
                    raw = self._source_lines[line_number - 1]
                    indent = len(raw) - len(raw.lstrip(" "))
                    scalar_lines.append(raw[content_indent:] if indent >= content_indent else "")
                else:
                    scalar_lines.append(text)
            final_break = bool(buffer and buffer[-1][0] < len(self._source_lines))
            if style == ">":
                body = _fold_block_scalar_lines(scalar_lines)
            else:
                body = "\n".join(scalar_lines)
            if final_break and buffer:
                body += "\n"
            trailing_breaks = len(body) - len(body.rstrip("\n"))
            if chomp == "-":
                body = body.rstrip("\n")
            elif chomp != "+":
                body = body.rstrip("\n")
                if trailing_breaks:
                    body += "\n"
        else:
            # With implicit indentation, whitespace-only lines are separation,
            # not scalar content. An explicit indicator makes indentation
            # beyond the declared content indent part of the scalar value.
            body = "\n" * sum(
                line_number < len(self._source_lines) for line_number, _text in buffer
            )
            if chomp != "+":
                body = ""
        # Per-line breakdown for consumers that need to land
        # findings at the line a match actually came from.
        block_lines: tuple[tuple[int, str], ...] = tuple(buffer)
        path = self._block_path
        line = self._block_anchor_line
        self._block_buffer = None
        self._block_header = None
        self._block_path = ()
        value_kind = "block_folded" if style == ">" else "block_literal"
        self._record_anchor_leaf(path, body, value_kind, line)
        return Event(
            EventKind.LEAF_SCALAR,
            path,
            line,
            1,
            value=body,
            value_kind=value_kind,
            block_lines=block_lines,
        )

    # ------------------------------------------------------------------
    # Anchors
    # ------------------------------------------------------------------

    def _record_anchor_leaf(
        self,
        path: tuple[object, ...],
        value: str,
        value_kind: str,
        line: int,
        merge_origins: tuple[tuple[tuple[object, ...], object], ...] = (),
        *,
        origin_line: int | None = None,
    ) -> None:
        if not self._captures:
            return
        for capture in self._captures:
            anchor = self._anchors.get(capture.name)
            if anchor is None:
                continue
            # Capture relative to every active anchor's root. Nested anchors
            # do not terminate their parent template's capture.
            if len(path) >= capture.root_path_len:
                rel = path[capture.root_path_len :]
            else:
                rel = path
            self._charge_anchor_work(path, line, len(merge_origins))
            # An empty relative path is a scalar anchor (e.g. ``REF: &ref
            # value``). It must be replayed at the alias's exact destination;
            # dropping it made valid scalar aliases disappear from structural
            # consumers such as checkout-ref provenance.
            anchor.leaves.append((rel, value, value_kind, merge_origins, origin_line or line))

    def _charge_anchor_work(
        self, path: tuple[object, ...], line: int, merge_origin_count: int = 0
    ) -> None:
        metadata_work = merge_origin_count if self._include_merge_origins else 0
        self._anchor_work += 1 + len(path) + metadata_work
        if self._anchor_work > MAX_ANCHOR_WORK:
            raise TokenizerError(line, "anchor alias expansion exceeded the structural work limit")

    def _replay_alias(
        self,
        name: str,
        base: tuple[object, ...],
        tok: Token,
        *,
        merge: bool = False,
    ) -> Iterator[Event]:
        """Replay a captured anchor at a mapping or sequence alias site."""
        anchor = self._anchors.get(name)
        if anchor is None:
            prefix = "unresolved merge alias" if merge else "unresolved alias"
            yield Event(
                EventKind.ERROR,
                base,
                tok.line,
                tok.column,
                message=f"{prefix}: *{name}",
            )
            return
        if any(capture.name == name for capture in self._captures):
            raise TokenizerError(tok.line, f"recursive anchor alias is unsupported: *{name}")
        if merge and (
            (self._include_merge_origins and anchor.root_kind == "sequence")
            or any(
                not rel_path or (self._include_merge_origins and not isinstance(rel_path[0], str))
                for rel_path, _, _, _, _ in anchor.leaves
            )
        ):
            yield Event(
                EventKind.ERROR,
                base,
                tok.line,
                tok.column,
                message=f"merge alias must reference a mapping, not scalar: *{name}",
            )
            return
        # Snapshot before replay: replayed leaves are captured by any active
        # enclosing anchors, and must not mutate this source template in place.
        for rel_path, value, value_kind, prior_origins, origin_line in tuple(anchor.leaves):
            path = base + rel_path
            origins = prior_origins
            if merge and self._include_merge_origins:
                origins = (*origins, (base, rel_path[0]))
            self._record_anchor_leaf(
                path,
                value,
                value_kind,
                tok.line,
                origins,
                origin_line=origin_line,
            )
            self._charge_anchor_work(path, tok.line, len(origins))
            yield Event(
                EventKind.LEAF_SCALAR,
                path,
                tok.line,
                tok.column,
                value=value,
                value_kind=value_kind,
                merge_origins=origins if self._include_merge_origins else (),
                alias_origin_line=origin_line if self._include_merge_origins else None,
            )

    # ------------------------------------------------------------------
    # Flow style
    # ------------------------------------------------------------------

    def _consume_flow(
        self,
        tokens: list[Token],
        start: int,
        *,
        pre_key: object | None = None,
        depth: int = 1,
    ) -> Iterator[Event]:
        """Consume one flow sequence or mapping starting at
        ``tokens[start]`` (FLOW_OPEN_SEQ or FLOW_OPEN_MAP).

        Yields LEAF_SCALAR events for the run.  Sets
        ``self._flow_end_idx`` to the index AFTER the matching
        close brace so the caller resumes from there.

        Nested flow containers are handled by recursion: when a
        nested ``FLOW_OPEN_*`` is encountered, the outer
        container's slot (next sequence index OR pending mapping
        key) is captured first, then the nested flow is consumed
        with ``pre_key`` carrying that slot.  The recursive call
        pushes its own frame keyed by ``pre_key``, so leaves
        inside the nested container resolve at the correct path.
        Without this, ``steps: [{uses: ...}]`` would produce no
        leaves at the ``uses`` key.
        """
        first = tokens[start]
        # Determine the key under which this flow container's
        # leaves nest.  ``pre_key`` from a recursive call wins;
        # otherwise the outer ``_open_key`` (set by a preceding
        # block-style KEY) supplies the base key.
        if pre_key is not None:
            base_key: object = pre_key
        elif self._open_key is not None:
            base_key = self._open_key.value
            self._open_key = None
        else:
            base_key = None

        container = "sequence" if first.kind == TokenKind.FLOW_OPEN_SEQ else "mapping"
        closer = TokenKind.FLOW_CLOSE_SEQ if container == "sequence" else TokenKind.FLOW_CLOSE_MAP
        self._stack.append(_Frame(key=base_key, indent=first.indent, container=container))
        my_frame = self._stack[-1]
        if container == "sequence" and self._include_merge_origins:
            sequence_root_path = self._current_path()
            for capture in self._captures:
                if len(sequence_root_path) == capture.root_path_len:
                    anchor = self._anchors.get(capture.name)
                    if anchor is not None:
                        anchor.root_kind = "sequence"
        i = start + 1
        flow_pending_key: str | None = None

        while i < len(tokens):
            t = tokens[i]
            if t.kind == TokenKind.EOF:
                raise TokenizerError(first.line, f"unterminated YAML flow {container}")
            if t.kind == closer:
                i += 1
                break
            if t.kind in (TokenKind.FLOW_CLOSE_SEQ, TokenKind.FLOW_CLOSE_MAP):
                raise TokenizerError(first.line, f"mismatched YAML flow {container} closer")
            if t.kind in (TokenKind.INDENT, TokenKind.COMMENT, TokenKind.FLOW_COMMA):
                i += 1
                continue
            if t.kind in (TokenKind.ANCHOR, TokenKind.ALIAS, TokenKind.MERGE_KEY):
                if self._include_merge_origins:
                    yield Event(
                        EventKind.ERROR,
                        self._current_path(),
                        t.line,
                        t.column,
                        message="flow aliases are unsupported for merge provenance",
                    )
                i += 1
                continue
            if t.kind == TokenKind.KEY:
                flow_pending_key = t.value
                # Opt-in flow-mapping key visibility — this is the site that
                # surfaces ``on: { pull_request_target: {} }``, whose value is
                # an empty nested map yielding no LEAF_SCALAR.
                if self._include_keys:
                    yield Event(
                        EventKind.MAP_KEY,
                        self._current_path() + (t.value,),
                        t.line,
                        t.column,
                        value=t.value,
                        value_kind="key",
                    )
                i += 1
                continue
            if t.kind in (TokenKind.FLOW_OPEN_SEQ, TokenKind.FLOW_OPEN_MAP):
                # Nested flow container.  Reserve this slot in the
                # outer container BEFORE recursing so the inner
                # container's frame is keyed correctly.  The
                # recursive call pushes and pops its own frame and
                # advances ``self._flow_end_idx`` past the
                # matching close.
                inner_pre_key: object | None
                if container == "sequence":
                    inner_pre_key = my_frame.next_index
                    my_frame.next_index += 1
                else:
                    inner_pre_key = flow_pending_key
                    flow_pending_key = None
                if depth >= _MAX_FLOW_DEPTH:
                    raise TokenizerError(
                        t.line, f"YAML flow nesting exceeds {_MAX_FLOW_DEPTH} levels"
                    )
                yield from self._consume_flow(tokens, i, pre_key=inner_pre_key, depth=depth + 1)
                i = self._flow_end_idx
                continue
            if t.kind in (TokenKind.SCALAR_PLAIN, TokenKind.SCALAR_QUOTED):
                vk = "plain" if t.kind == TokenKind.SCALAR_PLAIN else "quoted"
                if container == "sequence":
                    idx = my_frame.next_index
                    my_frame.next_index += 1
                    path = self._current_path() + (idx,)
                else:
                    if flow_pending_key is None:
                        i += 1
                        continue
                    path = self._current_path() + (flow_pending_key,)
                    flow_pending_key = None
                yield Event(
                    EventKind.LEAF_SCALAR,
                    path,
                    t.line,
                    t.column,
                    value=t.value,
                    value_kind=vk,
                )
                self._record_anchor_leaf(path, t.value, vk, t.line)
            i += 1

        # Pop the flow container frame and record where the caller
        # should resume.
        if self._stack and self._stack[-1] is my_frame:
            self._stack.pop()
        self._flow_end_idx = i
