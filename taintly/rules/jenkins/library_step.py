"""Declared pins on Jenkins runtime library calls with named arguments."""

import re
from collections import defaultdict

from taintly.models import _MAX_SAFE_TEXT_LEN, IncompletePatternMatches, RegexPattern
from taintly.parsers.jenkinsfile.call_tokens import command_argument_end, matching_delimiters
from taintly.parsers.jenkinsfile.groovy_lex import Token, TokKind, tokenize

_POSITIONAL = RegexPattern(
    match=r"\blibrary\s*\(?\s*['\"][\w.\-/]+",
    exclude=[r"^\s*//", r"^\s*\*", r"@[a-fA-F0-9]{40}\b"],
)
_NAME = re.compile(r"[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*")
_SHA = re.compile(r"[a-fA-F0-9]{40}")
_MAX_CALLS = 256
_MAX_ARGUMENT_TOKENS = 4096


def _identifier(tokens: list[Token], start: int, end: int, pairs: dict[int, int]) -> Token | None:
    if end - start >= _MAX_ARGUMENT_TOKENS:
        raise ValueError("library arguments exceed analysis limit")
    while start < end and tokens[start].kind == TokKind.NEWLINE:
        start += 1
    while end > start and tokens[end - 1].kind == TokKind.NEWLINE:
        end -= 1
    map_literal = start < end and tokens[start].kind == TokKind.LBRACKET and pairs[start] == end - 1
    if map_literal:
        start, end = start + 1, end - 1

    fields: list[list[Token]] = [[]]
    index = start
    while index < end:
        token = tokens[index]
        if token.kind == TokKind.OP and token.value == ",":
            fields.append([])
        elif token.kind != TokKind.NEWLINE:
            fields[-1].append(token)
            # Leave the nested opener in the field so an expression cannot
            # be mistaken for a literal. Its keys belong to another owner.
        index = pairs.get(index, index) + 1
    if not fields[-1]:
        fields.pop()
    if (
        not map_literal
        and len(fields) == 1
        and len(fields[0]) == 1
        and fields[0][0].kind == TokKind.STRING
    ):
        return None  # The established positional profile owns this form.

    result = None
    seen: set[str] = set()
    for field in fields:
        if (
            len(field) < 3
            or field[0].kind not in {TokKind.IDENT, TokKind.STRING}
            or field[0].interpolations
            or "\\" in field[0].value
            or field[1].kind != TokKind.OP
            or field[1].value != ":"
            or field[0].value in seen
        ):
            raise ValueError("unsupported or duplicate library arguments")
        name = field[0].value
        seen.add(name)
        if name == "identifier":
            if len(field) != 3 or field[2].kind != TokKind.STRING or field[2].interpolations:
                raise ValueError("library identifier is not a literal")
            result = field[2]
    if result is None:
        raise ValueError("library identifier is unavailable")
    return result


def _unqualified(tokens: list[Token], index: int) -> bool:
    if index == 0:
        return True
    previous = tokens[index - 1]
    if previous.kind == TokKind.NEWLINE:
        cursor = index - 1
        while cursor >= 0 and tokens[cursor].kind == TokKind.NEWLINE:
            cursor -= 1
        return (
            cursor < 0
            or tokens[cursor].kind != TokKind.OP
            or tokens[cursor].value not in {".", "?.", "&", "::"}
        )
    return (
        previous.kind
        in {
            TokKind.LBRACE,
            TokKind.RBRACE,
            TokKind.SEMI,
        }
        or (previous.kind == TokKind.OP and previous.value == "=")
        or (previous.kind == TokKind.IDENT and previous.value == "return")
    )


def _with_quoted_key(tokens: list[Token], index: int) -> bool:
    start = index + 1
    if tokens[start].kind == TokKind.LPAREN:
        start += 1
    return (
        tokens[start].kind == TokKind.STRING
        and tokens[start + 1].kind == TokKind.OP
        and tokens[start + 1].value == ":"
    )


def _positional_matches(
    content: str, lines: list[str], quoted_key_calls: list[Token]
) -> list[tuple[int, str]]:
    if not quoted_key_calls:
        return _POSITIONAL.check(content, lines)
    # The legacy regex also matches quoted named keys. Remove only the owned
    # call token from its view and preserve other calls on the same line.
    masked = lines.copy()
    by_line: dict[int, list[Token]] = defaultdict(list)
    for token in quoted_key_calls:
        by_line[token.line].append(token)
    for line_number, calls in by_line.items():
        line = lines[line_number - 1]
        parts: list[str] = []
        cursor = 0
        for token in calls:
            start = token.col - 1
            parts.extend((line[cursor:start], " " * len(token.value)))
            cursor = start + len(token.value)
        parts.append(line[cursor:])
        masked[line_number - 1] = "".join(parts)
    return [(line, lines[line - 1].strip()) for line, _ in _POSITIONAL.check(content, masked)]


def _typed_declaration(tokens: list[Token], index: int, pairs: dict[int, int]) -> bool:
    if not index or tokens[index + 1].kind != TokKind.LPAREN:
        return False
    prior = tokens[index - 1]
    if prior.kind != TokKind.IDENT or prior.value in {"return", "else"}:
        return False
    tail = pairs[index + 1] + 1
    while tokens[tail].kind == TokKind.NEWLINE:
        tail += 1
    return tokens[tail].kind == TokKind.LBRACE or tokens[tail].value == "throws"


def _writes_library_binding(tokens: list[Token]) -> bool:
    for index, token in enumerate(tokens):
        if token.kind != TokKind.IDENT or token.value != "setVariable" or index < 2:
            continue
        if tokens[index - 1].value != ".":
            continue
        receiver = tokens[index - 2]
        native_binding = receiver.kind == TokKind.IDENT and receiver.value == "binding"
        getter = index >= 4 and [t.value for t in tokens[index - 4 : index - 1]] == [
            "getBinding",
            "(",
            ")",
        ]
        if not (native_binding or getter):
            continue
        start = index + 1
        if tokens[start].kind == TokKind.LPAREN:
            start += 1
        elif tokens[start].kind not in {TokKind.IDENT, TokKind.STRING}:
            continue
        while tokens[start].kind == TokKind.NEWLINE:
            start += 1
        key = tokens[start]
        end = start + 1
        if key.kind == TokKind.EOF:
            return True
        while tokens[end].kind == TokKind.NEWLINE:
            end += 1
        if (
            key.kind != TokKind.STRING
            or key.interpolations
            or "\\" in key.value
            or key.value == "library"
            or tokens[end].kind != TokKind.OP
            or tokens[end].value != ","
        ):
            return True
    return False


def _named_request(
    tokens: list[Token], index: int, pairs: dict[int, int], rebound: bool
) -> tuple[int, str] | None:
    start = index + 1
    if tokens[start].kind == TokKind.LPAREN:
        end = pairs[start]
        start += 1
    else:
        command_end = command_argument_end(tokens, start, pairs, _MAX_ARGUMENT_TOKENS)
        if command_end is None:
            raise ValueError("library arguments exceed analysis limit")
        end = command_end
    argument = _identifier(tokens, start, end, pairs)
    if argument is None:
        return None
    if (
        rebound
        or not _unqualified(tokens, index)
        or (tokens[index + 1].kind == TokKind.LPAREN and tokens[end + 1].kind == TokKind.LBRACE)
    ):
        raise ValueError("library call ownership is unresolved")
    name, at, ref = argument.value.partition("@")
    if (
        argument.unterminated
        or not _NAME.fullmatch(name)
        or (at and (not ref or any(c.isspace() or c in "@\\" for c in ref)))
    ):
        raise ValueError("unresolved library revision argument")
    if not at:
        raise ValueError("library revision depends on Jenkins configured default version")
    return None if _SHA.fullmatch(ref) else (argument.line, argument.raw or argument.value)


class LibraryStepPinPattern:
    """Keep positional compatibility and resolve named identifiers by call owner."""

    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        if "library" not in content:
            return []
        if len(content) >= _MAX_SAFE_TEXT_LEN:
            return IncompletePatternMatches(
                _POSITIONAL.check(content, lines),
                reason="Jenkins library source exceeds analysis limit",
            )
        tokens = [token for token in tokenize(content) if token.kind != TokKind.COMMENT]
        sites = []
        quoted_key_calls = []
        rebound = False
        for index, token in enumerate(tokens):
            if token.kind != TokKind.IDENT or token.value != "library":
                continue
            following = tokens[index + 1]
            previous = tokens[index - 1] if index else None
            keyword = (
                previous.value if previous is not None and previous.kind == TokKind.IDENT else ""
            )
            if (following.kind == TokKind.OP and following.value == "=") or keyword in {
                "def",
                "void",
            }:
                rebound = True
                continue
            if (
                keyword in {"new", "import"}
                or (previous is not None and previous.kind == TokKind.OP and previous.value == "@")
                or following.kind
                not in {
                    TokKind.LPAREN,
                    TokKind.IDENT,
                    TokKind.LBRACKET,
                    TokKind.STRING,
                }
            ):
                continue
            if following.kind == TokKind.STRING and not _with_quoted_key(tokens, index):
                continue  # The established positional profile owns this form.
            sites.append(index)
            if _with_quoted_key(tokens, index):
                quoted_key_calls.append(token)

        matches = _positional_matches(content, lines, quoted_key_calls)
        if not sites:
            return matches
        pairs = matching_delimiters(tokens)
        if pairs is None or any(token.unterminated for token in tokens):
            return IncompletePatternMatches(
                matches, reason="Jenkins library call has unbalanced Groovy"
            )

        declarations = {index for index in sites if _typed_declaration(tokens, index, pairs)}
        rebound = rebound or bool(declarations) or _writes_library_binding(tokens)
        reasons = [matches.reason] if isinstance(matches, IncompletePatternMatches) else []
        findings = list(matches)
        if len(sites) > _MAX_CALLS:
            reasons.append("Jenkins library call budget exceeded")
        for index in sites[:_MAX_CALLS]:
            if index in declarations:
                continue
            try:
                finding = _named_request(tokens, index, pairs, rebound)
            except ValueError as error:
                reasons.append(f"line {tokens[index].line}: {error}")
            else:
                if finding is not None:
                    findings.append(finding)
        if reasons:
            reason = "; ".join(reasons[:5])
            if len(reasons) > 5:
                reason += f"; {len(reasons) - 5} more unresolved calls"
            return IncompletePatternMatches(findings, reason=reason)
        return findings
