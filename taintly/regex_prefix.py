"""Conservative proof of leading literal alternatives for exact line regexes.

The complete matcher remains authoritative. The proof recognizes a bounded
subset of Python's public regex syntax and supplies no hint for other patterns.
"""

import re

# Scan only the delimiters relevant to alternation and group ownership. An
# escape or a supported character class is opaque to the delimiter walk.
_DELIMITER = re.compile(
    r"\\[^\r\n]|\[(?:\\[^\r\n]|[^\\\[\]\r\n])+\]"
    r"|\(\?(?:<=|<!|:|=|!)|\(\?|[()\[\]|\\\r\n]"
)
_WORD = re.compile(r"(?:[A-Za-z0-9_:/-]|\\\.){3,}")
_PREFIXES = (r"^\s*(?:-\s*)?", r"^\s*", r"\$\{?", r"\b", "^")
_MAX_TERMS = 8
_MAX_DEPTH = 5


def _branch_layout(expr: str) -> tuple[tuple[str, ...], int | None] | None:
    alternatives = []
    head_end = None
    depth = start = 0
    for match in _DELIMITER.finditer(expr):
        delimiter = match.group()
        if delimiter in {"(?", "[", "]", "\\", "\r", "\n", r"\N"}:
            return None
        if delimiter.startswith("("):
            depth += 1
        elif delimiter == ")":
            depth -= 1
            if depth == 0 and head_end is None and expr.startswith("("):
                head_end = match.start()
        elif delimiter == "|" and depth == 0:
            alternatives.append(expr[start : match.start()])
            start = match.end()
    if depth != 0:
        return None
    alternatives.append(expr[start:])
    return tuple(alternatives), head_end


def _necessary(expr: str, depth: int) -> tuple[str, ...]:
    if depth > _MAX_DEPTH:
        return ()
    layout = _branch_layout(expr)
    if layout is None:
        return ()
    alternatives, head_end = layout
    if len(alternatives) > 1:
        required: list[str] = []
        for branch in alternatives:
            terms = _necessary(branch, depth + 1)
            if not terms:
                return ()
            required.extend(terms)
        return tuple(dict.fromkeys(required)) if len(required) <= _MAX_TERMS else ()

    for prefix in _PREFIXES:
        if expr.startswith(prefix):
            return _necessary(expr[len(prefix) :], depth + 1)

    if head_end is not None:
        after = expr[head_end + 1 : head_end + 2]
        # These quantifiers can make the entire group optional.
        if after in {"?", "*", "{"}:
            return ()
        if expr.startswith("(?:"):
            return _necessary(expr[3:head_end], depth + 1)
        if not expr.startswith("(?"):
            return _necessary(expr[1:head_end], depth + 1)
        return ()

    token = _WORD.match(expr)
    if token is None:
        return ()
    # The final atom of the token may disappear under these quantifiers.
    if expr[token.end() : token.end() + 1] in {"?", "*", "{"}:
        return ()
    return (token.group().replace(r"\.", "."),)


def required_line_text(pattern: str, flags: int) -> tuple[str, ...]:
    """Return alternatives at least one of which any match must contain."""
    if flags != re.UNICODE or len(pattern) > 1024:
        return ()
    # A closing bracket can be the first literal in a class, including
    # after its negation marker. This delimiter proof handles other classes.
    if "[]" in pattern or "[^]" in pattern:
        return ()
    return _necessary(pattern, 0)
