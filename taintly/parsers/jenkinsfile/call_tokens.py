"""Delimiter ownership for bounded consumers of Groovy call arguments."""

from .groovy_lex import Token, TokKind

_CLOSE = {
    TokKind.LPAREN: TokKind.RPAREN,
    TokKind.LBRACKET: TokKind.RBRACKET,
    TokKind.LBRACE: TokKind.RBRACE,
}
_BOUNDARIES = {TokKind.SEMI, TokKind.RBRACE, TokKind.EOF}


def matching_delimiters(tokens: list[Token]) -> dict[int, int] | None:
    stack: list[tuple[TokKind, int]] = []
    pairs: dict[int, int] = {}
    for index, token in enumerate(tokens):
        if token.kind in _CLOSE:
            stack.append((_CLOSE[token.kind], index))
        elif token.kind in _CLOSE.values():
            if not stack or stack[-1][0] != token.kind:
                return None
            pairs[stack.pop()[1]] = index
    return None if stack else pairs


def command_argument_end(
    tokens: list[Token], start: int, pairs: dict[int, int], max_tokens: int
) -> int | None:
    """Return the command boundary, or None when the argument budget was exceeded."""
    index = start
    while tokens[index].kind not in _BOUNDARIES:
        if index - start >= max_tokens:
            return None
        if tokens[index].kind == TokKind.NEWLINE:
            if tokens[index - 1].value != ",":
                break
            while tokens[index].kind == TokKind.NEWLINE:
                index += 1
        else:
            index = pairs.get(index, index) + 1
    return index
