"""Tests for isolation and completion of the per-scan Groovy token view."""

from contextvars import copy_context

from taintly.parsers.jenkinsfile import groovy_lex as lex


def test_token_session_reuses_complete_stream_without_sharing_mutable_spans(monkeypatch):
    src = 'sh "echo $TOKEN"\r\nsh """unfinished'
    expected = list(lex.tokenize(src))
    original_run = lex._Tokenizer.run
    runs = 0

    def run(tokenizer):
        nonlocal runs
        runs += 1
        yield from original_run(tokenizer)

    monkeypatch.setattr(lex._Tokenizer, "run", run)
    with lex.tokenize_session():
        stopped = lex.tokenize(src)
        assert next(stopped) == expected[0]
        stopped.close()

        first = list(lex.tokenize(src))
        assert first == expected
        assert first[-2].unterminated
        first[1].interpolations.clear()

        replay = list(lex.tokenize(src))
        assert replay == expected
        replay[1].interpolations.clear()
        assert list(lex.tokenize(src)) == expected
        assert runs == 2

        with lex.tokenize_session():
            assert list(lex.tokenize(src)) == expected
        assert list(lex.tokenize(src)) == expected
        assert runs == 3

        detached = copy_context()
    assert detached.run(lambda: list(lex.tokenize(src))) == expected
    assert runs == 4


def test_token_session_honors_retention_bounds_and_exact_source(monkeypatch):
    original_run = lex._Tokenizer.run
    runs = 0

    def run(tokenizer):
        nonlocal runs
        runs += 1
        yield from original_run(tokenizer)

    monkeypatch.setattr(lex._Tokenizer, "run", run)
    monkeypatch.setattr(lex, "_TOKEN_CACHE_MAX_CHARS", 10)
    monkeypatch.setattr(lex, "_TOKEN_CACHE_MAX_TOKENS", 3)
    with lex.tokenize_session():
        for src in ("long_identifier", "one two x"):
            assert list(lex.tokenize(src)) == list(lex.tokenize(src))
        assert runs == 4
        one = list(lex.tokenize("one"))
        assert one == list(lex.tokenize("one"))
        two = list(lex.tokenize("two"))
        assert one[0].value == "one"
        assert two[0].value == "two"
        assert two == list(lex.tokenize("two"))
        assert runs == 6
