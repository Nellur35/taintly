"""Preserve the guard and matcher semantics when skipping a line search."""

import re
from types import SimpleNamespace

import pytest

from taintly import models
from taintly.regex_prefix import required_line_text
from taintly.rules import registry


@pytest.mark.parametrize(
    ("pattern", "terms"),
    [
        (r"^\s*(?:-\s*)?(alpha|beta)\s*:", ("alpha", "beta")),
        (r"\bfirst\.key|second", ("first.key", "second")),
        (r"first[(|)]|second\|third", ("first", "second")),
        (r"(?:first)?second", ()),
        (r"firs?t|other", ()),
        (r"first|.*", ()),
        (r"(?i:first)|second", ()),
        (r"(?=first)second", ()),
        (r"first[]|]", ()),
    ],
)
def test_literal_proof_only_covers_mandatory_case_sensitive_branches(pattern, terms):
    compiled = re.compile(pattern)
    assert required_line_text(compiled.pattern, compiled.flags) == terms


def test_literal_proof_does_not_use_flags_from_a_different_matcher(monkeypatch):
    pattern = models.RegexPattern(match=r"^\s*first$")
    compiled = pattern._compiled
    pattern._required_line_proof = compiled, required_line_text(compiled.pattern, compiled.flags)
    calls = []
    original = models._safe_search

    def counted(regex, line):
        calls.append(line)
        return original(regex, line)

    monkeypatch.setattr(models, "_safe_search", counted)

    lines = ["other", "  first"]
    assert pattern.check("\n".join(lines), lines) == [(2, "first")]
    assert calls == ["  first"]
    pattern._compiled = re.compile("^other$")
    calls.clear()
    assert pattern.check("\n".join(lines), lines) == [(1, "other")]
    assert calls == lines


def test_overlength_line_retains_the_original_incomplete_search(monkeypatch):
    pattern = models.RegexPattern(match="first")
    compiled = pattern._compiled
    pattern._required_line_proof = compiled, required_line_text(compiled.pattern, compiled.flags)
    oversized = "z" * (models._MAX_SAFE_TEXT_LEN + 1)
    called = []

    def guard(regex, line):
        called.append((regex, line))
        return models._INCOMPLETE_REGEX_SEARCH

    monkeypatch.setattr(models, "_safe_search", guard)
    assert pattern.check(oversized, [oversized]) == []
    assert called == [(compiled, oversized)]


def test_negated_class_with_literal_closer_keeps_later_alternative(monkeypatch):
    pattern = models.RegexPattern(match=r"alpha[^]([a]|x[^])[a]", exclude=[r"^\s*#"])
    rule = SimpleNamespace(pattern=pattern)
    monkeypatch.setattr(registry, "_discover_rules_in_package", lambda *_: [rule])

    assert pattern._compiled.search("xz")
    assert registry.load_rules_for_platform(models.Platform.GITLAB) == [rule]
    assert pattern.check("xz", ["xz"]) == [(1, "xz")]
