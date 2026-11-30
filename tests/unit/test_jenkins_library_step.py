from pathlib import Path

import pytest

from taintly.engine import scan_repo
from taintly.models import IncompletePatternMatches, Platform
from taintly.rules.jenkins.library_step import LibraryStepPinPattern
from taintly.rules.registry import load_rules_for_platform

_SHA = "abcdef1234567890abcdef1234567890abcdef12"
_RULE = "SEC3-JK-007"


@pytest.mark.parametrize(
    "source",
    [
        "library(identifier: 'sample@release')",
        "library identifier: 'sample@release',\n  retriever: modernSCM([remote: 'test'])",
        "ref = library(retriever: modernSCM([identifier: 'nested']), identifier: 'sample@release')",
        "library(['identifier': 'sample@release'])",
        "library('identifier': 'sample@release')",
        "library('identifier' /* note */: 'sample@release')",
        f"library(identifier: 'sample@release') // unrelated ref @{_SHA}",
    ],
)
def test_named_library_ref_is_owned_by_its_call(source: str) -> None:
    result = LibraryStepPinPattern().check(source, source.splitlines())
    assert result == [(1, "'sample@release'")]
    assert not isinstance(result, IncompletePatternMatches)


@pytest.mark.parametrize(
    "source",
    [
        f"library(identifier: 'sample@{_SHA.upper()}')",
        f"library('identifier': 'sample@{_SHA}')",
        "echo \"library(identifier: 'sample@release')\"",
        "/* library(identifier: 'sample@release') */\necho 'notes'",
        "def labels = [library: [identifier: 'sample@release']]",
        "def library(Map config) { return config }",
    ],
)
def test_pinned_or_non_call_is_silent(source: str) -> None:
    result = LibraryStepPinPattern().check(source, source.splitlines())
    assert result == []
    assert not isinstance(result, IncompletePatternMatches)


@pytest.mark.parametrize(
    "source",
    [
        "library(identifier: selected)",
        "library(identifier: 'sample@' + version)",
        'library(identifier: "sample@' + chr(36) + '{version}")',
        "library(config)",
        "library(identifier: 'sample')",
        "library(identifier: 'sample@release', identifier: 'peer@main')",
        "library(retriever: modernSCM([identifier: 'nested@main']))",
        "owner.library(identifier: 'sample@release')",
        "owner.\n  library(identifier: 'sample@release')",
        "def library(Map config) { return config }\nlibrary(identifier: 'sample@release')",
        "Object library(Map config) { return config }\nlibrary(identifier: 'sample@release')",
        "binding.setVariable('library', customLoader)\nlibrary(identifier: 'sample@release')",
        "binding.setVariable 'library', customLoader\nlibrary(identifier: 'sample@release')",
        "getBinding().setVariable(slot, customLoader)\nlibrary(identifier: 'sample@release')",
    ],
)
def test_unresolved_library_reference_remains_visible(source: str) -> None:
    result = LibraryStepPinPattern().check(source, source.splitlines())
    assert not result
    assert isinstance(result, IncompletePatternMatches)
    assert "line " in result.reason


def test_scan_preserves_independent_calls_and_incomplete_analysis(tmp_path: Path) -> None:
    (tmp_path / "Jenkinsfile").write_text(
        "library 'legacy@release'\n"
        "library(identifier: 'sample@release')\n"
        "library(identifier: configured)\n",
        encoding="utf-8",
    )
    rules = [rule for rule in load_rules_for_platform(Platform.JENKINS) if rule.id == _RULE]
    reports = scan_repo(str(tmp_path), rules, Platform.JENKINS)
    findings = [finding for report in reports for finding in report.findings]
    assert [f.line for f in findings if f.rule_id == _RULE] == [1, 2]
    diagnostics = [f for f in findings if f.rule_id == "ENGINE-ERR"]
    assert len(diagnostics) == 1
    assert "line 3: library identifier is not a literal" in diagnostics[0].description


def test_quoted_key_does_not_replace_a_positional_sibling() -> None:
    source = "library 'legacy@release'; library('identifier' /* note */: 'sample@release')"
    result = LibraryStepPinPattern().check(source, [source])
    assert result == [(1, source), (1, "'sample@release'")]


def test_unrelated_binding_does_not_hide_named_library_request() -> None:
    source = "binding.setVariable('memo', value)\nlibrary(identifier: 'sample@release')"
    result = LibraryStepPinPattern().check(source, source.splitlines())
    assert result == [(2, "'sample@release'")]
    assert not isinstance(result, IncompletePatternMatches)
