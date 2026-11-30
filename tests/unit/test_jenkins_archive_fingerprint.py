from pathlib import Path

import pytest

from taintly.engine import scan_repo
from taintly.models import Platform
from taintly.rules.registry import load_rules_for_platform

_RULE = "SEC9-JK-002"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("archiveArtifacts 'dist/example.jar'", [1]),
        ("archiveArtifacts artifacts: 'dist/example.jar', fingerprint: false", [1]),
        ("archiveArtifacts artifacts: 'dist/example.jar', fingerprint: true", []),
        (
            "archiveArtifacts artifacts: 'dist/a.jar'\n"
            "archiveArtifacts artifacts: 'dist/b.jar', fingerprint: true",
            [1],
        ),
        ("archiveArtifacts artifacts: 'dist/a.jar'\necho 'fingerprint: true'", [1]),
        ("echo 'archiveArtifacts artifacts: dist/example.jar'", []),
        (
            "if (binding.hasVariable('configuration')) { echo 'configured' }\n"
            "archiveArtifacts artifacts: 'dist/example.jar'",
            [2],
        ),
        (
            "archiveArtifacts(\n"
            "    artifacts: 'dist/example.jar',\n"
            "    excludes: '*.txt',\n"
            "    allowEmptyArchive: false,\n"
            "    defaultExcludes: true,\n"
            "    onlyIfSuccessful: true,\n"
            "    fingerprint: true\n"
            ")",
            [],
        ),
    ],
)
def test_archive_fingerprint_follows_own_call(
    tmp_path: Path, body: str, expected: list[int]
) -> None:
    (tmp_path / "Jenkinsfile").write_text(body + "\n", encoding="utf-8")
    rules = [rule for rule in load_rules_for_platform(Platform.JENKINS) if rule.id == _RULE]
    reports = scan_repo(str(tmp_path), rules, Platform.JENKINS)
    assert [f.line for report in reports for f in report.findings if f.rule_id == _RULE] == expected


@pytest.mark.parametrize(
    "body",
    [
        "archiveArtifacts artifacts: 'dist/example.jar', fingerprint: params.TRACK",
        "archiveArtifacts options",
        "binding.setVariable('archiveArtifacts', customArchive)\n"
        "archiveArtifacts artifacts: 'dist/example.jar'",
    ],
)
def test_archive_fingerprint_preserves_unresolved_options(tmp_path: Path, body: str) -> None:
    (tmp_path / "Jenkinsfile").write_text(body + "\n", encoding="utf-8")
    rules = [rule for rule in load_rules_for_platform(Platform.JENKINS) if rule.id == _RULE]
    reports = scan_repo(str(tmp_path), rules, Platform.JENKINS)
    findings = [finding for report in reports for finding in report.findings]
    assert not any(finding.rule_id == _RULE for finding in findings)
    assert any(finding.rule_id == "ENGINE-ERR" and _RULE in finding.title for finding in findings)
