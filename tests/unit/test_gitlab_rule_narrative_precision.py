from __future__ import annotations

from pathlib import Path

from taintly.engine import scan_file
from taintly.models import Platform, Severity
from taintly.rules.registry import load_rules_for_platform

GITLAB_RULES = load_rules_for_platform(Platform.GITLAB)


def _findings(tmp_path: Path, rule_id: str, content: str):
    path = tmp_path / ".gitlab-ci.yml"
    path.write_text(content, encoding="utf-8")
    return [
        finding
        for finding in scan_file(str(path), GITLAB_RULES, content)
        if finding.rule_id == rule_id
    ]


def test_sec9_archive_extraction_finding_does_not_claim_execution(tmp_path: Path) -> None:
    content = (
        "build:\n"
        "  script:\n"
        "    - curl -fsSL -o tests.tar.gz https://example.org/releases/tests.tar.gz\n"
        "    - mkdir extracted && tar -xzf tests.tar.gz -C extracted\n"
    )

    (finding,) = _findings(tmp_path, "SEC9-GL-002", content)

    assert finding.severity == Severity.HIGH
    assert "integrity" in finding.description.lower()
    assert "does not establish" in finding.description.lower()
    assert "executes attacker-controlled code" not in finding.threat_narrative.lower()
    assert "may access" in finding.threat_narrative.lower()


def test_sec9_later_execution_remains_in_scope_with_conditional_wording(
    tmp_path: Path,
) -> None:
    content = (
        "build:\n"
        "  script:\n"
        "    - curl -fsSL -o tests.tar.gz https://example.org/releases/tests.tar.gz\n"
        "    - mkdir extracted && tar -xzf tests.tar.gz -C extracted\n"
        "    - cd extracted && ./run-tests.sh\n"
    )

    (finding,) = _findings(tmp_path, "SEC9-GL-002", content)

    assert finding.severity == Severity.HIGH
    assert "if a job later runs" in finding.description.lower()
    assert "if the job later executes" in finding.threat_narrative.lower()


def test_sec8_named_mutable_ref_is_not_described_as_default_branch_or_secret_access(
    tmp_path: Path,
) -> None:
    content = "include:\n  - project: org/shared-ci\n    ref: release-2026\n    file: /ci.yml\n"

    (finding,) = _findings(tmp_path, "SEC8-GL-002", content)

    assert finding.severity == Severity.HIGH
    assert "mutable" in finding.description.lower()
    assert "if `ref:` is omitted" in finding.description.lower()
    assert "project's `head`" in finding.description.lower()
    assert "resolves against the default branch" not in finding.description.lower()
    assert "depends on" in finding.threat_narrative.lower()
    assert "does not establish" in finding.threat_narrative.lower()


def test_sec8_omitted_ref_and_sha_pin_keep_existing_detection_boundary(
    tmp_path: Path,
) -> None:
    omitted_ref = "include:\n  - project: org/shared-ci\n    file: /ci.yml\n"
    pinned_ref = (
        "include:\n"
        "  - project: org/shared-ci\n"
        "    ref: abc123def456abc123def456abc123def456abc1\n"
        "    file: /ci.yml\n"
    )

    (finding,) = _findings(tmp_path, "SEC8-GL-002", omitted_ref)

    assert finding.severity == Severity.HIGH
    assert _findings(tmp_path, "SEC8-GL-002", pinned_ref) == []


def test_latest_image_rule_keeps_image_and_service_ownership(tmp_path: Path) -> None:
    content = (
        "default:\n"
        "  image: alpine:3.20\n"
        "build:\n"
        "  image:\n"
        "    name: registry.example:5000/team/base\n"
        "  services: [postgres:latest]\n"
        "  artifacts:\n"
        "    name: scratch:latest\n"
        "  script: |\n"
        "    echo 'image: ubuntu:latest'\n"
    )

    (finding,) = _findings(tmp_path, "SEC8-GL-001", content)
    assert finding.line == 5
    assert "registry.example:5000/team/base" in finding.snippet
    assert [finding.line for finding in _findings(tmp_path, "SEC3-GL-005", content)] == [2, 5, 6]


def test_image_rules_accept_the_legacy_pages_job_owner(tmp_path: Path) -> None:
    content = "pages:\n  pages: false\n  image: ubuntu:latest\n  script: echo ok\n"

    for rule_id in ("SEC8-GL-001", "SEC3-GL-005"):
        (finding,) = _findings(tmp_path, rule_id, content)
        assert finding.line == 3
        assert "ubuntu:latest" in finding.snippet


def test_image_rules_keep_only_effective_merged_job_images(tmp_path: Path) -> None:
    pinned = "alpine@sha256:" + "a" * 64
    content = (
        ".template: &base\n"
        "  image: ubuntu:latest\n"
        "inherited:\n"
        "  <<: *base\n"
        "  script: echo ok\n"
        "override_before_merge:\n"
        f"  image: {pinned}\n"
        "  <<: *base\n"
        "  script: echo ok\n"
        "override_after_merge:\n"
        "  <<: *base\n"
        f"  image: {pinned}\n"
        "  script: echo ok\n"
    )

    for rule_id in ("SEC8-GL-001", "SEC3-GL-005"):
        assert [finding.line for finding in _findings(tmp_path, rule_id, content)] == [2, 4]


def test_image_diagnostic_points_to_the_unresolved_declaration(tmp_path: Path) -> None:
    content = (
        "build:\n"
        "  image: $PRIVATE_IMAGE\n"
        "  script: echo ok\n"
        "docs:\n"
        "  image: python:latest\n"
        "  script: echo ok\n"
    )

    errors = _findings(tmp_path, "ENGINE-ERR", content)
    for rule_id in ("SEC8-GL-001", "SEC3-GL-005"):
        (diagnostic,) = [error for error in errors if rule_id in error.title]
        assert "at source line 2." in diagnostic.description
        assert "variable values for this pipeline" in diagnostic.description
        assert "$PRIVATE_IMAGE" not in diagnostic.description
        assert [finding.line for finding in _findings(tmp_path, rule_id, content)] == [5]
