"""An owned GitLab include keeps its historical per-ID policy identities."""

import json
import sys
from pathlib import Path

import pytest

from taintly import __main__ as cli
from taintly.engine import scan_repo
from taintly.models import Platform
from taintly.rules.registry import load_rules_for_platform

PRIMARY = "SEC3-GL-002"
LEGACY = "SEC8-GL-002"
PAIR = {PRIMARY, LEGACY}
# Version-one fingerprints captured from the previous public CLI on BLOCK.
OLD_FINGERPRINTS = {
    PRIMARY: "56041b36390fc1d60cf25f397675b53db593dcbb3064ce35be1a67dd8f9aae47",
    LEGACY: "6fd5f18fa204885299f863111de8b8f47609f39bd4a11b274b9a5cdd1ca6656e",
}
OLD_OTHER_FINGERPRINTS = [
    "1fb016f6f4fbd487a1edcec255cfc8a44c5c05c66c5edf407229c0e92d0582d3",
    "5cafa3d812cec3ac53fabc20d470f6d56395d14c06905e65c55422c864ecfeaa",
]
BLOCK = "include:\n  - project: org/shared\n    ref: main\n    file: /ci.yml\n"


def _write(tmp_path: Path, source: str = BLOCK) -> None:
    (tmp_path / ".gitlab-ci.yml").write_text(source, encoding="utf-8")


def _run(tmp_path, monkeypatch, capsys, *options, config=False):
    args = ["taintly", str(tmp_path), "--platform", "gitlab", "--format", "json", "--no-color"]
    if not config:
        args.append("--no-config")
    monkeypatch.setattr(sys, "argv", [*args, *map(str, options)])
    with pytest.raises(SystemExit) as result:
        cli.main()
    report = json.loads(capsys.readouterr().out)
    selected = [f["rule_id"] for f in report["findings"] if f["rule_id"] in PAIR]
    return selected, report, result.value.code


def test_repo_and_cli_report_once_and_raw_ids_remain_available(tmp_path, monkeypatch, capsys):
    _write(tmp_path)
    rules = load_rules_for_platform(Platform.GITLAB)
    (raw,) = scan_repo(str(tmp_path), rules, Platform.GITLAB, coalesce_overlaps=False)
    (report,) = scan_repo(str(tmp_path), rules, Platform.GITLAB)
    assert [f.rule_id for f in raw.findings if f.rule_id in PAIR] == [PRIMARY, LEGACY]
    assert [f.rule_id for f in report.findings if f.rule_id in PAIR] == [PRIMARY]
    assert _run(tmp_path, monkeypatch, capsys)[0] == [PRIMARY]


@pytest.mark.parametrize("excluded,expected", [(PRIMARY, LEGACY), (LEGACY, PRIMARY)])
@pytest.mark.parametrize("policy", ["exclude", "ignore", "inline"])
def test_policy_stays_bound_to_one_rule_id(
    tmp_path, monkeypatch, capsys, excluded, expected, policy
):
    if policy == "inline":
        _write(tmp_path, BLOCK.replace("org/shared", f"org/shared # taintly: ignore[{excluded}]"))
        assert _run(tmp_path, monkeypatch, capsys)[0] == [expected]
        assert _run(tmp_path, monkeypatch, capsys, "--no-inline-suppressions")[0] == [PRIMARY]
    elif policy == "ignore":
        _write(tmp_path)
        (tmp_path / ".taintly.yml").write_text(
            f"version: 1\nignore:\n  - id: {excluded}\n"
            "    path: .gitlab-ci.yml\n    reason: owner-reviewed example\n",
            encoding="utf-8",
        )
        assert _run(tmp_path, monkeypatch, capsys, config=True)[0] == [expected]
    else:
        _write(tmp_path)
        assert _run(tmp_path, monkeypatch, capsys, "--exclude-rule", excluded)[0] == [expected]


@pytest.mark.parametrize(
    "accepted,expected",
    [
        ((PRIMARY,), [LEGACY]),
        ((LEGACY,), [PRIMARY]),
        ((PRIMARY, LEGACY), []),
    ],
)
def test_baseline_keeps_independent_historical_ids(
    tmp_path, monkeypatch, capsys, accepted, expected
):
    _write(tmp_path)
    baseline = tmp_path / "previous.json"
    baseline.write_text(
        json.dumps(
            {
                "version": 1,
                "fingerprints": [
                    *OLD_OTHER_FINGERPRINTS,
                    *(OLD_FINGERPRINTS[rule] for rule in accepted),
                ],
            }
        ),
        encoding="utf-8",
    )
    selected, _, code = _run(tmp_path, monkeypatch, capsys, "--diff", baseline, "--fail-on", "HIGH")
    assert selected == expected
    assert code == (1 if expected else 0)


def test_new_baseline_round_trip_stores_both_ids(tmp_path, monkeypatch, capsys):
    _write(tmp_path)
    baseline = tmp_path / "current.json"
    selected, _, code = _run(tmp_path, monkeypatch, capsys, "--baseline", baseline)
    assert code == 0
    assert selected == [PRIMARY]
    assert set(OLD_FINGERPRINTS.values()) <= set(json.loads(baseline.read_text())["fingerprints"])
    assert _run(tmp_path, monkeypatch, capsys, "--diff", baseline)[0] == []

    _write(tmp_path, BLOCK + "  - project: org/new\n    ref: main\n    file: /job.yml\n")
    assert _run(tmp_path, monkeypatch, capsys, "--diff", baseline)[0] == [PRIMARY]


def test_two_owned_flow_items_stay_canonical_only(tmp_path, monkeypatch, capsys):
    _write(
        tmp_path,
        "include: [{project: org/one, ref: main, file: /ci.yml}, "
        "{project: org/two, ref: main, file: /ci.yml}]\n",
    )
    rules = load_rules_for_platform(Platform.GITLAB)
    (raw,) = scan_repo(str(tmp_path), rules, Platform.GITLAB, coalesce_overlaps=False)
    assert [(f.rule_id, f.line) for f in raw.findings if f.rule_id in PAIR] == [
        (PRIMARY, 1),
        (PRIMARY, 1),
    ]
    assert _run(tmp_path, monkeypatch, capsys)[0] == [PRIMARY, PRIMARY]
    assert _run(tmp_path, monkeypatch, capsys, "--exclude-rule", PRIMARY)[0] == []


def test_pinned_project_and_unrelated_text_are_not_legacy_findings(tmp_path, monkeypatch, capsys):
    _write(
        tmp_path,
        "include:\n  - project: org/shared\n    file: /ci.yml\n"
        "    # ref belongs to this item.\n    # More comments here.\n"
        "    # Keep the ref pinned.\n    ref: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\n"
        "build:\n  script: |\n    project: org/example\n    file: /example.yml\n",
    )
    assert _run(tmp_path, monkeypatch, capsys)[0] == []


@pytest.mark.parametrize("options,owner", [((), PRIMARY), (("--exclude-rule", PRIMARY), LEGACY)])
def test_unresolved_include_has_one_owned_diagnostic(tmp_path, monkeypatch, capsys, options, owner):
    _write(tmp_path, BLOCK.replace("ref: main", "ref: $CI_COMMIT_REF_NAME"))
    selected, report, code = _run(tmp_path, monkeypatch, capsys, *options)
    assert selected == []
    assert report["coverage_status"] == "incomplete"
    assert code == 11
    (diagnostic,) = report["errors"]
    assert owner in diagnostic["title"]
    assert "project include revision could not be resolved" in diagnostic["description"]


def test_remote_group_reports_one_finding_per_source_after_inline_policy(monkeypatch, capsys):
    from taintly.ingestion import gitlab_api
    from taintly.platform import gitlab_checks
    from taintly.source_inventory import SourceInventory

    inventory = SourceInventory(
        (
            ("one/.gitlab-ci.yml", BLOCK),
            (
                "two/.gitlab-ci.yml",
                BLOCK.replace("org/shared", f"org/shared # taintly: ignore[{PRIMARY}]"),
            ),
        )
    )
    monkeypatch.setenv("GITLAB_TOKEN", "test-token")
    monkeypatch.setattr(gitlab_api, "fetch_group_pipelines", lambda *_: inventory)
    monkeypatch.setattr(gitlab_api, "list_group_projects", lambda *_: [])
    monkeypatch.setattr(gitlab_checks, "run_group_checks", lambda *_: [])
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "taintly",
            "--gitlab-group",
            "example",
            "--platform",
            "gitlab",
            "--no-config",
            "--format",
            "json",
            "--no-color",
        ],
    )
    with pytest.raises(SystemExit) as result:
        cli.main()
    report = json.loads(capsys.readouterr().out)
    assert result.value.code == 1
    assert [(f["file"], f["rule_id"]) for f in report["findings"] if f["rule_id"] in PAIR] == [
        ("one/.gitlab-ci.yml", PRIMARY),
        ("two/.gitlab-ci.yml", LEGACY),
    ]


def test_coalescing_keeps_independent_incomplete_reasons_and_sources():
    from taintly.engine import (
        _append_incomplete_pattern_diagnostic,
        coalesce_gitlab_project_include_findings,
    )

    diagnostics = []
    _append_incomplete_pattern_diagnostic(diagnostics, PRIMARY, "a.yml", ["owned ref unavailable"])
    _append_incomplete_pattern_diagnostic(diagnostics, LEGACY, "a.yml", ["owned ref unavailable"])
    _append_incomplete_pattern_diagnostic(
        diagnostics, LEGACY, "a.yml", ["legacy selector coverage incomplete"]
    )
    _append_incomplete_pattern_diagnostic(diagnostics, LEGACY, "b.yml", ["owned ref unavailable"])

    assert coalesce_gitlab_project_include_findings(diagnostics) == [
        diagnostics[0],
        diagnostics[2],
        diagnostics[3],
    ]
