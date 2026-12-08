"""Verify three GitLab scan outcomes after installing Taintly.

Run with the Python used for installation: python scripts/check_installed_cli.py
The smoke needs neither a network connection nor development dependencies.
It scans the fixtures as text and does not run the pipelines.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sysconfig
from tempfile import TemporaryDirectory


SERVICE_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "tests/fixtures/gitlab/vulnerable/service_latest.yml"
)
WILDCARD = "include: 'templates/*.yml'\nverify:\n  script: echo verified\n"
MISSING = "include: [/templates/one.yml, /templates/two.yml]\nverify:\n  script: echo ready\n"
MISSING_PATHS = ("/templates/one.yml", "/templates/two.yml")
BLOCKING_SEVERITIES = {"HIGH", "CRITICAL"}


def scan(cli: Path, source: Path, expected_exit: int, expected_coverage: str) -> dict:
    env = dict(os.environ, PYTHONUTF8="1", PYTHONNOUSERSITE="1")
    for name in ("PYTHONPATH", "PYTHONHOME", "CI_PIPELINE_SOURCE", "CI_COMMIT_BRANCH", "CI_DEFAULT_BRANCH"):
        env.pop(name, None)
    result = subprocess.run(
        [
            str(cli), str(source.parent), "--platform", "gitlab", "--no-config",
            "--format", "json",
        ],
        cwd=source.parent,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=30,
    )
    case = source.parent.name
    if result.returncode != expected_exit:
        raise SystemExit(
            f"{case}: expected exit {expected_exit}, got {result.returncode}\n"
            f"{result.stderr}\n{result.stdout}"
        )
    try:
        report = json.loads(result.stdout)
    except ValueError as exc:
        raise SystemExit(f"{case}: expected a JSON report\n{result.stderr}") from exc
    if (
        report["platform"] != "gitlab"
        or report["files_scanned"] != 1
        or report["coverage_status"] != expected_coverage
    ):
        raise SystemExit(f"{case}: unexpected platform, file count or coverage\n{result.stdout}")
    return report


def has_blocker(report: dict) -> bool:
    return any(
        row["rule_id"] != "ENGINE-ERR" and row["severity"] in BLOCKING_SEVERITIES
        for row in report["findings"]
    )


def main() -> None:
    cli = Path(sysconfig.get_path("scripts")) / ("taintly.exe" if os.name == "nt" else "taintly")
    if not cli.is_file():
        raise SystemExit(f"Install Taintly with this Python first. Expected CLI at {cli}")

    with TemporaryDirectory(prefix="taintly-smoke-") as temporary:
        root = Path(temporary)
        sources = {}
        for case, contents in {
            "clean": WILDCARD.encode(),
            "finding": SERVICE_FIXTURE.read_bytes(),
            "partial": MISSING.encode(),
        }.items():
            source = root / case / ".gitlab-ci.yml"
            source.parent.mkdir()
            source.write_bytes(contents)
            sources[case] = source

        clean = scan(cli, sources["clean"], 0, "not_established")
        if has_blocker(clean) or clean["errors"]:
            raise SystemExit(f"clean: expected no blockers or diagnostics, got {clean}")
        print("clean: exit 0, one file scanned, no blockers or diagnostics")

        source = sources["finding"]
        finding = scan(cli, source, 1, "not_established")
        matches = [row for row in finding["findings"] if row["rule_id"] == "SEC3-GL-005"]
        if (
            finding["errors"]
            or len(matches) != 1
            or matches[0]["severity"] != "HIGH"
            or Path(matches[0]["file"]).resolve() != source.resolve()
            or matches[0]["line"] != 5
        ):
            raise SystemExit(f"finding: expected SEC3-GL-005 at .gitlab-ci.yml:5, got {finding}")
        print("finding: exit 1, SEC3-GL-005 HIGH at .gitlab-ci.yml:5")

        source = sources["partial"]
        partial = scan(cli, source, 11, "incomplete")
        errors = partial["errors"]
        missing_paths = {
            path
            for path in MISSING_PATHS
            for row in errors
            if row["description"].startswith(
                f"GitLab local include {path!r} has no available file in the scanned checkout."
            )
        }
        if (
            has_blocker(partial)
            or len(errors) != len(MISSING_PATHS)
            or any(
                row["rule_id"] != "ENGINE-ERR"
                or row["title"] != "Source acquisition incomplete"
                or Path(row["file"]).resolve() != source.resolve()
                for row in errors
            )
            or missing_paths != set(MISSING_PATHS)
        ):
            raise SystemExit(f"partial: expected two source-owned missing includes, got {partial}")
        print("partial: exit 11, incomplete coverage with two source-owned missing includes")


if __name__ == "__main__":
    main()
