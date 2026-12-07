"""SARIF 2.1.0 output reporter for GitHub Advanced Security and GitLab security dashboard."""

from __future__ import annotations

import hashlib
import json
from os import fsdecode, fsencode
from pathlib import Path
from typing import Any
from urllib.parse import quote_from_bytes

from taintly.baseline import fingerprint
from taintly.evidence_redaction import redact_credential_tokens
from taintly.git_evidence import GitEvidenceError, read_local_git
from taintly.models import AuditReport, Finding, Severity
from taintly.reporters._encoding import strip_terminal_controls
from taintly.reporters.text import INVENTORY_RULE_IDS, _security_findings
from taintly.source_inventory import engine_error_message


def _finding_sort_key(f: Any) -> tuple[str, int, str, str, str]:
    """Deterministic, content-derived ordering for findings in machine-readable
    output (SARIF/JSON), so byte-identical input yields byte-identical output
    and GHAS/GitLab dashboards don't churn on incidental reordering."""
    return (
        f.file or "",
        f.line or 0,
        f.rule_id or "",
        (f.snippet or "")[:200],
        f.description if f._source_acquisition_issue else "",
    )


_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_TOOL_NAME = "taintly"
_TOOL_URI = "https://github.com/Nellur35/taintly"
_TOOL_VERSION: str | None = None


def _tool_version() -> str:
    """Resolve the version on SARIF rendering, retaining reporter overrides."""
    global _TOOL_VERSION
    if _TOOL_VERSION is None:
        from taintly import __version__

        _TOOL_VERSION = __version__
    return _TOOL_VERSION


# These rules have reviewed multiline help. Legacy examples can assume a shell
# that stops on failure, so publishing their tails requires separate review.
_FULL_HELP_RULES = frozenset({"AI-GH-021", "SEC2-GH-004"})


def _remediation_text(rule_id: str, guidance: str) -> str:
    if rule_id not in _FULL_HELP_RULES:
        guidance = guidance.partition("\n")[0]
    plain = "\n".join(strip_terminal_controls(line) for line in guidance.split("\n"))
    return redact_credential_tokens(plain) if plain.strip() else ""


def _build_rules(
    findings: list[Finding], shared_remediation: dict[str, str | None]
) -> list[dict[str, Any]]:
    """Build the SARIF rules array from unique findings (caller passes a
    deterministically-sorted list so the rules array order is stable)."""
    seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.rule_id in seen:
            continue
        rule = {
            "id": f.rule_id,
            "name": f.rule_id.replace("-", "_"),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.description},
            "defaultConfiguration": {
                "level": _LEVEL_MAP.get(f.severity, "warning"),
            },
            "properties": {
                "tags": (
                    ([f.owasp_cicd] if f.owasp_cicd else [])
                    + [f"STRIDE:{c}" for c in (f.stride or [])]
                ),
                "severity": f.severity.value,
                "threat_narrative": "" if f._path_threat_narrative else f.threat_narrative or "",
                "incidents": f.incidents or [],
            },
        }
        if f.reference:
            rule["helpUri"] = f.reference
        if guidance := shared_remediation[f.rule_id]:
            rule["help"] = {"text": guidance}
        seen[f.rule_id] = rule
    return list(seen.values())


def _source_root(repo_path: str) -> Path | None:
    """Use an established checkout root without changing the scan or baseline scope."""
    scope = Path(repo_path)
    if not scope.is_absolute() or ".." in scope.parts:
        return None
    try:
        if scope.resolve() != scope:
            return None
        for parent in (scope, *scope.parents):
            if (parent / ".git").exists():
                top = read_local_git(scope, "rev-parse", "--show-toplevel").rstrip(b"\r\n")
                return parent if Path(fsdecode(top)) == parent else None
    except (GitEvidenceError, OSError, RuntimeError):
        return None
    # A standalone scan directory does not establish a repository base.
    return None


def _artifact_location(root: Path | None, filepath: str) -> dict[str, str]:
    path = Path(filepath)
    if root is not None and ".." not in path.parts and path != root and path.is_relative_to(root):
        try:
            if path.resolve() == path:
                relative = path.relative_to(root).as_posix()
                filepath = quote_from_bytes(fsencode(relative), safe="/")
        except (OSError, RuntimeError, UnicodeError):
            pass  # Keep an unresolved location as originally reported.
    return {"uri": filepath, "uriBaseId": "%SRCROOT%"}


def _build_notifications(
    report: AuditReport, artifact_locations: dict[str, dict[str, str]]
) -> list[dict[str, Any]]:
    """Mirror ENGINE-ERR findings into SARIF tool-execution notifications.

    Per SARIF 2.1.0 §3.58, runtime events the tool itself raises (file
    unreadable, regex skipped, rule crashed) belong in
    ``invocations[*].toolExecutionNotifications`` — not in ``results``,
    which are reserved for findings about the analysed code.  We mirror
    rather than move so existing GitHub Advanced Security / GitLab
    dashboards that already show ENGINE-ERR as a SARIF result keep
    working.
    """
    out: list[dict[str, Any]] = []
    for f in sorted(report.engine_errors(), key=_finding_sort_key):
        message = engine_error_message(f)
        if f._pattern_analysis_incomplete:
            # Carry the same bounded explanation as the mirrored SARIF result.
            message = f"{message}: {f.description[:1000]}"
        out.append(
            {
                "level": _LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": message},
                "descriptor": {"id": f.rule_id},
                "locations": [
                    {
                        "physicalLocation": {"artifactLocation": artifact_locations[f.file]},
                    }
                ]
                if f.file
                else [],
            }
        )
    return out


def format_sarif(report: AuditReport) -> str:
    # Sort once up front so the rules array, results, and artifacts are all
    # emitted in a stable, content-derived order — byte-identical across runs.
    findings = sorted(report.findings, key=_finding_sort_key)
    # A rule descriptor is shared by its results. Context-specific guidance
    # belongs to the finding that produced it.
    remediation = [_remediation_text(f.rule_id, f.remediation) for f in findings]
    shared_remediation: dict[str, str | None] = {}
    for f, guidance in zip(findings, remediation, strict=True):
        if shared_remediation.setdefault(f.rule_id, guidance) != guidance:
            shared_remediation[f.rule_id] = None
    rules = _build_rules(findings, shared_remediation)
    root = _source_root(report.repo_path) if findings else None
    artifact_locations = {
        filepath: _artifact_location(root, filepath)
        for filepath in dict.fromkeys(f.file for f in findings)
    }

    results = []
    for f, guidance in zip(findings, remediation, strict=True):
        # v2 reporting metadata travels in SARIF "properties" — GitHub and
        # GitLab both preserve unknown properties and surface them in
        # their dashboards so integrations can filter/group on these
        # without needing tool-specific knowledge.
        properties: dict[str, Any] = {}
        if f._path_threat_narrative:
            properties["threat_narrative"] = f.threat_narrative
        if f.finding_family:
            properties["finding_family"] = f.finding_family
        if f.confidence:
            properties["confidence"] = f.confidence
        if f.exploitability:
            properties["exploitability"] = f.exploitability
        if f.review_needed:
            properties["review_needed"] = True
        if f.context_notes:
            properties["context_notes"] = f.context_notes
        if f.context_tags:
            properties["context_tags"] = f.context_tags
        if f.triage_needed:
            properties["triage_needed"] = True
        if f.suppression_reason:
            properties["suppression_reason"] = f.suppression_reason
        if f.calibration_reason:
            properties["calibration_reason"] = f.calibration_reason
        if shared_remediation[f.rule_id] is None and guidance:
            properties["remediation"] = guidance

        # Inventory items (third-party CI surface area to review
        # periodically) get SARIF ``kind: "review"`` so dashboards
        # that distinguish review-tracked items from active findings
        # can group them automatically.  The ``taintly_kind`` property
        # is an explicit redundant signal for tool-specific filtering.
        is_inventory = f.rule_id in INVENTORY_RULE_IDS
        if is_inventory:
            properties["taintly_kind"] = "inventory"

        # SARIF `result` objects are heterogeneously nested (message,
        # locations array of physical/logical location trees, optional
        # properties/fixes). Explicit `Any` values let mypy track the
        # subsequent subscript-assignment below.
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _LEVEL_MAP.get(f.severity, "warning"),
            "message": {"text": f.description[:1000]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": artifact_locations[f.file],
                        "region": {
                            "startLine": max(f.line, 1),
                        },
                    },
                }
            ],
        }
        # Stable cross-run identity for GHAS / GitLab dashboard dedup; the
        # line number is excluded by design (see baseline.fingerprint), so a
        # finding that drifts lines keeps the same fingerprint.
        snippet = f.report_snippet()
        if snippet == f.snippet:
            identity = fingerprint(f, report.repo_path)
            if f._source_acquisition_issue:
                # Same producer file, rule and empty code preview may still
                # denote two distinct unavailable includes or limits.
                identity = hashlib.sha256(
                    f"{identity}|{f.description}".encode("utf-8", errors="replace")
                ).hexdigest()
            result["partialFingerprints"] = {"taintlyFingerprintV1": identity}
        if is_inventory:
            result["kind"] = "review"
        if snippet:
            result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
                "text": snippet[:500]
            }
        if properties:
            result["properties"] = properties
        results.append(result)

    # Top-level summary mirrors the JSON reporter's findings/inventory
    # split so SARIF consumers (dashboards, aggregators) can show the
    # two counts without enumerating ``results`` themselves.  Tool-
    # specific properties on the run are preserved by both GitHub
    # Advanced Security and GitLab's security dashboard.
    findings_count = sum(1 for f in report.findings if f.rule_id not in INVENTORY_RULE_IDS)
    inventory_count = sum(1 for f in report.findings if f.rule_id in INVENTORY_RULE_IDS)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL_NAME,
                        "version": _tool_version(),
                        "informationUri": _TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "artifacts": [
                    {"location": location}
                    for location in {
                        item["uri"]: item for item in artifact_locations.values()
                    }.values()
                ],
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": _build_notifications(
                            report, artifact_locations
                        ),
                    }
                ],
                "properties": {
                    "findings_count": findings_count,
                    "inventory_count": inventory_count,
                    "security_findings_count": len(_security_findings(report.findings)),
                    "engine_error_count": len(report.engine_errors()),
                    "coverage_status": report.semantic_coverage_status(),
                },
            }
        ],
    }

    return json.dumps(sarif, indent=2)


def format_sarif_reports(reports: list[AuditReport]) -> str:
    """Render multiple reports as one SARIF document with one run each."""
    if not reports:
        raise ValueError("at least one report is required")

    documents = [json.loads(format_sarif(report)) for report in reports]
    document = documents[0]
    document["runs"] = [run for item in documents for run in item["runs"]]
    return json.dumps(document, indent=2)
