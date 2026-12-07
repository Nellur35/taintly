"""SARIF 2.1.0 schema-conformance gate (Domain 6 / §8.3 serialization).

taintly emits SARIF that GitHub Advanced Security ingests — a serialization
contract.  The existing reporter tests assert individual fields and pin a
snapshot, but neither proves the document *conforms to the SARIF schema*:
a structural violation in an unchecked region would ship green and GHAS
would silently discard the run (the tool looks like it ran, but no findings
reach the security tab).  This gate closes that hole.

Uses an embedded minimal subset of the 2.1.0 schema covering the structural
invariants GHAS actually requires to ingest a run — self-contained, so no
schema file needs vendoring or fetching.  Degrades safely (skips) if
``jsonschema`` is not installed.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from taintly.reporters.sarif import format_sarif

_SARIF_210_MINIMAL_SCHEMA = {
    "type": "object",
    "required": ["version", "runs"],
    "properties": {
        "version": {"const": "2.1.0"},
        "$schema": {"type": "string"},
        "runs": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["tool", "results"],
                "properties": {
                    "tool": {
                        "type": "object",
                        "required": ["driver"],
                        "properties": {
                            "driver": {
                                "type": "object",
                                "required": ["name", "rules"],
                                "properties": {
                                    "name": {"type": "string"},
                                    "version": {"type": "string"},
                                    "rules": {"type": "array"},
                                },
                            }
                        },
                    },
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["ruleId", "message", "locations"],
                            "properties": {
                                "ruleId": {"type": "string"},
                                "level": {"enum": ["none", "note", "warning", "error"]},
                                "message": {"type": "object", "required": ["text"]},
                                "locations": {"type": "array", "minItems": 1},
                            },
                        },
                    },
                },
            },
        },
    },
}


def test_sarif_conforms_to_2_1_0_schema(one_report):
    """Emitted SARIF must validate against the 2.1.0 schema, not merely
    carry the right field values."""
    jsonschema = pytest.importorskip("jsonschema")
    sarif = json.loads(format_sarif(one_report))
    jsonschema.validate(instance=sarif, schema=_SARIF_210_MINIMAL_SCHEMA)


def test_empty_report_sarif_conforms(empty_report):
    """An empty run (zero findings) must still be schema-valid — GHAS
    rejects a malformed empty document the same as a populated one."""
    jsonschema = pytest.importorskip("jsonschema")
    sarif = json.loads(format_sarif(empty_report))
    jsonschema.validate(instance=sarif, schema=_SARIF_210_MINIMAL_SCHEMA)


def test_sarif_results_locations_are_well_formed(one_report):
    """Every result needs at least one location — the part GHAS uses to
    attach a finding to a file. A result with an empty locations array is
    silently dropped."""
    sarif = json.loads(format_sarif(one_report))
    for result in sarif["runs"][0]["results"]:
        assert result.get("locations"), f"result {result.get('ruleId')} has no locations"


def test_sarif_shared_remediation_preserves_safe_multiline_help(one_report):
    finding = one_report.findings[0]
    finding.rule_id = "SEC2-GH-004"
    placeholder = "${{ secrets.REGISTRY_PASSWORD }}"
    token = "ghp_" + "x" * 36
    finding.remediation = (
        f"Use a secret reference:\n\n    password: {placeholder}\n"
        f"Rotate the previous token \x1b[31m{token}\x1b[0m."
    )
    one_report.add(replace(finding, line=finding.line + 1))

    run = json.loads(format_sarif(one_report))["runs"][0]

    assert run["tool"]["driver"]["rules"][0]["help"]["text"] == (
        f"Use a secret reference:\n\n    password: {placeholder}\n"
        "Rotate the previous token [REDACTED]."
    )
    assert all("remediation" not in result.get("properties", {}) for result in run["results"])


def test_sarif_different_remediation_stays_with_each_result(one_report):
    finding = one_report.findings[0]
    finding.rule_id = "AI-GH-021"
    finding.remediation = "Review the existing job.\nVerify its runtime configuration."
    one_report.add(replace(finding, file="other.yml", remediation="Pin the selected artifact."))
    one_report.add(replace(finding, file="missing.yml", remediation=""))

    run = json.loads(format_sarif(one_report))["runs"][0]

    assert "help" not in run["tool"]["driver"]["rules"][0]
    actual = {
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: result.get(
            "properties", {}
        ).get("remediation")
        for result in run["results"]
    }
    assert actual == {
        finding.file: finding.remediation,
        "other.yml": "Pin the selected artifact.",
        "missing.yml": None,
    }


def test_sarif_legacy_rule_keeps_the_first_line_in_shared_and_result_help(one_report):
    finding = one_report.findings[0]
    finding.rule_id = "SEC9-GH-006"
    finding.remediation = "Verify the checksum first.\nLegacy shell example."
    one_report.add(
        replace(
            finding,
            file="same.yml",
            remediation="Verify the checksum first.\nAnother legacy example.",
        )
    )
    scan = json.loads(format_sarif(one_report))["runs"][0]
    assert scan["tool"]["driver"]["rules"][0]["help"]["text"] == "Verify the checksum first."

    one_report.add(
        replace(finding, file="other.yml", remediation="Use a pinned artifact.\nLegacy detail.")
    )
    scan = json.loads(format_sarif(one_report))["runs"][0]
    assert "help" not in scan["tool"]["driver"]["rules"][0]
    assert {row["properties"]["remediation"] for row in scan["results"]} == {
        "Verify the checksum first.",
        "Use a pinned artifact.",
    }


def test_schema_gate_actually_rejects_malformed_sarif():
    """Guard the guard: a structurally-invalid SARIF must fail validation,
    proving the gate has teeth (not a no-op schema)."""
    jsonschema = pytest.importorskip("jsonschema")
    broken = {"version": "2.1.0", "runs": [{"tool": {}}]}  # missing driver + results
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=broken, schema=_SARIF_210_MINIMAL_SCHEMA)
