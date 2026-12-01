"""Source ownership and value limits for checkout depth findings."""

from pathlib import Path

import pytest

from taintly.engine import scan_file
from taintly.rules.github.checkout_depth import RULES
from taintly.testing.mutations import mutate_quote_swap

CHOICE = "github.event_name == 'schedule' && 0 || 1"
HEADER = 'on:\n  push:\n  schedule:\n    - cron: "0 9 * * 1"\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n'


def scan_steps(tmp_path: Path, steps: str):
    workflow = tmp_path / ".github" / "workflows" / "scan.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(HEADER + steps, encoding="utf-8")
    return scan_file(str(workflow), RULES)


def depth_step(expression: str) -> str:
    return (
        "      - uses: actions/checkout@v6\n"
        "        with:\n"
        f"          fetch-depth: ${{{{ {expression} }}}}\n"
    )


@pytest.mark.parametrize(
    ("steps", "line"),
    [
        (depth_step(CHOICE), 3),
        (
            f"      - {{uses: actions/checkout@v6, with: {{'fetch-depth': \"${{{{ {CHOICE} }}}}\"}}}}\n",
            1,
        ),
        (depth_step("'schedule' == GITHUB['event_name'] && (-0) || '1'"), 3),
    ],
)
def test_reports_same_effective_depth_for_supported_spellings(tmp_path, steps, line):
    (finding,) = scan_steps(tmp_path, steps)
    assert (finding.rule_id, finding.line) == ("SEC10-GH-017", HEADER.count("\n") + line)
    assert finding.severity.value == "INFO"
    assert "fetch-depth" in finding.snippet
    assert "fetch-depth resolves to 1 if the checkout runs." in finding.context_notes


@pytest.mark.parametrize(
    "steps",
    [
        depth_step("github.event_name == 'schedule' && '0' || '1'"),
        depth_step("github.event_name == 'schedule' && 0 || '0'"),
        depth_step("vars.CHECKOUT_DEPTH"),
        "      - uses: actions/checkout@v6\n        with: {fetch-depth: 1}\n",
        depth_step(CHOICE).replace("actions/checkout@v6", "other/checkout@v6"),
        f"""      - uses: actions/checkout@v6
      - uses: other/action@v1
        with:
          fetch-depth: ${{{{ {CHOICE} }}}}
""",
        f"""      - run: |
          cat <<'EOF'
          uses: actions/checkout@v6
          with:
            fetch-depth: ${{{{ {CHOICE} }}}}
          EOF
""",
    ],
)
def test_preserves_negative_controls(tmp_path, steps):
    assert scan_steps(tmp_path, steps) == []


def test_unresolved_fallback_has_coverage_diagnostic(tmp_path):
    (finding,) = scan_steps(tmp_path, depth_step(CHOICE.removesuffix("1") + "vars.CHECKOUT_DEPTH"))
    assert finding.rule_id == "ENGINE-ERR"
    assert "numeric zero is discarded" in finding.description
    assert "fallback" in finding.description


def test_duplicate_owners_carry_no_effective_depth_claim(tmp_path):
    steps = depth_step(CHOICE) + "          fetch-depth: 0\n"
    (finding,) = scan_steps(tmp_path, steps)
    assert finding.rule_id == "ENGINE-ERR"
    assert "ownership is ambiguous" in finding.description


def test_quote_mutation_rejects_invalid_expression_and_retains_valid_yaml(tmp_path):
    steps = depth_step(CHOICE)
    source = HEADER + steps
    invalid = source.replace("'schedule'", '"schedule"')
    yaml_only = source.replace('"0 9 * * 1"', "'0 9 * * 1'")
    mutants = mutate_quote_swap(source)
    assert invalid not in mutants
    assert yaml_only in mutants
    assert not scan_steps(tmp_path, steps.replace("'schedule'", '"schedule"'))


def test_a_proven_depth_survives_an_unresolved_sibling(tmp_path):
    findings = scan_steps(
        tmp_path, depth_step(CHOICE) + depth_step(CHOICE.removesuffix("1") + "vars.CHECKOUT_DEPTH")
    )
    assert {finding.rule_id for finding in findings} == {"SEC10-GH-017", "ENGINE-ERR"}
    assert len(findings) == 2
