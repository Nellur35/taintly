"""Core scanning engine — loads rules, applies patterns, produces findings."""

from __future__ import annotations

import glob
import math
import os
import re
import time
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .agentguards import AgentGuardIndex
from .evidence_redaction import redact_snippet
from .families import classify_rule, default_confidence, default_review_needed
from .gitlabguard import (
    GitLabContext,
    detect_gitlab_context,
    find_dead_gitlab_job_ranges,
    is_pipeline_whole_dead,
)
from .ingestion.gitlab_registry_job import GitLabRegistryJob, RegistryJobError
from .jenkinsguard import (
    JenkinsContext,
    find_dead_jenkins_stage_ranges,
    is_jenkinsfile_whole_dead,
)
from .models import (
    _CHUNK_COVERAGE_CEILING,
    _MAX_SAFE_TEXT_LEN,
    AuditReport,
    EvidenceTrace,
    Finding,
    IncompletePatternMatches,
    Platform,
    Rule,
    Severity,
    _regex_search_coverage_incomplete,
    _reset_regex_search_coverage,
    scan_session,
)
from .parsers.anchor_expander import expand_anchors
from .parsers.segmentation import for_each_job, job_at_line
from .path_safety import is_within_repo, iter_files_within_repo, resolve_local_include
from .pse_enrichment import enrich_pse_findings
from .source_inventory import SourceInventory, SourceIssue
from .staticguard import WorkflowContext as StaticGuardContext
from .staticguard import (
    detect_github_workflow_context,
    find_dead_line_ranges,
    is_workflow_whole_dead,
)
from .workflow_context import (
    HARDEN_RUNNER_TEMPERED_FAMILIES,
    analyze_job_contexts,
    compute_exploitability,
)
from .workflow_context import analyze as analyze_workflow
from .workflow_corpus import (
    CorpusAnalysisGap,
    CorpusEvidence,
    CorpusPattern,
    WorkflowSummary,
    build_corpus,
    is_fork_reachable,
)


def _qualify_shell_use(finding: Finding, evidence: object, content: str) -> None:
    """Apply one source-bound shell-role interpretation after context calibration."""
    from .shell_use import (
        NonemptyParameterDefault,
        ShellUse,
        ShellUseEvidence,
        _valid_nonempty_parameter_default,
        validate_shell_use,
    )

    witness = evidence if isinstance(evidence, ShellUseEvidence) else None
    validated = witness is not None and validate_shell_use(
        witness, content, finding.file, finding.line
    )
    if (
        witness is not None
        and not validated
        and _valid_nonempty_parameter_default(witness.parameter_default)
    ):
        # Conditional claims are surfaced only after exact source revalidation.
        # Keep any independent owner/ambiguity notes from the occurrence context.
        unvalidated_condition_note = cast(
            "NonemptyParameterDefault", witness.parameter_default
        ).note
        finding.context_notes[:] = [
            note for note in finding.context_notes if note != unvalidated_condition_note
        ]
    if witness is not None and validated:
        finding._shell_use = witness
        disposition = witness.disposition
    else:
        finding._shell_use = None
        disposition = ShellUse.UNKNOWN
    condition_note = (
        cast("NonemptyParameterDefault", witness.parameter_default).note
        if witness is not None
        and validated
        and _valid_nonempty_parameter_default(witness.parameter_default)
        else None
    )
    if condition_note is not None and condition_note not in finding.context_notes:
        finding.context_notes.append(condition_note)
    if disposition is ShellUse.CODE:
        finding.context_notes.append(
            "Supported configured shell code use is bound to this source path; "
            "actual triggering, successful execution and effective credentials are unverified."
        )
        finding.context_tags.append("shell-use-code")
        if condition_note is not None:
            finding.review_needed = True
            finding.description += " " + condition_note
            finding.threat_narrative += " " + condition_note
            finding.remediation += " Review the set-and-nonempty condition separately."
        return

    finding.review_needed = True
    finding.confidence = (
        "medium" if disposition is ShellUse.DATA and finding.rule_id != "TAINT-GH-012" else "low"
    )
    if finding.exploitability == "high":
        finding.exploitability = "medium"
    if finding.severity in {Severity.CRITICAL, Severity.HIGH}:
        finding.severity = Severity.MEDIUM
    finding.context_tags.append("shell-use-" + disposition.value)
    if disposition is ShellUse.DATA:
        finding.title = "Untrusted workflow value reaches shell data use (review)"
        finding.description = (
            "This source path reaches an ordinary argument or assignment under the supported "
            "configured shell profile. Parameter expansion does not recursively execute "
            "shell syntax contained in the value. This is not sanitization: word splitting, "
            "globbing, option handling and later consumers may still require review."
        )
        finding.threat_narrative = (
            "The tracked value is used as data at this command. No code-bearing role is "
            "established here. Later use and runtime bindings remain outside this bounded proof."
        )
        finding.calibration_reason = (
            "Source-bound ordinary shell data use; execution is not established."
        )
    else:
        finding.title = "Untrusted workflow value reaches unresolved shell consumption (review)"
        finding.description = (
            "A tracked source reaches a shell command, but its exact code or data role "
            "cannot be established under the supported ownership, shell and syntax profile. "
            "The candidate remains visible for review; quoting and privileged context "
            "do not resolve that uncertainty."
        )
        finding.threat_narrative = (
            "Check the exact source, configured shell, command role and downstream consumer. "
            "Unsupported semantics do not establish safety or confirmed execution. "
            "Event reachability and credential availability need separate evidence."
        )
        finding.calibration_reason = (
            "Shell consumption is unresolved under the bounded source profile."
        )
    finding.remediation = (
        "Pass untrusted values through an environment variable and consume them as quoted "
        "data with a literal format, for example printf '%s\\n' \"$VALUE\". "
        "Keep them out of command position, eval, interpreter code operands and interpreter stdin. "
        "Review downstream option parsing, splitting/globbing, configured shell and runtime bindings. "
        "For workflow inputs, separately verify who can supply the caller's value."
    )
    if finding.rule_id == "TAINT-GH-012":
        finding.remediation = (
            "Inspect how the receiving command interprets the tracked argument, including "
            "whether it can treat the value as an option or pass it to a code interpreter. "
            "Verify the configured shell and exact command implementation. Use the receiver's "
            "documented validation or encoding where its input format requires it."
        )
    if witness is not None and validated and witness.script_argument:
        finding.title = "Untrusted workflow value reaches a Deno script argument (review)"
        finding.description = (
            "In the configured command, the environment value occupies one quoted argument "
            "after the fixed script operand. Deno exposes script arguments through Deno.args."
        )
        finding.threat_narrative = (
            "The tracked value reaches the script as argument data at this boundary. "
            "The loaded script's identity and its interpretation of the argument remain "
            "outside this proof."
        )
        finding.remediation = (
            "Keep the value in a quoted environment argument. Pin the remote script to a "
            "reviewed revision and inspect how it handles the argument before trusting the "
            "result."
        )
        finding.incidents = []
        finding.reference = "https://docs.deno.com/runtime/run/#passing-script-arguments"
        finding.calibration_reason = (
            "Source-bound Deno argument; downstream behavior is unresolved."
        )
    if condition_note is not None:
        finding.description += " " + condition_note
        finding.threat_narrative += " " + condition_note
        finding.remediation += " Review the set-and-nonempty condition separately."
    finding.context_notes.append(finding.calibration_reason)


# Hygiene families that ``classify_rule`` falls back to from broad OWASP
# categories (CICD-SEC-1 → resource_controls, CICD-SEC-10 → logging_visibility).
# ``compute_exploitability`` scores these "low" unconditionally, so a
# CRITICAL/HIGH rule with no explicit ``finding_family`` that lands here by
# fallback gets its exploitability silently rewritten to a hygiene tier — the
# severity-floor below guards exactly that mismatch.
_HYGIENE_FALLBACK_FAMILIES = frozenset({"resource_controls", "logging_visibility"})

# ---------------------------------------------------------------------------
# Inline suppression
# ---------------------------------------------------------------------------

_SUPPRESS_GENERIC = re.compile(r"#\s*taintly:\s*ignore\s*$", re.IGNORECASE)
_SUPPRESS_SPECIFIC = re.compile(r"#\s*taintly:\s*ignore\[([^\]]+)\]", re.IGNORECASE)


# Rules whose finding describes a project-level setting rather than a
# per-file pattern.  Firing them once per workflow file in a multi-file
# repo is noise — the underlying configuration is the same regardless
# of how many YAML files exist.  ``_dedupe_project_scope`` keeps only
# the first occurrence (lowest file path) per scan so the report
# surfaces the issue exactly once.
#
# SEC10-GL-002 was removed from this set: it was rescoped from an
# always-firing "verify your project visibility" reminder (which misfired
# on every GitLab file) to a per-job OIDC-token-logged pattern, so each
# finding is now a distinct in-YAML leak — not one shared project setting —
# and must NOT be collapsed.
_PROJECT_SCOPE_RULES: frozenset[str] = frozenset(
    {
        # AI-GH-036 fires per workflow file when the repo contains an
        # agent-instruction file (CLAUDE.md, .cursorrules, AGENTS.md, …).
        # The presence is a repo-root property, not a workflow property,
        # so the per-file fan-out is noise.  Project-scope dedup keeps
        # the first occurrence per scan.
        "AI-GH-036",
        # AI-GH-039 reads the agent-instruction file's *content* at
        # repo-root scope and fires on directive×mutable-remote-ref.
        # Same dedup rationale as AI-GH-036 — the underlying state is
        # repo-content, not workflow-content, so per-file fan-out is
        # noise.  AI-GH-037 / AI-GH-038 are step-scoped and stay
        # off this list.
        "AI-GH-039",
    }
)


def _qualify_gitlab_shell_use(finding: Finding, evidence: object, content: str) -> None:
    """Apply only revalidated GitLab shallow-shell role evidence."""
    from .rules.gitlab.shell_role import (
        GitLabShellEvidence,
        GitLabShellRole,
        validate_gitlab_shallow_use,
    )

    witness = evidence if isinstance(evidence, GitLabShellEvidence) else None
    validated = witness is not None and validate_gitlab_shallow_use(
        witness, content, finding.file, finding.line
    )
    role = witness.role if validated and witness is not None else GitLabShellRole.UNKNOWN

    finding.review_needed = True
    if role is GitLabShellRole.CODE:
        finding.confidence = "high"
        finding.context_notes.append(
            "This occurrence matches the bounded conditional POSIX shell code profile. "
            "Actual runner shell, trigger execution, variable availability, token issuance, "
            "and effective permissions are unverified."
        )
        finding.context_tags.append("gitlab-shell-role-code")
        return

    finding.severity = Severity.MEDIUM
    finding.confidence = "medium" if role is GitLabShellRole.DATA else "low"
    if finding.exploitability == "high":
        finding.exploitability = "medium"
    finding.context_tags.append("gitlab-shell-role-" + role.value)
    if role is GitLabShellRole.DATA:
        finding.title = "Untrusted GitLab CI value reaches a shell data argument (review)"
        finding.description = (
            "The tracked CI value reaches an ordinary printf argument in this bounded "
            "profile. POSIX parameter expansion does not recursively parse shell syntax "
            "inside the value. Word splitting, globbing, options, later consumers, and "
            "the actual runner configuration remain outside this proof."
        )
        finding.threat_narrative = (
            "This occurrence uses the tracked value as command data under the conditional "
            "POSIX profile. It does not establish code execution; later consumers and "
            "runtime bindings need separate review."
        )
        finding.calibration_reason = (
            "Validated ordinary shell argument role; code use is not established."
        )
        finding.remediation = (
            "Keep untrusted values as data and review downstream consumers, option handling, "
            "word splitting, and globbing. Quoting does not make later eval or interpreter "
            "consumption safe."
        )
        finding.context_notes.append(
            "Validated data role under the conditional POSIX shell profile; runtime behavior "
            "and downstream use are unverified."
        )
        return

    finding.title = "Possible GitLab CI source-to-script candidate (review)"
    finding.description = (
        "This is a possible source-to-script candidate. The effective variable binding, "
        "unique source/job/item ownership, or shell command role is not established. "
        "Inheritance, workflow/job/matrix overrides, and earlier shell writes can change "
        "the binding. This UNKNOWN result proves neither safety nor execution."
    )
    finding.threat_narrative = (
        "The displayed provenance is a candidate, not proof that the tainted value is the "
        "effective value at this script item. Review variable inheritance and overrides, "
        "earlier shell items, command role and downstream consumer. Trigger execution, "
        "runner configuration and credential availability require separate evidence."
    )
    finding.calibration_reason = "Effective binding, source ownership or shell role is unresolved; neither code nor data is established."
    finding.remediation = (
        "Use a supported, explicit data-handling pattern and review any eval or interpreter "
        "consumer. Resolve the source and job ownership before drawing a code-execution conclusion."
    )
    finding.context_notes.append(
        "Shell role is unknown under the bounded GitLab profile; execution and safety are both unverified."
    )


def _qualify_gitlab_dotenv_use(finding: Finding, evidence: object, content: str) -> None:
    from .rules.gitlab.shell_role import (
        GitLabDotenvUse,
        GitLabShellRole,
        validate_gitlab_dotenv_use,
    )

    finding.review_needed = True
    role = GitLabShellRole.UNKNOWN
    if isinstance(evidence, GitLabDotenvUse) and validate_gitlab_dotenv_use(
        evidence, content, finding.file, finding.line
    ):
        role = evidence.role
        finding.context_notes.append(
            f"Configured consumer at line {finding.line} in job {evidence.owner_path[0]!r}."
        )
    finding.context_tags.append("gitlab-dotenv-role-" + role.value)
    if role is GitLabShellRole.DATA:
        finding.severity = Severity.MEDIUM
        finding.confidence = "medium"
        if finding.exploitability == "high":
            finding.exploitability = "medium"
        finding.title = "GitLab dotenv value can select a package URL path (review)"
        finding.context_notes.append(
            "The selected value is part of the quoted package URL argument. The "
            "job-token header is a separate operand and ordinary POSIX expansion "
            "does not reinterpret this argument as shell code."
        )
        finding.calibration_reason = "The configured consumer uses the value as destination data."
    elif role is GitLabShellRole.CODE:
        finding.title = "GitLab dotenv value may reach interpreter program input"
        finding.context_notes.append(
            "The configured interpreter form consumes the selected value as program input."
        )
    else:
        finding.context_notes.append(
            "The configured command role is unresolved in the supported profile."
        )
    finding.context_notes.append(
        "Effective includes, runner command identity, dotenv binding, execution "
        "and publication authority remain unverified."
    )


def _dedupe_project_scope(findings: list[Finding]) -> list[Finding]:
    """Keep only the first finding per project-scope rule_id.

    Project-scope rules describe one underlying configuration that is
    shared across every workflow file in the project.  Reporting them
    per file inflates the noise without adding signal.
    """
    seen_project_scope: set[str] = set()
    deduped: list[Finding] = []
    for f in findings:
        if f.rule_id in _PROJECT_SCOPE_RULES:
            if f.rule_id in seen_project_scope:
                continue
            seen_project_scope.add(f.rule_id)
        deduped.append(f)
    return deduped


def _dedupe_supersedes(findings: list[Finding], rules: list[Rule]) -> list[Finding]:
    """Drop findings whose rule_id is superseded by another rule that
    also fires on the same ``(file, line)``.

    Each rule may declare ``supersedes: list[str]`` naming rule IDs
    whose findings should be suppressed when this rule also fires on
    the same source location.  This collapses the canonical "one
    underlying bug, multiple overlapping rules" noise — e.g. a
    Jenkins ``sh "echo ${env.CHANGE_TITLE}"`` line that triggers
    TAINT-JK-001 CRITICAL + SEC4-JK-002 HIGH + SEC4-JK-005 HIGH +
    SEC4-JK-008 MEDIUM is reduced to just the CRITICAL.

    No-op when no rule in the pack declares ``supersedes``.  The
    relationship is strict: only declare it when every shape the
    superseded rule detects is also detected by the superseding rule
    — otherwise we silently drop real coverage.

    Conflicting declarations cannot establish specificity. Preserve every
    member of a cycle formed by rules firing at that same location, including
    self-supersession; keep ordinary direct-edge suppression elsewhere.
    """
    # Build a lookup: superseded_id -> set of rule IDs that supersede it.
    superseded_by: dict[str, set[str]] = {}
    for rule in rules:
        for child_id in rule.supersedes:
            superseded_by.setdefault(child_id, set()).add(rule.id)

    if not superseded_by:
        return findings

    # Index which rule IDs fire on each (file, line).
    rules_at_loc: dict[tuple[str, int], set[str]] = {}
    for f in findings:
        rules_at_loc.setdefault((f.file, f.line), set()).add(f.rule_id)

    cycle_status: dict[tuple[str, int, str], bool] = {}
    kept: list[Finding] = []
    for f in findings:
        supersedors = superseded_by.get(f.rule_id)
        active = rules_at_loc[(f.file, f.line)]
        if supersedors and supersedors & active:
            key = (f.file, f.line, f.rule_id)
            if key not in cycle_status:
                # Follow incoming edges only through rules at this location.
                # Returning to this rule proves a conflicting cycle. Iteration
                # avoids recursion limits for caller-supplied rule lists.
                pending = list(supersedors & active)
                seen: set[str] = set()
                cycle_status[key] = False
                while pending:
                    current = pending.pop()
                    if current == f.rule_id:
                        cycle_status[key] = True
                        break
                    if current not in seen:
                        seen.add(current)
                        pending.extend(superseded_by.get(current, set()) & active - seen)
            if not cycle_status[key]:
                # An unambiguous superseding rule fired on the same line.
                continue
        kept.append(f)
    return kept


def _is_suppressed(line: str, rule_id: str) -> bool:
    """Return True if the line carries a taintly suppression comment for rule_id.

    Supported forms:
      # taintly: ignore                     — suppress all rules on this line
      # taintly: ignore[SEC3-GH-001]        — suppress a specific rule
      # taintly: ignore[SEC3-GH-001,SEC3-GH-002]  — suppress multiple rules

    Optionally also honours foreign-scanner inline-ignore comments
    when the user has opted in via ``--respect-zizmor-ignores``; the
    foreign-format check only runs in that mode so the default
    behaviour stays "taintly's own format only".
    """
    if _SUPPRESS_GENERIC.search(line):
        return True
    m = _SUPPRESS_SPECIFIC.search(line)
    if m:
        suppressed = {s.strip() for s in m.group(1).split(",")}
        if rule_id in suppressed:
            return True
    # Foreign-scanner suppression interop (opt-in).  Late import keeps
    # the default suppression path dependency-free.
    from taintly.suppressions import zizmor_compat

    if zizmor_compat.is_respect_zizmor_ignores_enabled():
        if zizmor_compat.is_zizmor_suppressed(line, rule_id):
            return True
    return False


def _append_incomplete_pattern_diagnostic(
    findings: list[Finding], rule_id: str, filepath: str, reasons: list[str]
) -> None:
    if not reasons:
        return
    joined_reasons = "; ".join(dict.fromkeys(reasons))
    findings.append(
        Finding(
            rule_id="ENGINE-ERR",
            severity=Severity.LOW,
            title=f"Rule {rule_id} returned incomplete pattern results for {filepath}",
            description=(
                "Pattern analysis stopped before full coverage; already-found matches "
                f"are retained. Reasons: {joined_reasons}"
            ),
            file=filepath,
            _pattern_analysis_incomplete=True,
            _pattern_analysis_rule_id=rule_id,
        )
    )


# Anchor-aware suppression: how many lines may a SEC-NN-NNN finding's
# pre-expansion line number drift from its post-expansion equivalent
# while still being recognised as the same match?  Drift comes from
# ``<<: *anchor`` merge-key expansion inlining a multi-line anchor
# body above the SEC line.
#
# Empirical max drift observed in the in-repo corpus is bounded by
# the typical anchor-body height (3-8 lines for permissions blocks,
# 5-15 lines for step-templates).  The tolerance is set generously
# above that to absorb stacked-merge cases (two ``<<: *X`` merges
# in the same file).  ``tests/unit/test_anchor_expansion_tolerance.py``
# pins the threshold against a constructed worst-case anchor with
# known drift; lowering this value without updating that test will
# break suppression on stacked-merge workflows.
_ANCHOR_EXPANSION_LINE_TOLERANCE = 30

# Total wall-clock budget (seconds) for the per-rule scan loop of a SINGLE file.
# Distinct from models._CHUNKED_WALLCLOCK_BUDGET_S, which bounds ONE
# _safe_search_chunked call: this bounds the WHOLE file's rule loop, so a file
# that is individually-cheap-per-rule but expensive in aggregate (O(rules x size)
# on a multi-MB generated pipeline, or a taint-sink-dense file) still terminates.
# Measured worst case at 200 KB is ~7 s for the full GitHub pack, so 30 s only
# trips on genuinely large / pathological input. Overridable via --max-scan-seconds.
_FILE_SCAN_WALLCLOCK_BUDGET_S = 30.0


def validate_scan_seconds(seconds: float | None) -> float:
    """Resolve a finite, nonnegative cooperative rule-loop budget.

    Zero means no rule-loop time. This does not interrupt individual calls
    or establish a deadline for source acquisition or the whole process.
    """
    budget = _FILE_SCAN_WALLCLOCK_BUDGET_S if seconds is None else seconds
    if not math.isfinite(budget) or budget < 0:
        raise ValueError("scan seconds must be finite and nonnegative (zero is allowed)")
    return budget


def _file_read_error(filepath: str, error: Exception) -> Finding:
    return Finding(
        rule_id="ENGINE-ERR",
        severity=Severity.LOW,
        title=f"Could not read file: {error}",
        description=str(error),
        file=filepath,
    )


def scan_file(
    filepath: str,
    rules: list[Rule],
    _content: str | None = None,
    repoctx: StaticGuardContext | None = None,
    gitlabctx: GitLabContext | None = None,
    jenkinsctx: JenkinsContext | None = None,
    max_scan_seconds: float | None = None,
    respect_inline_suppressions: bool = True,
    *,
    local_repository_available: bool = True,
) -> list[Finding]:
    """Scan a single file against a list of rules.

    If _content is provided, use it directly instead of reading from disk.
    filepath is still used for Finding.file attribution.
    Set local_repository_available=False for sources acquired without an
    owned local checkout. Patterns that require local repository evidence
    report incomplete coverage for these sources.
    Set respect_inline_suppressions=False to disregard user-authored inline
    waivers. This does not change semantic guards or caller-applied filters.
    """
    budget = validate_scan_seconds(max_scan_seconds)
    findings = []
    if _content is not None:
        content = _content
        lines = content.splitlines()
    else:
        try:
            with open(filepath, encoding="utf-8", errors="replace") as f:
                content = f.read()
            lines = content.splitlines()
        except Exception as e:
            return [_file_read_error(filepath, e)]

    # Build a lightweight per-file context once, then use it to derive a
    # context-aware exploitability tier for each finding.  The analyzer is
    # pure-regex (see workflow_context.py) so the cost is a few hundred
    # microseconds per file — comfortably below the per-rule scan budget.
    # Surface coverage loss only when a bound prevents full evaluation.
    # The ReDoS length cap in _safe_search
    # skips regex on text > _MAX_SAFE_TEXT_LEN, so file-scope patterns
    # (AbsencePattern, ContextPattern requires) route through
    # _safe_search_chunked, which windows oversize content. Files past
    # _CHUNK_COVERAGE_CEILING receive an up-front warning. Below that ceiling,
    # line-count, line-size or wall-clock bounds can still interrupt a search;
    # the runtime tracker emits a separate ENGINE-ERR after rule evaluation.
    # Exceeding one chunk's size alone does not establish coverage loss.
    # Per-line regex always works (individual YAML lines fit under the cap).
    if len(content) > _CHUNK_COVERAGE_CEILING:
        findings.append(
            Finding(
                rule_id="ENGINE-ERR",
                severity=Severity.LOW,
                title=(
                    f"File size {len(content)} bytes exceeds the chunked-"
                    f"coverage ceiling ({_CHUNK_COVERAGE_CEILING}); file-scope "
                    "rule coverage degraded"
                ),
                description=(
                    "taintly scans oversize files in "
                    f"{_MAX_SAFE_TEXT_LEN}-byte windows up to "
                    f"{_CHUNK_COVERAGE_CEILING} bytes. Beyond that ceiling the "
                    "chunked search stops, so file-scope patterns "
                    "(ContextPattern requires / AbsencePattern) will not "
                    "report matches on this file. Per-line rules still run. "
                    "If this is a legitimate large CI config, split it via "
                    "includes / reusable workflows."
                ),
                file=filepath,
            )
        )

    # File-level CUTOFF disclosure.  StructuralPattern rules emit
    # their own per-rule cutoff markers, but other rule types
    # (RegexPattern, ContextPattern, AbsencePattern) silently no-op
    # on the post-cutoff portion of the file.  Surfacing a single
    # file-level warning ensures the disclosure is visible regardless
    # of which rule types ran, so reviewers know the scan's coverage
    # was bounded by the unparseable construct.  Only YAML files go
    # through the structural reader; Jenkinsfiles use a different
    # path and don't produce CUTOFF events.
    fname = os.path.basename(filepath).lower()
    if fname.endswith((".yml", ".yaml")):
        try:
            from .parsers.structural import EventKind as _EventKind
            from .parsers.structural import walk_workflow as _walk

            for _ev in _walk(filepath, content=content, recover=True):
                if _ev.kind is _EventKind.CUTOFF:
                    # ENGINE-ERR is the documented rule_id for "scanner
                    # processed the file but coverage degraded" -- the
                    # file-size cap above uses the same id for the same
                    # class of non-fatal coverage loss.  The severity-
                    # filter exemption and the ``engine_errors`` accessor
                    # already surface ENGINE-ERR consistently across
                    # JSON / SARIF / text reporters.
                    findings.append(
                        Finding(
                            rule_id="ENGINE-ERR",
                            severity=Severity.LOW,
                            title=(
                                "Structural coverage degraded: file partially "
                                f"unparseable from line {_ev.line}"
                            ),
                            description=(
                                "The structural reader stopped at "
                                f"line {_ev.line} due to an unsupported YAML "
                                "construct.  Per-line rules continue to run "
                                "across the whole file, but rules that depend "
                                "on the structural reader (path-based "
                                "queries, anchor / merge-key resolution, "
                                "step enumeration) cannot evaluate the "
                                "post-cutoff portion of the file.  If the "
                                "construct is intentional, no action needed; "
                                "if it's accidental, fixing the YAML restores "
                                "full coverage."
                            ),
                            file=filepath,
                            line=_ev.line,
                        )
                    )
                    break
        except Exception:  # nosec B110 — defensive; never block the scan path on disclosure failure.
            pass

    wf_ctx = analyze_workflow(content, file=filepath)
    job_contexts = (
        analyze_job_contexts(content, file=filepath)
        if any(rule.platform is Platform.GITHUB for rule in rules)
        else {}
    )
    job_context_ranges = (
        [
            (job.start_line, job.end_line, job_contexts[job.name])
            for job in for_each_job(content)
            if job.name in job_contexts
        ]
        if job_contexts
        else []
    )

    # Anchor-merge expansion: pre-compute lazily so rules that don't
    # opt in pay nothing.  See parsers/anchor_expander for the
    # capability/scope.
    _expanded_cache: dict[str, tuple[str, list[str]]] = {}
    jenkins_lotp_profile = None

    def _get_expanded() -> tuple[str, list[str]]:
        if "v" not in _expanded_cache:
            ec = expand_anchors(content)
            _expanded_cache["v"] = (ec, ec.splitlines())
        return _expanded_cache["v"]

    # Bind ``filepath`` for any WorkflowAwarePattern rule dispatched
    # below.  Other pattern types ignore the contextvar; only
    # WorkflowAwarePattern's PredicateContext consumes it (for
    # caller-graph / repo-root resolution — see TAINT-GH-007).
    from taintly.workflow_aware_pattern import set_pattern_filepath_context

    token_scope: AbstractContextManager[None] = nullcontext()
    if any(rule.platform is Platform.JENKINS for rule in rules):
        from taintly.parsers.jenkinsfile.groovy_lex import tokenize_session

        token_scope = tokenize_session()

    deadline = time.monotonic() + budget
    unevaluated = 0
    _reset_regex_search_coverage()
    with (
        scan_session(),
        token_scope,
        set_pattern_filepath_context(
            filepath, local_repository_available=local_repository_available
        ),
    ):
        for idx, rule in enumerate(rules):
            if time.monotonic() >= deadline:
                unevaluated = len(rules) - idx
                break
            if not local_repository_available and getattr(
                rule.pattern, "requires_local_repository", False
            ):
                _append_incomplete_pattern_diagnostic(
                    findings,
                    rule.id,
                    filepath,
                    [
                        "Repository file evidence is unavailable for this source. "
                        "Scan a local checkout to evaluate this rule."
                    ],
                )
                continue
            incomplete_reasons: list[str] = []

            try:
                # Patterns that need the current path opt in without changing
                # the common (content, lines) interface.
                if hasattr(rule.pattern, "check_with_filepath"):
                    matches = rule.pattern.check_with_filepath(content, lines, filepath)
                else:
                    matches = rule.pattern.check(content, lines)
                if isinstance(matches, IncompletePatternMatches):
                    incomplete_reasons.append(matches.reason)
                # Anchor-aware suppression: if the rule opts in and an
                # anchor expansion would NOT produce the match, treat
                # it as an anchor-mediated false positive.  We never
                # ADD findings via expansion — only suppress.  The
                # tolerance below handles cases where the anchor
                # expansion shifts subsequent line numbers downward.
                if matches and getattr(rule, "anchor_aware", False):
                    expanded_content, expanded_lines = _get_expanded()
                    if expanded_content != content:
                        expanded_matches = rule.pattern.check(expanded_content, expanded_lines)
                        if isinstance(expanded_matches, IncompletePatternMatches):
                            incomplete_reasons.append(expanded_matches.reason)
                        else:
                            expanded_lineset = {ln for ln, _ in expanded_matches}
                            matches = [
                                (ln, snip)
                                for ln, snip in matches
                                if any(
                                    abs(ln - eln) <= _ANCHOR_EXPANSION_LINE_TOLERANCE
                                    for eln in expanded_lineset
                                )
                            ]
                occurrence_context_builder = getattr(
                    rule.pattern, "context_notes_for_matches", None
                )
                occurrence_context_notes = (
                    occurrence_context_builder(content, filepath, matches)
                    if callable(occurrence_context_builder)
                    else None
                )
                _append_incomplete_pattern_diagnostic(
                    findings, rule.id, filepath, incomplete_reasons
                )
                for match_index, (line_num, snippet) in enumerate(matches):
                    match_context = None
                    # Honour inline suppression comments on the matched line.
                    source_line = lines[line_num - 1] if 0 < line_num <= len(lines) else ""
                    if respect_inline_suppressions and _is_suppressed(source_line, rule.id):
                        continue
                    # Propagate v2 reporting metadata. Rule-level overrides win;
                    # otherwise fall back to the family/confidence defaults in
                    # taintly.families so every finding is classified.
                    family = rule.finding_family or classify_rule(rule.id, rule.owasp_cicd)
                    confidence = rule.confidence or default_confidence(rule.id)
                    review_needed = rule.review_needed or default_review_needed(rule.id)
                    finding_ctx = next(
                        (
                            job_ctx
                            for start, end, job_ctx in job_context_ranges
                            if start <= line_num <= end
                        ),
                        wf_ctx,
                    )
                    exploitability = compute_exploitability(family, finding_ctx, rule_id=rule.id)
                    ctx_notes: list[str] = []
                    ctx_tags: list[str] = []
                    if occurrence_context_notes is not None:
                        if match_index < len(occurrence_context_notes):
                            match_context = occurrence_context_notes[match_index]
                            if rule.id not in {
                                "TAINT-GL-001",
                                "LOTP-JK-001",
                                "LOTP-JK-003",
                            }:
                                ctx_notes.extend(getattr(match_context, "notes", []))
                        elif rule.id not in {
                            "TAINT-GL-001",
                            "LOTP-JK-001",
                            "LOTP-JK-003",
                        }:
                            ctx_notes.append(
                                "Occurrence context was truncated before this finding; "
                                "owner, permissions, and secret mapping context are unknown."
                            )
                    if rule.id == "TAINT-GH-012" and exploitability == "high":
                        # This rule is a review lint for a safely quoted shell
                        # value: the sink does not re-tokenise the value, so
                        # privileged workflow context alone must not make the
                        # lint itself appear highly exploitable. Possible
                        # downstream re-parsing remains uncertain and is why
                        # TAINT-GH-012 stays review-needed at low confidence.
                        exploitability = "medium"
                        ctx_notes.append(
                            "TAINT-GH-012 safely-quoted shell lint: direct shell "
                            "injection at this sink is not possible; downstream "
                            "re-parsing remains for review."
                        )
                        ctx_tags.append("safe-shell-lint-review")
                    if (
                        finding_ctx.has_harden_runner_egress_block
                        and family in HARDEN_RUNNER_TEMPERED_FAMILIES
                    ):
                        ctx_notes.append(
                            "Harden-Runner egress-policy: block is present in this "
                            "finding context — exploitability tempered one tier (the "
                            "outbound exfil / C2 path is blocked)."
                        )
                        ctx_tags.append("harden-runner-egress-block")
                    # Severity-aware floor.  ``family`` drives BOTH clustering
                    # and exploitability, so a coarse OWASP→family fallback can
                    # route a CRITICAL/HIGH rule into a hygiene family and let
                    # ``compute_exploitability`` silently score it "low",
                    # discarding the rule's policy severity.  Guard the exact
                    # mismatch — a CRITICAL/HIGH rule routed to a hygiene family
                    # BY FALLBACK (no explicit ``finding_family``) in an
                    # attacker-reachable workflow — and refuse "low".  (e.g.
                    # PSE-GH-006, a fork-RCE chain tagged CICD-SEC-1 →
                    # resource_controls.)  Correctly-classified findings are
                    # untouched: they carry an explicit family, land in a
                    # non-hygiene branch, or aren't attacker-reachable.
                    if (
                        exploitability == "low"
                        and not rule.finding_family
                        and family in _HYGIENE_FALLBACK_FAMILIES
                        and rule.severity in (Severity.CRITICAL, Severity.HIGH)
                        and (finding_ctx.has_fork_triggered or finding_ctx.is_privileged)
                    ):
                        exploitability = "medium"
                        ctx_notes.append(
                            f"Exploitability floored to medium: a "
                            f"{rule.severity.name} rule was routed to the "
                            f"'{family}' hygiene family by OWASP fallback, which "
                            f"would otherwise score it low despite an "
                            f"attacker-reachable workflow context."
                        )
                        ctx_tags.append("severity-floor")
                    # Severity-aware ceiling — the mirror of the floor above.
                    # ``family`` also drives exploitability, so a coarse
                    # OWASP→family fallback can route a LOW/INFO POSTURE rule
                    # into a high-scoring family (credential_persistence,
                    # identity_access, …) where ``compute_exploitability``
                    # scores it "high" — overstating a review-posture item as
                    # actively exploitable.  Cap the exact mismatch: a LOW/INFO
                    # rule routed to a high-scoring family BY FALLBACK (no
                    # explicit ``finding_family``) has "high" capped to "medium".
                    # Explicitly-classified rules are untouched (the author
                    # chose that family deliberately).
                    elif (
                        exploitability == "high"
                        and not rule.finding_family
                        and rule.severity in (Severity.LOW, Severity.INFO)
                    ):
                        exploitability = "medium"
                        ctx_notes.append(
                            f"Exploitability capped to medium: a "
                            f"{rule.severity.name} rule was routed to the "
                            f"'{family}' family by OWASP fallback, which would "
                            f"otherwise overstate a low-severity posture item "
                            f"as highly exploitable."
                        )
                        ctx_tags.append("severity-ceiling")
                    finding = Finding(
                        rule_id=rule.id,
                        severity=rule.severity,
                        title=rule.title,
                        description=rule.description,
                        file=filepath,
                        line=line_num,
                        snippet=snippet,
                        remediation=rule.remediation,
                        reference=rule.reference,
                        owasp_cicd=rule.owasp_cicd,
                        stride=rule.stride,
                        threat_narrative=rule.threat_narrative,
                        incidents=rule.incidents,
                        finding_family=family,
                        confidence=confidence,
                        exploitability=exploitability,
                        review_needed=review_needed,
                        context_notes=ctx_notes,
                        context_tags=ctx_tags,
                    )
                    trace = getattr(match_context, "evidence_trace", None)
                    if isinstance(trace, EvidenceTrace):
                        finding._evidence_trace = trace
                    if rule.id in {"LOTP-JK-001", "LOTP-JK-003"}:
                        from .rules.jenkins.lotp import (
                            build_jenkins_lotp_profile,
                            qualify_jenkins_lotp,
                        )

                        if jenkins_lotp_profile is None:
                            jenkins_lotp_profile = build_jenkins_lotp_profile(content)
                        qualify_jenkins_lotp(finding, content, jenkins_lotp_profile)
                    if rule.id in {
                        "TAINT-GH-001",
                        "TAINT-GH-002",
                        "TAINT-GH-003",
                        "TAINT-GH-004",
                        "TAINT-GH-005",
                        "TAINT-GH-009",
                        "TAINT-GH-012",
                        "TAINT-GH-017",
                    }:
                        from .rules.github.taint import TaintPattern

                        if isinstance(rule.pattern, TaintPattern):
                            _qualify_shell_use(finding, match_context, content)
                    if rule.id == "TAINT-GH-013" and match_context is not None:
                        from .rules.github.taint import (
                            GithubScriptInterpolationPattern,
                            qualify_github_script_use,
                        )

                        if isinstance(rule.pattern, GithubScriptInterpolationPattern):
                            qualify_github_script_use(finding, match_context)
                    if rule.id == "TAINT-GL-001":
                        _qualify_gitlab_shell_use(finding, match_context, content)
                    if rule.id == "TAINT-GL-003":
                        _qualify_gitlab_dotenv_use(finding, match_context, content)
                    owner_path = getattr(match_context, "owner_path", None)
                    if rule.id == "SEC3-GH-006" and owner_path is not None:
                        # Internal-only binding used by the dead-range filter
                        # for same-line mixed-owner inventories; to_dict() does
                        # not expose this scan-local structural identity.
                        finding.__dict__["_sec3_gh_006_owner_path"] = owner_path
                        finding.__dict__["_sec3_gh_006_line_owner_count"] = getattr(
                            match_context, "line_owner_count", None
                        )
                    if rule.id == "SEC10-GH-002" and owner_path is not None:
                        finding.__dict__["_sec10_gh_002_line_owner_count"] = getattr(
                            match_context, "line_owner_count", None
                        )
                    findings.append(finding)
            except Exception as e:
                _append_incomplete_pattern_diagnostic(
                    findings, rule.id, filepath, incomplete_reasons
                )
                findings.append(
                    Finding(
                        rule_id="ENGINE-ERR",
                        severity=Severity.INFO,
                        title=f"Rule {rule.id} failed on {filepath}: {e}",
                        description=str(e),
                        file=filepath,
                    )
                )

    if _regex_search_coverage_incomplete():
        findings.append(
            Finding(
                rule_id="ENGINE-ERR",
                severity=Severity.LOW,
                title="Regex search ended before full coverage",
                description=(
                    "A regex search reached a length, chunk-count, or time limit. "
                    "Checks that require a completed search for an absent pattern "
                    "remain unresolved. Other checks and supported matches can "
                    "still produce findings."
                ),
                file=filepath,
            )
        )

    if unevaluated:
        findings.append(
            Finding(
                rule_id="ENGINE-ERR",
                severity=Severity.LOW,
                title=(
                    f"File scan time-boxed at {budget:g} s; "
                    f"{unevaluated} of {len(rules)} rules not evaluated"
                ),
                description=(
                    "To bound total CPU on large or pathological CI configs, "
                    f"taintly caps the per-file rule loop at {budget:g} s. The "
                    f"budget was reached after evaluating "
                    f"{len(rules) - unevaluated} of {len(rules)} rules; the "
                    "remaining rules did not run on this file. Rules already "
                    "evaluated reported normally. If this is a legitimate large "
                    "config, split it via includes / reusable workflows, or raise "
                    "the budget with --max-scan-seconds."
                ),
                file=filepath,
            )
        )

    _run_post_processors(
        findings,
        rules=rules,
        content=content,
        repoctx=repoctx,
        gitlabctx=gitlabctx,
        jenkinsctx=jenkinsctx,
    )
    _bind_input_script_sinks(findings, content)
    return findings


# ---------------------------------------------------------------------------
# Post-detection severity calibration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PostProcessContext:
    rules: list[Rule]
    content: str
    repoctx: StaticGuardContext | None = None
    gitlabctx: GitLabContext | None = None
    jenkinsctx: JenkinsContext | None = None


_PostProcessor = Callable[[list[Finding], _PostProcessContext], None]


def _github_dead_postprocessor(findings: list[Finding], ctx: _PostProcessContext) -> None:
    if not any(rule.platform == Platform.GITHUB for rule in ctx.rules):
        return
    # Whole-workflow short-circuit: if every job in the file is
    # statically dead, the entire file is moot.  Suppress all findings
    # (including trigger-level ones that the per-job pass deliberately
    # leaves alone). Analysis failures still describe input coverage.
    # Per-job suppression handles the remaining cases:
    # live-jobs-with-dead-steps, mixed-dead-and-live-jobs.
    if is_workflow_whole_dead(ctx.content, ctx.repoctx):
        findings[:] = [f for f in findings if f.rule_id.startswith("ENGINE-")]
        return
    _suppress_dead_findings(findings, ctx.content, ctx.repoctx)
    if findings:
        from .owning_event import OwningEventExclusion

        event_exclusion = OwningEventExclusion(ctx.content, ctx.repoctx)
        findings[:] = [
            finding
            for finding in findings
            if finding.rule_id.startswith("ENGINE-")
            or not event_exclusion.excludes_line(finding.line)
        ]
        for finding in findings:
            if finding.rule_id.startswith("ENGINE-"):
                continue
            guard_note = event_exclusion.unresolved_guard_note(finding.line)
            if guard_note:
                finding.context_notes.append(guard_note)
                finding.review_needed = True


def _gitlab_dead_postprocessor(findings: list[Finding], ctx: _PostProcessContext) -> None:
    if not any(rule.platform == Platform.GITLAB for rule in ctx.rules):
        return
    # Whole-pipeline short-circuit: if every job is statically dead,
    # the entire file is moot.  Suppress all findings (including
    # pipeline-level ones the per-job pass deliberately leaves alone).
    if is_pipeline_whole_dead(ctx.content, ctx.gitlabctx):
        findings[:] = [f for f in findings if f.rule_id.startswith("ENGINE-")]
        return
    _suppress_gitlab_dead_findings(findings, ctx.content, ctx.gitlabctx)


def _jenkins_dead_postprocessor(findings: list[Finding], ctx: _PostProcessContext) -> None:
    if not any(rule.platform == Platform.JENKINS for rule in ctx.rules):
        return
    if is_jenkinsfile_whole_dead(ctx.content, ctx.jenkinsctx):
        findings[:] = [f for f in findings if f.rule_id.startswith("ENGINE-")]
        return
    _suppress_jenkins_dead_findings(findings, ctx.content, ctx.jenkinsctx)


def _maintainer_downgrade_postprocessor(findings: list[Finding], ctx: _PostProcessContext) -> None:
    _downgrade_maintainer_gated_findings(findings, ctx.content)


# ---------------------------------------------------------------------------
# Guard / trigger-reachability calibration (calibration only).
#
# The GitHub path requires a structural condition that excludes the modeled
# outside trigger at the finding's own step. This affects exploitability only.
# ---------------------------------------------------------------------------

# GitLab fork-reachable triggers: MR pipelines (incl. the GitHub-mirror
# external-PR bridge) and the ``only: merge_requests`` shorthand.
_GL_FORK_REACHABLE_RE = re.compile(
    r"merge_request_event|external_pull_request_event|\bmerge_requests\b"
)
# GitLab TRUSTWORTHY guards only — these are GitLab-assigned and an MR author
# cannot forge them.  Deliberately EXCLUDES ``$GITLAB_USER_*`` and
# ``$CI_MERGE_REQUEST_LABELS`` gates: those are attacker-spoofable, which is
# exactly why SEC4-GL-007 / SEC4-GL-011 flag them as *bad* — treating them as
# protective here would be unsound.
_GL_GUARD_SAME_PROJECT_RE = re.compile(
    r"CI_MERGE_REQUEST_SOURCE_PROJECT_ID\s*==\s*[\$\{]*\s*CI_PROJECT_ID"
    r"|CI_PROJECT_ID\s*==\s*[\$\{]*\s*CI_MERGE_REQUEST_SOURCE_PROJECT_ID"
)
_GL_GUARD_PROTECTED_REF_RE = re.compile(r"CI_COMMIT_REF_PROTECTED\s*==\s*['\"]?true")


def _detect_gitlab_guards(content: str) -> list[str]:
    """Return labels for TRUSTWORTHY GitLab guards (non-spoofable, GitLab-
    assigned).  Presence-only — no dominance proof."""
    guards: list[str] = []
    if _GL_GUARD_SAME_PROJECT_RE.search(content):
        guards.append("same-project MR check")
    if _GL_GUARD_PROTECTED_REF_RE.search(content):
        guards.append("protected-ref check")
    return guards


# NOTE: Jenkins is deliberately NOT given a guard-calibration pass.  On a
# fork PR, Jenkins runs the FORK's own Jenkinsfile, so the attacker controls
# the ``when {}`` guards themselves (they can remove or rewrite them).  A
# Jenkinsfile guard is therefore not a trustworthy protective signal; the real
# gate lives in the multibranch PR-trust / plugin configuration, which is not
# visible in the file.  Calibrating on an attacker-controllable guard would be
# unsound, so we don't.


def _annotate_guarded_findings(findings: list[Finding], content: str) -> None:
    """Calibrate GitHub from an owning guard proof and preserve the GitLab profile."""
    if not findings:
        return
    if is_fork_reachable(content):
        index = AgentGuardIndex(content)
        for finding in findings:
            if finding.origin != "file" or finding.exploitability == "low":
                continue
            owner = index.owner(finding.line)
            if owner is not None and index.excludes(owner):
                _record_guard_calibration(
                    finding,
                    "The owning job or step guard excludes the modeled outside-trigger path. "
                    "This leaves source integrity and other execution contexts unverified.",
                )
        return
    if not _GL_FORK_REACHABLE_RE.search(content):
        return
    guards_by_job: dict[str, list[str]] = {}
    for job in for_each_job(content):
        if not job.name:
            continue
        job_guards = _detect_gitlab_guards(job.text)
        if job_guards:
            guards_by_job[job.name] = job_guards
    if not guards_by_job:
        return
    for f in findings:
        if f.origin != "file" or f.exploitability == "low":
            continue
        job_name = job_at_line(content, f.line)
        if job_name is None:
            continue
        guards = guards_by_job.get(job_name)
        if not guards:
            continue
        note = (
            f"This job is fork-reachable but declares a guard ({', '.join(guards)}); "
            "verify it dominates this finding's step before treating it as exploitable."
        )
        _record_guard_calibration(f, note)


def _record_guard_calibration(finding: Finding, note: str) -> None:
    finding.exploitability = "low"
    finding.context_tags.append("guard-calibration")
    finding.calibration_reason = f"{finding.calibration_reason} {note}".strip()


def _propagate_guard_calibration_to_composites(findings: list[Finding]) -> None:
    """A0 fix: make a CHAIN composite inherit the guard calibration of the
    leg it was built on.

    ``_annotate_guarded_findings`` runs per FILE and only annotates
    ``origin == "file"`` findings; the CHAIN composer
    (``composer._seed_findings``) carries only rule/location/severity into
    its database, so a composite is built with no knowledge that its anchor
    leg sits behind a strong guard.  A CRITICAL composite then contradicts
    the engine's own per-file verdict ("low — a guard is present, verify it
    dominates").

    We PROPAGATE, we do NOT suppress: severity is unchanged, but the
    composite's exploitability becomes ``"low"`` and carries the leg's guard
    note, so the finding stays visible *and* consistent.  The per-file guard
    signal is presence-only (not a dominance proof), so suppressing the
    composite would risk a false negative when the guard does not actually
    dominate the sink — the conservative direction for a security finding.

    Matches the composite to its leg by ``(file, line)``: the composer anchors
    each ``CompositeFact`` at its leg finding's line, so the composite and the
    calibrated leg share an exact ``(file, line)``.
    """
    calibrated_legs = {
        (f.file, f.line): f
        for f in findings
        if f.origin == "file"
        and f.exploitability == "low"
        and f.calibration_reason
        and "guard-calibration" in f.context_tags
    }
    if not calibrated_legs:
        return
    for c in findings:
        # CHAIN-GH-1xx are the composer (chain-composition) output; CHAIN-GH-001
        # is a per-file ContextPattern (already calibrated in scan_file) and is
        # deliberately excluded — it carries no composer routing tag.
        # Identify composer output by ``composition_tags`` (the routing field),
        # NOT the reporting ``finding_family`` string, so a family rename can't
        # silently change which composites get calibrated (R5/P3.1a).
        if "chain-composition" not in c.composition_tags or c.exploitability == "low":
            continue
        leg = calibrated_legs.get((c.file, c.line))
        if leg is None:
            continue
        note = (
            "Composed from a leg that guard-calibration flagged low-exploitability: "
            f"{leg.calibration_reason}"
        )
        c.exploitability = "low"
        c.calibration_reason = (
            f"{c.calibration_reason} {note}".strip() if c.calibration_reason else note
        )


def _guard_calibration_postprocessor(findings: list[Finding], ctx: _PostProcessContext) -> None:
    if not any(rule.platform in (Platform.GITHUB, Platform.GITLAB) for rule in ctx.rules):
        return
    _annotate_guarded_findings(findings, ctx.content)


def _lotp_authority_postprocessor(findings: list[Finding], ctx: _PostProcessContext) -> None:
    if not any(f.rule_id in {"LOTP-GH-001", "LOTP-GH-003", "LOTP-GH-006"} for f in findings):
        return
    from .authority_context import calibrate_lotp_authority

    calibrate_lotp_authority(findings, ctx.content)


POST_PROCESSORS: tuple[_PostProcessor, ...] = (
    _github_dead_postprocessor,
    _gitlab_dead_postprocessor,
    _jenkins_dead_postprocessor,
    _maintainer_downgrade_postprocessor,
    _guard_calibration_postprocessor,
    _lotp_authority_postprocessor,
)


def _run_post_processors(
    findings: list[Finding],
    *,
    rules: list[Rule],
    content: str,
    repoctx: StaticGuardContext | None,
    gitlabctx: GitLabContext | None,
    jenkinsctx: JenkinsContext | None,
) -> None:
    ctx = _PostProcessContext(
        rules=rules,
        content=content,
        repoctx=repoctx,
        gitlabctx=gitlabctx,
        jenkinsctx=jenkinsctx,
    )
    for processor in POST_PROCESSORS:
        processor(findings, ctx)


def _suppress_gitlab_dead_findings(
    findings: list[Finding], content: str, gitlabctx: GitLabContext | None
) -> None:
    """Drop findings inside GitLab jobs proven dead by static rules logic."""
    if not findings:
        return
    dead_ranges = find_dead_gitlab_job_ranges(content, gitlabctx)
    if not dead_ranges:
        return
    findings[:] = [
        f
        for f in findings
        if f.rule_id.startswith("ENGINE-")
        or f.line <= 0
        or not any(start <= f.line <= end for start, end in dead_ranges)
    ]


def _suppress_jenkins_dead_findings(
    findings: list[Finding], content: str, jenkinsctx: JenkinsContext | None
) -> None:
    """Drop findings inside Jenkins stages proven dead by literal when logic."""
    if not findings:
        return
    dead_ranges = find_dead_jenkins_stage_ranges(content, jenkinsctx)
    if not dead_ranges:
        return
    findings[:] = [
        f
        for f in findings
        if f.rule_id.startswith("ENGINE-")
        or f.line <= 0
        or not any(start <= f.line <= end for start, end in dead_ranges)
    ]


# ``on:`` events whose firing is restricted to maintainers — pushing
# tags, creating releases, scheduling cron, or invoking
# workflow_dispatch all require maintainer-equivalent privilege.  When
# the workflow's trigger set is exclusively in this group, an
# unquoted ``$GITHUB_REF_NAME`` is only attacker-controlled if a
# maintainer is already compromised; HIGH severity overstates the
# threat in that context.
_MAINTAINER_GATED_TRIGGER_RE = re.compile(
    # ``on:`` block followed (anywhere in the file) by one of the
    # maintainer-gated events.  The presence of these events alongside
    # a fork-reachable event would still trip the un-narrowed firing,
    # so the per-file check below additionally requires the file to
    # contain none of the fork-reachable events.
    r"(?ms)^on:\s*\n.*?\b("
    r"push:\s*\n[^\S\n]*tags:"
    r"|push:\s*\n[^\S\n]*branches-ignore:"  # tag push only via branches-ignore
    r"|release:"
    r"|schedule:"
    r"|workflow_dispatch:"
    r")"
)
_FORK_REACHABLE_TRIGGER_RE = re.compile(
    r"(?m)^\s*("
    r"pull_request(?:_target|_review|_review_comment)?"
    r"|issue_comment"
    r"|issues"
    r"|discussion"
    r"|fork"
    r"|workflow_run"
    r"|workflow_call"
    r")\s*:"
)
# Single-line shape: ``on: push`` / ``on: [push, pull_request]``.
_INLINE_TRIGGER_RE = re.compile(r"^on:\s*(\[[^\]]+\]|\w+)\s*$", re.MULTILINE)
_REF_NAME_REF_RE = re.compile(r"\$\{?\s*GITHUB_REF_NAME\b|github\.ref_name\b", re.IGNORECASE)
# LOTP-GH-001 severity-inflation FP: workflows whose ``ref:`` is a
# ``||`` fallback chain that *includes* ``pull_request.head.sha`` as
# one alternative but whose triggers are all maintainer-gated.  No
# ``pull_request`` event can ever fire the job, so the head-ref branch
# of the fallback never evaluates — the headline CRITICAL severity is
# inflated.  Pinned to LOTP-GH-001 because the finding's snippet is
# the build-tool line, not the ``ref:`` line that carries the FP
# signal: we have to scan the file content, not the snippet.
#
# The fallback shape (at least one ``||`` flanking the head-ref
# reference) is what discriminates the FP from the genuine attack
# (single-use ``ref: ${{ github.event.pull_request.head.sha }}``,
# which on a maintainer-gated trigger is dead code, not severity-
# inflated, and would not be reached here anyway because the rule's
# checkout-reference detector would still classify it as the
# attacker-controlled path).  The two-anchor form ``|| <ref> ||`` or
# ``<ref> ||`` or ``|| <ref>`` is the operator-defensive idiom.
_LOTP_PR_HEAD_IN_FALLBACK_RE = re.compile(
    # ``ref:`` value with ``${{ ... }}`` expression containing
    # ``github.event.pull_request.head.(sha|ref)`` adjacent (on either
    # side, possibly both) to a ``||`` operator.
    r"ref\s*:\s*\$\{\{[^}]*"
    r"(?:"
    # head-ref followed by ``||`` (head-ref is not the last term).
    r"github\.event\.pull_request\.head\.(?:sha|ref)\s*\|\|"
    r"|"
    # head-ref preceded by ``||`` (head-ref is not the first term).
    r"\|\|\s*github\.event\.pull_request\.head\.(?:sha|ref)"
    r")"
    r"[^}]*\}\}",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _DowngradePattern:
    """One entry in the maintainer-gated downgrade table.

    At most one of ``snippet_regex`` / ``content_regex`` should be set:

    * ``snippet_regex`` — match against ``finding.snippet`` only.  Use
      this when the FP signal lives on the same line as the finding
      (e.g. ``$GITHUB_REF_NAME`` is on the offending ``run:`` line).
    * ``content_regex`` — match against the whole file's content.  Use
      this when the FP signal lives on a *different* line than the
      finding (e.g. LOTP-GH-001's snippet is the build-tool line, but
      the signal is the fallback-chain ``ref:`` line in the checkout
      step earlier in the job).
    * neither — the pinned rule ID and family are sufficient. Use this when
      the rule's detector already proves the condition being calibrated.

    Both forms still gate on the workflow being maintainer-gated only
    (``_is_maintainer_gated_only``) and on the finding's family /
    optional rule_id matching.
    """

    rule_id: str | None
    family: str
    snippet_regex: re.Pattern[str] | None = None
    content_regex: re.Pattern[str] | None = None


_MAINTAINER_DOWNGRADE_PATTERNS: tuple[_DowngradePattern, ...] = (
    _DowngradePattern(
        rule_id=None,
        family="script_injection",
        snippet_regex=_REF_NAME_REF_RE,
    ),
    _DowngradePattern(
        rule_id="SEC4-GH-008",
        family="script_injection",
    ),
    # LOTP-GH-001 FP class: PR-head-sha appears as a ``||`` fallback
    # alternative in ``ref:`` on a workflow whose only triggers are
    # maintainer-gated.  Downgrade CRITICAL → HIGH; the head-ref branch
    # of the fallback never evaluates because no pull_request event can
    # fire the job.
    _DowngradePattern(
        rule_id="LOTP-GH-001",
        # P1.2 (targeted) re-homed LOTP-GH-001 from ``script_injection`` to
        # ``pipeline_tool_execution`` (build-tool execution is a distinct root
        # cause from PR-title-into-shell injection). The downgrade table keys
        # on the reporting family, so it follows the rule to its new family.
        family="pipeline_tool_execution",
        content_regex=_LOTP_PR_HEAD_IN_FALLBACK_RE,
    ),
)


def _is_maintainer_gated_only(content: str) -> bool:
    """Return True when the workflow's ``on:`` block contains only
    maintainer-gated events (tag push, release, schedule,
    workflow_dispatch).  Returns False when any fork-reachable event
    is also declared, when the trigger uses an inline shorthand we
    can't classify, or when no recognised maintainer-gated event is
    present.
    """
    # Inline-shorthand form: ``on: push`` / ``on: [push, pull_request]``.
    # We can't tell whether the bare push is tag-only without a body,
    # so we conservatively decline to apply the downgrade in that
    # case.
    if _INLINE_TRIGGER_RE.search(content):
        return False
    if _FORK_REACHABLE_TRIGGER_RE.search(content):
        return False
    return bool(_MAINTAINER_GATED_TRIGGER_RE.search(content))


def _suppress_dead_findings(
    findings: list[Finding], content: str, repoctx: StaticGuardContext | None
) -> None:
    """Remove findings whose line is inside a statically dead job/step."""
    if not findings:
        return
    dead_ranges = find_dead_line_ranges(content, repoctx)
    if not dead_ranges:
        return
    inventory_at_site: dict[tuple[str, int], list[Finding]] = {}
    for finding in findings:
        if finding.rule_id == "SEC3-GH-006":
            inventory_at_site.setdefault((finding.file, finding.line), []).append(finding)
    shared_inventory_sites: set[tuple[str, int]] = set()
    shared_artifact_sites: set[tuple[str, int]] = set()
    for site, site_findings in inventory_at_site.items():
        if not any(start <= site[1] <= end for start, end in dead_ranges):
            continue
        owner_counts = [
            getattr(finding, "_sec3_gh_006_line_owner_count", None) for finding in site_findings
        ]
        if any(count is None or count > 1 for count in owner_counts):
            shared_inventory_sites.add(site)
    artifact_at_site: dict[tuple[str, int], list[Finding]] = {}
    for finding in findings:
        if finding.rule_id == "SEC10-GH-002":
            artifact_at_site.setdefault((finding.file, finding.line), []).append(finding)
    for site, site_findings in artifact_at_site.items():
        if not any(start <= site[1] <= end for start, end in dead_ranges):
            continue
        owner_counts = [
            getattr(finding, "_sec10_gh_002_line_owner_count", None) for finding in site_findings
        ]
        if any(count is None or count > 1 for count in owner_counts):
            shared_artifact_sites.add(site)
    findings[:] = [
        f
        for f in findings
        if (
            f.rule_id.startswith("ENGINE-")
            or f.line <= 0
            or not any(start <= f.line <= end for start, end in dead_ranges)
            or (f.rule_id == "SEC3-GH-006" and (f.file, f.line) in shared_inventory_sites)
            or (f.rule_id == "SEC10-GH-002" and (f.file, f.line) in shared_artifact_sites)
        )
    ]
    for site in shared_inventory_sites:
        for finding in inventory_at_site[site]:
            note = (
                "Liveness attribution is unresolved for this shared source line; "
                "inventory rows were retained because line-based filtering cannot distinguish owners."
            )
            if note not in finding.context_notes:
                finding.context_notes.append(note)
    for site in shared_artifact_sites:
        for finding in artifact_at_site[site]:
            note = (
                "Liveness attribution is unresolved for this shared source line; "
                "the finding was retained because line-based filtering cannot distinguish owners."
            )
            if note not in finding.context_notes:
                finding.context_notes.append(note)


def _downgrade_maintainer_gated_findings(findings: list[Finding], content: str) -> None:
    """Mutate ``findings`` in place: for findings matching any entry
    in ``_MAINTAINER_DOWNGRADE_PATTERNS`` on a workflow whose
    triggers are all maintainer-gated, downgrade severity by one tier.

    Rationale: exploitability presumes attacker control of the cited
    reference, but tag-push / release / schedule / workflow_dispatch
    events are maintainer-only firing paths.  CRITICAL/HIGH severity
    with low exploitability is internally inconsistent — when the
    only attacker path requires maintainer compromise, one-tier-down
    is the correct calibration.

    Two pattern shapes are supported:

    * snippet-anchored — the FP signal lives on the finding's own
      line (``$GITHUB_REF_NAME``, ``${{ inputs.X }}``).
    * content-anchored — the FP signal lives elsewhere in the file
      (LOTP-GH-001's ``ref:`` fallback chain, where the snippet is
      the build-tool line in a later step).
    """
    if not findings:
        return
    if not _is_maintainer_gated_only(content):
        return

    # Severity tier table — one step less severe.
    _downgrade = {
        Severity.CRITICAL: Severity.HIGH,
        Severity.HIGH: Severity.MEDIUM,
        Severity.MEDIUM: Severity.LOW,
        Severity.LOW: Severity.INFO,
    }

    for f in findings:
        if not _matches_maintainer_downgrade_pattern(f, content):
            continue
        new_sev = _downgrade.get(f.severity)
        if new_sev is not None and new_sev != f.severity:
            old_sev = f.severity
            f.severity = new_sev
            f.calibration_reason = (
                "Maintainer-gated trigger path downgraded severity "
                f"from {old_sev.value} to {new_sev.value}."
            )


def _matches_maintainer_downgrade_pattern(finding: Finding, content: str) -> bool:
    """Return True when ``finding`` matches any downgrade-table entry.

    Each entry checks the finding's ``family`` (and optional pinned
    ``rule_id``) plus zero or one of:

    * ``snippet_regex`` against ``finding.snippet`` — original shape,
      used when the FP signal is on the offending line itself.
    * ``content_regex`` against ``content`` (the whole file) — used
      when the FP signal lives on a *different* line than the finding
      (e.g. LOTP-GH-001 where the snippet is the build-tool line but
      the signal is the ``ref:`` fallback chain in the checkout step).
    """
    for entry in _MAINTAINER_DOWNGRADE_PATTERNS:
        if entry.rule_id is not None and finding.rule_id != entry.rule_id:
            continue
        # Stays on the REPORTING family (``finding_family``), not
        # ``composition_tags``: the downgrade table keys on reporting
        # families (e.g. "script_injection") to scope which findings a
        # maintainer-gated calibration applies to.  This is a
        # presentation/calibration concern about finding *kind*, not
        # composer routing — see R5/P3.1a.
        if getattr(finding, "finding_family", "") != entry.family:
            continue
        if entry.snippet_regex is not None:
            if entry.snippet_regex.search(finding.snippet or ""):
                return True
            continue
        if entry.content_regex is not None:
            if entry.content_regex.search(content):
                return True
            continue
        return True
    return False


def _normalize_input_path(path: str) -> tuple[str, list[str]]:
    """Resolve a user-supplied path into (repo_root, explicit_files).

    The CLI's ``path`` argument is most often the repository root, but
    callers also pass tighter paths to scope a scan: a single workflow
    file, the ``.github/workflows`` directory, the ``.github`` directory,
    or one of the GitLab CI subdirs. Without normalization the discover
    step finds no files (because it joins ``repo_path`` with literal
    ``.github/workflows``) and the scan returns "clean" — a silent
    failure mode that's worse than crashing.

    Returns:
        (repo_root, explicit_files): ``repo_root`` is what platform
        detection and discovery use; ``explicit_files`` is a list of
        absolute paths that should be scanned in addition to whatever
        ``discover_files`` finds.  Both lists may be empty.
    """
    abs_path = os.path.abspath(path)

    # Single file — caller wants exactly this one scanned.
    if os.path.isfile(abs_path):
        # Walk up to a repo-shaped ancestor so platform detection has
        # context (e.g. permissions-check rules that need to see the
        # file is under .github/workflows).  Stop at the filesystem
        # root if no ancestor looks repo-shaped.
        cur = os.path.dirname(abs_path)
        while cur and cur != os.path.dirname(cur):
            if (
                os.path.isdir(os.path.join(cur, ".github", "workflows"))
                or os.path.isfile(os.path.join(cur, ".github", "dependabot.yml"))
                or os.path.isfile(os.path.join(cur, ".github", "dependabot.yaml"))
                or os.path.isfile(os.path.join(cur, ".gitlab-ci.yml"))
                or os.path.isfile(os.path.join(cur, ".gitlab-ci.yaml"))
                or os.path.isfile(os.path.join(cur, ".gitlab", ".gitlab-ci.yml"))
                or os.path.isfile(os.path.join(cur, ".gitlab", ".gitlab-ci.yaml"))
                or os.path.isfile(os.path.join(cur, "Jenkinsfile"))
            ):
                return (cur, [abs_path])
            cur = os.path.dirname(cur)
        # No repo ancestor — return file's dir as root.
        return (os.path.dirname(abs_path), [abs_path])

    if not os.path.isdir(abs_path):
        # Keep the unavailable path so the scan can report it.
        return (abs_path, [])

    # Recognise common scope-narrowing directory names and walk up.
    norm = os.path.normpath(abs_path)
    parent = os.path.dirname(norm)
    base = os.path.basename(norm)
    grandparent = os.path.dirname(parent)
    parent_base = os.path.basename(parent)

    # <repo>/.github/workflows -> walk up 2.
    if parent_base == ".github" and base == "workflows":
        return (grandparent, [])
    # <repo>/.github -> walk up 1.
    if base == ".github":
        return (parent, [])
    # <repo>/.gitlab -> walk up 1.
    if base == ".gitlab":
        return (parent, [])

    return (abs_path, [])


def _file_matches_platform(filepath: str, platform: Platform) -> bool:
    """Cheap platform classifier for a single file path."""
    name = os.path.basename(filepath)
    if platform == Platform.GITHUB:
        if not (name.endswith(".yml") or name.endswith(".yaml")):
            return False
        norm = os.path.normpath(filepath).replace(os.sep, "/")
        return "/.github/workflows/" in norm or norm.endswith(
            ("/.github/dependabot.yml", "/.github/dependabot.yaml")
        )
    if platform == Platform.GITLAB:
        if name in {".gitlab-ci.yml", ".gitlab-ci.yaml"}:
            return True
        norm = os.path.normpath(filepath).replace(os.sep, "/")
        return "/.gitlab/" in norm or "/ci/" in norm
    if platform == Platform.JENKINS:
        return _is_jenkinsfile_name(name) or name.endswith(".groovy")
    if platform == Platform.CODEBUILD:
        return name.endswith((".yml", ".yaml")) and _codebuild_yaml_is_buildspec(filepath)
    raise ValueError(f"unsupported platform: {platform}")


# Extensions that look like Jenkinsfile-prefixed files but are actually
# documentation, not pipeline scripts.  ``content/doc/.../jenkinsfile.adoc``
# on case-insensitive filesystems (Windows, macOS) matches a naive
# ``Jenkinsfile.*`` glob and gets parsed as Groovy — causing CUTOFF
# events and noise.  Surfaced by the 2026-05-18 audit on jenkinsci/
# jenkins.io which ships exactly this layout.
_JENKINSFILE_DENIED_EXTS: frozenset[str] = frozenset(
    {"adoc", "md", "txt", "html", "rst", "asciidoc", "rtf", "pdf"}
)
_GITLAB_ENTRY_FILENAMES: tuple[str, ...] = (".gitlab-ci.yml", ".gitlab-ci.yaml")

# Content-verification gate for weak-heuristic discovery pickups.
#
# Some files are admitted by path shape alone — a loose ``*.groovy`` under a
# ``jenkins`` path segment, or any YAML under ``.gitlab/``.  But ``jenkins``
# is also a Groovy/Java *package* namespace (jenkinsci/jenkins ships UI views
# and plain classes under ``.../jenkins/model/...``), and ``.gitlab/`` also
# carries non-CI tool configs (GitLab Duo, issue templates).  Whether a file
# is a pipeline is decidable from its bytes, so gate these weak pickups on a
# cheap content sniff.  Strong signals (``Jenkinsfile*``, ``.gitlab-ci.yml``,
# explicit ``ci/`` includes) are NEVER routed through the gate, so a real
# pipeline that merely lacks a marker can never be dropped.
_JENKINS_PIPELINE_MARKERS: tuple[str, ...] = (
    "pipeline {",
    "pipeline{",
    "node {",
    "node{",
    "node(",
    "stage(",
)
_GITLAB_CI_STRONG_KEYS: tuple[str, ...] = (
    "stages:",
    "include:",
    "before_script:",
    "after_script:",
)


def _read_text_head(path: str, limit: int = 65536) -> str:
    """Read up to ``limit`` bytes of ``path`` as text, or "" on any OSError.

    Conservative on read errors: a file we cannot read is treated as NOT a
    pipeline by the callers below (dropped from the weak pickup).  It can
    still be scanned if it has a strong-signal name, which never routes
    through this gate.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


_CODEBUILD_VERSION = re.compile(
    r"^version\s*:\s*['\"]?(?:0\.1|0\.2)['\"]?\s*(?:#.*)?$", re.MULTILINE
)
_CODEBUILD_PHASES = re.compile(r"^phases\s*:", re.MULTILINE)


def _codebuild_yaml_is_buildspec(path: str) -> bool:
    """Return True when YAML bytes have the minimum buildspec structure."""
    content = _read_text_head(path)
    return bool(_CODEBUILD_VERSION.search(content) and _CODEBUILD_PHASES.search(content))


def _discover_codebuild_files(repo_path: str) -> list[str]:
    """Find content-shaped buildspec YAML without crossing the repository boundary."""
    excluded_segments = {".git", "node_modules", "vendor", "__pycache__"}
    files: list[str] = []
    for root, dirs, names in os.walk(repo_path):
        dirs[:] = [
            directory
            for directory in dirs
            if directory not in excluded_segments
            and is_within_repo(repo_path, os.path.join(root, directory))
        ]
        for name in names:
            if not name.lower().endswith((".yml", ".yaml")):
                continue
            candidate = os.path.join(root, name)
            if is_within_repo(repo_path, candidate) and _codebuild_yaml_is_buildspec(candidate):
                files.append(candidate)
    return files


def _groovy_looks_like_pipeline(path: str) -> bool:
    """True when a loose ``.groovy`` file carries a Jenkins pipeline marker."""
    head = _read_text_head(path)
    return bool(head) and any(m in head for m in _JENKINS_PIPELINE_MARKERS)


def _gitlab_yaml_looks_like_ci(path: str) -> bool:
    """True when a ``.gitlab/`` YAML carries a CI-defining key or job shape.

    A bare ``image:`` is deliberately NOT sufficient — that is exactly what
    Duo/tool YAMLs carry.  A CI-defining top-level key (``stages:``,
    ``include:``, ``before_script:``, ``after_script:``) or a job-shaped
    indented ``script:`` line is required.
    """
    head = _read_text_head(path)
    if not head:
        return False
    for line in head.splitlines():
        s = line.strip()
        if any(s.startswith(k) for k in _GITLAB_CI_STRONG_KEYS):
            return True
    return bool(re.search(r"(?m)^\s+script\s*:", head))  # job-shaped block


# Bound the include-graph closure so a pathological / cyclic repo can't make
# discovery walk forever.  Real pipelines are far below this.
_INCLUDE_GRAPH_MAX_FILES = 200


def _resolve_local_include(repo_path: str, ref: str) -> list[str]:
    """Resolve one GitLab ``include: local:`` ref to existing repo files.

    GitLab resolves ``local:`` paths from the REPO ROOT — a leading ``/`` is
    repo-root-absolute, not filesystem-absolute.  Globs containing a star
    are expanded the way GitLab expands them.  Returns matching existing
    files (absolute paths); empty when the ref is a URL or matches nothing.
    """
    return resolve_local_include(repo_path, ref, expand_globs=True)


def _discover_gitlab_include_graph(
    repo_path: str,
    seed_files: list[str],
    seen: set[str],
    *,
    visited: set[str],
    file_limit: int,
) -> tuple[SourceInventory[str], int]:
    """Follow local includes, separating files admitted from sources visited.

    An already admitted file can still have unresolved transitive includes.
    A source is only visited once, even when several references reach it.
    """
    from taintly.gitlab_workflow_corpus import (
        _GITLAB_DYNAMIC_INCLUDE_RE,
        _extract_local_include_paths,
        _include_read_limit_issue,
        _read_include_source,
    )

    new_files: list[str] = []
    issues: list[SourceIssue] = []
    n_dynamic = 0
    queue = list(reversed(seed_files))
    scheduled = {os.path.normpath(path) for path in queue}
    while queue:
        source = queue.pop()
        norm_source = os.path.normpath(source)
        if norm_source in visited:
            continue
        visited.add(norm_source)
        try:
            content, truncated = _read_include_source(source)
        except OSError:
            issues.append(
                SourceIssue(
                    source,
                    "GitLab include discovery could not read this local config.",
                )
            )
            continue
        if truncated:
            issues.append(_include_read_limit_issue(source))
        for ref in _extract_local_include_paths(content, truncated=truncated):
            if _GITLAB_DYNAMIC_INCLUDE_RE.search(ref):
                n_dynamic += 1
                continue
            matches = _resolve_local_include(repo_path, ref)
            # The shared resolver only expands refs with a star. An empty
            # wildcard selection is valid; an unavailable literal is a gap.
            if not matches and "*" not in ref:
                issues.append(
                    SourceIssue(
                        source,
                        f"GitLab local include {ref!r} has no available file in the scanned "
                        "checkout. Its configuration was not scanned. Conditional applicability "
                        "was not determined.",
                    )
                )
            for hit in matches:
                norm = os.path.normpath(hit)
                if norm not in seen:
                    if len(new_files) >= file_limit:
                        issues.append(
                            SourceIssue(
                                source,
                                f"GitLab include discovery reached its {_INCLUDE_GRAPH_MAX_FILES}-file "
                                f"limit while resolving {ref!r}; the remaining frontier is unassessed.",
                            )
                        )
                        return SourceInventory(
                            tuple(new_files), tuple(dict.fromkeys(issues))
                        ), n_dynamic
                    seen.add(norm)
                    new_files.append(hit)
                if norm not in visited and norm not in scheduled:
                    scheduled.add(norm)
                    queue.append(hit)
    return SourceInventory(tuple(new_files), tuple(dict.fromkeys(issues))), n_dynamic


def _discover_gitlab_entry_files(repo_path: str) -> list[str]:
    """Find GitLab CI entry files supported by GitLab and our corpus reader."""
    files: list[str] = []
    for name in _GITLAB_ENTRY_FILENAMES:
        root_entry = os.path.join(repo_path, name)
        if os.path.isfile(root_entry) and is_within_repo(repo_path, root_entry):
            files.append(root_entry)
        hidden_entry = os.path.join(repo_path, ".gitlab", name)
        if os.path.isfile(hidden_entry) and is_within_repo(repo_path, hidden_entry):
            files.append(hidden_entry)
    return files


def _discover_gitlab_files(repo_path: str) -> tuple[SourceInventory[str], int]:
    """Find repository-local GitLab CI files, including hidden canonical names.

    Preserve public discovery policy: YAML under ci/ is admitted; other
    .gitlab/ YAML must pass the content gate unless its basename is canonical.
    Runtime-dependent local includes remain counted for coverage disclosure.
    """
    files = _discover_gitlab_entry_files(repo_path)
    seen = {os.path.normpath(path) for path in files}
    for relative_root in ("ci", ".gitlab"):
        for candidate in iter_files_within_repo(repo_path, relative_root):
            if not candidate.endswith((".yml", ".yaml")):
                continue
            normalized = os.path.normpath(candidate)
            if normalized in seen:
                continue
            if (
                relative_root == "ci"
                or os.path.basename(candidate) in _GITLAB_ENTRY_FILENAMES
                or _gitlab_yaml_looks_like_ci(candidate)
            ):
                files.append(candidate)
                seen.add(normalized)
    strong = _gitlab_authoritative_files(repo_path, files)
    visited: set[str] = set()
    included, dynamic = _discover_gitlab_include_graph(
        repo_path, strong, seen, visited=visited, file_limit=_INCLUDE_GRAPH_MAX_FILES
    )
    # Keep available heuristic files and targets eligible for per-file
    # review. Unknown edges in an unattached config do not establish a gap
    # in the GitLab pipeline. Traverse strong sources first so a weak pickup
    # can become authoritative via an explicit include.
    weak, _ = _discover_gitlab_include_graph(
        repo_path,
        files,
        seen,
        visited=visited,
        file_limit=_INCLUDE_GRAPH_MAX_FILES - len(included.items),
    )
    return SourceInventory((*files, *included.items, *weak.items), included.issues), dynamic


def _gitlab_authoritative_files(repo_path: str, files: list[str]) -> list[str]:
    return list(
        dict.fromkeys(
            (
                *_discover_gitlab_entry_files(repo_path),
                *(
                    p
                    for p in files
                    if os.path.basename(p).endswith((".gitlab-ci.yml", ".gitlab-ci.yaml"))
                ),
            )
        )
    )


def _discovery_confidence(repo_path: str, platform: Platform, files: list[str]) -> dict[str, str]:
    """Classify each discovered file's discovery confidence (normpath -> tier).

    "high" — admitted by an AUTHORITATIVE signal: a canonical GitHub location
             (``.github/workflows/`` + dependabot), a Jenkinsfile-named file, a
             GitLab entry file, a ``*.gitlab-ci.yml``-named file, or a file
             reached by an explicit ``include: local:`` reference.
    "low"  — admitted only by a WEAK path heuristic the content gate let
             through: a ``.gitlab/**`` glob pickup, or a loose ``.groovy``
             inside a jenkins-named dir.

    See :func:`_apply_discovery_confidence` for how the tier is consumed.
    """
    if platform == Platform.GITHUB:
        # .github/workflows/ and dependabot.yml are location-authoritative.
        return {os.path.normpath(f): "high" for f in files}
    if platform == Platform.CODEBUILD:
        # Conventional name plus a buildspec content gate is authoritative.
        return {os.path.normpath(f): "high" for f in files}
    if platform == Platform.JENKINS:
        return {
            os.path.normpath(f): ("high" if _is_jenkinsfile_name(os.path.basename(f)) else "low")
            for f in files
        }
    # GitLab: authoritative = entry files, anything reached by include, OR any
    # file whose NAME is the canonical CI filename (``*.gitlab-ci.yml``). The
    # last clause matters for monorepos (gitlab-org/gitlab) whose child-pipeline
    # configs are named ``main.gitlab-ci.yml`` and are TRIGGERED (not root-
    # included), so the include-graph never reaches them — but the filename is
    # itself authoritative. The remaining ci/ & .gitlab/ glob pickups are weak.
    seeds = _gitlab_authoritative_files(repo_path, files)
    authoritative = {os.path.normpath(f) for f in seeds}
    reached, _n = _discover_gitlab_include_graph(
        repo_path,
        seeds,
        set(authoritative),
        visited=set(),
        file_limit=_INCLUDE_GRAPH_MAX_FILES,
    )
    authoritative.update(os.path.normpath(f) for f in reached.items)
    return {
        os.path.normpath(f): "high" if os.path.normpath(f) in authoritative else "low"
        for f in files
    }


def coalesce_gitlab_project_include_findings(findings: list[Finding]) -> list[Finding]:
    """Prefer SEC3 for the same owned include after per-ID policy filters."""

    def identity(finding: Finding) -> tuple[str, int, str, Severity, bool]:
        return (
            finding.file,
            finding.line,
            finding.snippet,
            finding.severity,
            finding.review_needed,
        )

    def diagnostic_identity(finding: Finding) -> tuple[str, int, str]:
        return finding.file, finding.line, finding.description

    canonical = {identity(finding) for finding in findings if finding.rule_id == "SEC3-GL-002"}
    canonical_gaps = {
        diagnostic_identity(finding)
        for finding in findings
        if finding._pattern_analysis_rule_id == "SEC3-GL-002"
    }
    if not canonical and not canonical_gaps:
        return findings
    return [
        finding
        for finding in findings
        if (finding.rule_id != "SEC8-GL-002" or identity(finding) not in canonical)
        and (
            finding._pattern_analysis_rule_id != "SEC8-GL-002"
            or diagnostic_identity(finding) not in canonical_gaps
        )
    ]


def coalesce_input_script_findings(findings: list[Finding]) -> list[Finding]:
    """Keep the JavaScript-specific claim for one shared input splice.

    SEC4-GH-008 also visits known action-owned executable inputs. A same-scan
    structural witness establishes the github-script sink. Same location is
    insufficient: a second expression may be a distinct source that only
    one rule understands. Require identical complete source snippets with
    exactly one bare input expression and equivalent evidence metadata.
    Anything uncertain, including more complex input expressions, survives.

    Apply after operator configuration filters, but before baseline creation
    or diffing, so a suppressed canonical rule leaves its fallback available
    and an accepted canonical baseline does not resurrect the duplicate.
    """
    canonical: dict[tuple[str, int, str], list[Finding]] = {}
    for finding in findings:
        if finding.rule_id == "SEC4-GH-025" and finding._input_script_sink is not None:
            canonical.setdefault((finding.file, finding.line, finding.snippet), []).append(finding)
    if not canonical:
        return findings

    evidence_fields = (
        "severity",
        "confidence",
        "discovery_confidence",
        "review_needed",
        "exploitability",
        "context_notes",
        "context_tags",
        "triage_needed",
        "suppression_reason",
        "calibration_reason",
        "origin",
        "finding_family",
        "composition_tags",
    )
    kept: list[Finding] = []
    for finding in findings:
        candidates = canonical.get((finding.file, finding.line, finding.snippet), [])
        if finding.rule_id == "SEC4-GH-008" and candidates:
            snippet = finding.snippet
            if snippet.count("${{") == 1 and snippet.count("}}") == 1:
                body = snippet.split("${{", 1)[1].split("}}", 1)[0].strip()
                if re.fullmatch(r"(?:inputs|github\.event\.inputs)\.[A-Za-z0-9_-]+", body):
                    if any(
                        all(
                            getattr(finding, name) == getattr(other, name)
                            for name in evidence_fields
                        )
                        and finding._input_script_sink == other._input_script_sink
                        for other in candidates
                    ):
                        continue
        kept.append(finding)
    return kept


def _bind_input_script_sinks(findings: list[Finding], content: str) -> None:
    """Bind narrow overlap witnesses to actual leaves of the scanned content.

    The legacy github-script walker can also match action-shaped text inside
    a run heredoc. Never treat its rule ID as proof of JavaScript ownership.
    Unsupported structural input keeps both findings rather than guessing.
    """
    pair = {"SEC4-GH-008", "SEC4-GH-025"}
    if not pair <= {finding.rule_id for finding in findings}:
        return
    from .parsers.structural import EventKind, walk_workflow
    from .workflow_aware_pattern import PredicateContext

    try:
        events = list(walk_workflow("anonymous.yml", content=content, recover=True))
        if any(event.kind is EventKind.CUTOFF for event in events):
            return
        leaves = tuple(event for event in events if event.kind is EventKind.LEAF_SCALAR)
        context = PredicateContext(leaves)
        owners: dict[int, tuple[str, int]] = {}
        for leaf in leaves:
            path = leaf.path
            if not (
                len(path) == 6
                and path[0] == "jobs"
                and isinstance(path[1], str)
                and path[2] == "steps"
                and isinstance(path[3], int)
                and path[4:] == ("with", "script")
            ):
                continue
            uses = context.step_uses(path) or ""
            if uses.split("@", 1)[0].strip().lower() != "actions/github-script":
                continue
            for line in [leaf.line, *(number for number, _ in leaf.block_lines or ())]:
                owners[line] = (path[1], path[3])
        for finding in findings:
            if finding.rule_id in pair:
                finding._input_script_sink = owners.get(finding.line)
    except Exception:
        # A failed optional proof must retain findings, never remove them.
        return


def _apply_discovery_confidence(findings: list[Finding], conf_map: dict[str, str]) -> None:
    """Tag each finding with the discovery confidence of its file and cap
    low-confidence findings at review-needed.

    A file admitted only by a weak path heuristic (a ``.gitlab/**`` glob
    pickup, a loose ``.groovy``) shouldn't drive a confident, score-affecting
    finding — even after the content gate, the path signal was weak and the
    file may be a fragment scanned out of context. Mutates in place. Findings
    whose file isn't in the map (e.g. cross-file corpus findings) default to
    "high" so nothing is silently downgraded.
    """
    for f in findings:
        c = conf_map.get(os.path.normpath(f.file), "high")
        f.discovery_confidence = c
        if c == "low":
            f.review_needed = True


def _is_jenkinsfile_name(name: str) -> bool:
    """Return True when ``name`` is a Jenkinsfile-shaped filename.

    Matches:
      * ``Jenkinsfile`` (exact, case-sensitive)
      * ``Jenkinsfile.<ext>`` for non-doc extensions (e.g.
        ``Jenkinsfile.groovy``, ``Jenkinsfile.ci``).  Doc-format
        extensions in :data:`_JENKINSFILE_DENIED_EXTS` are rejected.
      * ``Jenkinsfile_<suffix>`` / ``Jenkinsfile-<suffix>`` for
        operator-specific variants (``Jenkinsfile_k8s``,
        ``Jenkinsfile-prod``) — common in production setups.  Audit
        2026-05-18 found jenkinsci/jenkins.io ships ``Jenkinsfile_k8s``.
      * ``<name>.jenkinsfile`` — uncommon but documented in Jenkins
        editor-mode hints.

    Case-sensitive on the ``Jenkinsfile`` prefix because case-insensitive
    filesystems (Windows, macOS) would otherwise slurp
    ``jenkinsfile.adoc`` doc files.
    """
    if name == "Jenkinsfile":
        return True
    if name.startswith("Jenkinsfile") and len(name) > len("Jenkinsfile"):
        sep = name[len("Jenkinsfile")]
        if sep in "_-":
            return True
        if sep == ".":
            ext = name[len("Jenkinsfile.") :].lower()
            return bool(ext) and ext not in _JENKINSFILE_DENIED_EXTS
    return name.endswith(".jenkinsfile")


def _outside_repo_issue(path: str) -> SourceIssue:
    return SourceIssue(path, "The requested scan source resolves outside the repository.")


def _discover_jenkins_files(repo_path: str) -> tuple[list[str], list[SourceIssue]]:
    """Find Jenkins pipeline files and refused paths before inspecting their bytes."""
    files: list[str] = []
    issues: list[SourceIssue] = []
    excluded_segments = {"node_modules", ".git", "vendor", "__pycache__"}
    for root, dirs, names in os.walk(repo_path):
        # Include hidden configuration directories, prune dependencies and
        # avoid traversing a Windows junction into another source tree.
        dirs[:] = [
            name
            for name in dirs
            if name not in excluded_segments and is_within_repo(repo_path, os.path.join(root, name))
        ]
        in_jenkins_dir = "jenkins" in os.path.relpath(root, repo_path).split(os.sep)
        for name in names:
            named_pipeline = _is_jenkinsfile_name(name)
            if not named_pipeline and not (in_jenkins_dir and name.endswith(".groovy")):
                continue
            candidate = os.path.normpath(os.path.join(root, name))
            source_path = os.path.realpath(candidate)
            if not is_within_repo(repo_path, source_path):
                issues.append(_outside_repo_issue(candidate))
            elif named_pipeline or _groovy_looks_like_pipeline(source_path):
                files.append(candidate)
    return sorted(set(files)), sorted(issues, key=lambda issue: issue.source)


def detect_platform(repo_path: str, *, _jenkins_present: bool | None = None) -> Platform | None:
    """Auto-detect CI/CD platform from directory structure.

    Returns a single Platform when exactly one platform's signal is
    present.  Returns None when zero or two-or-more signals are
    +[Environment]::NewLine+    three platforms via ``discover_files``.
    three platforms via ``discover_files``.

    Prior to this change, the function short-circuited on the first
    detected platform in ``has_github → has_gitlab → has_jenkins``
    order, so any repo with both ``.github/workflows/`` and a
    ``Jenkinsfile`` (a common shape during migrations and in repos
    that publish via multiple CI systems) silently dropped the
    Jenkinsfile from scan coverage.  The existing
    ``has_github and has_gitlab`` special case is generalised here.
    """
    gh_dir = os.path.join(repo_path, ".github", "workflows")
    has_github = os.path.isdir(gh_dir) or any(
        os.path.isfile(os.path.join(repo_path, ".github", f"dependabot.{ext}"))
        for ext in ("yml", "yaml")
    )
    has_gitlab = bool(_discover_gitlab_entry_files(repo_path))
    if _jenkins_present is None:
        jenkins_files, jenkins_issues = _discover_jenkins_files(repo_path)
        _jenkins_present = bool(jenkins_files or jenkins_issues)
    has_codebuild = bool(_discover_codebuild_files(repo_path))

    detected: list[Platform] = []
    if has_github:
        detected.append(Platform.GITHUB)
    if has_gitlab:
        detected.append(Platform.GITLAB)
    if _jenkins_present:
        detected.append(Platform.JENKINS)
    if has_codebuild:
        detected.append(Platform.CODEBUILD)

    if len(detected) == 1:
        return detected[0]
    # Zero or multiple — caller probes every supported platform via discover_files
    return None


def discover_files(repo_path: str, platform: Platform) -> list[str]:
    """Find all CI/CD config files for a given platform."""
    files = []

    if platform == Platform.GITHUB:
        workflow_dir = os.path.join(repo_path, ".github", "workflows")
        if os.path.isdir(workflow_dir):
            files.extend(glob.glob(os.path.join(workflow_dir, "*.yml")))
            files.extend(glob.glob(os.path.join(workflow_dir, "*.yaml")))
        # Dependabot config — sibling file under .github/ — picked up
        # so the SEC8 dependabot rule family can audit it.  Other
        # GitHub rules' patterns won't match (no jobs:/steps:/uses:),
        # so the extra file in scope is a no-op for them.
        for ext in ("yml", "yaml"):
            dep = os.path.join(repo_path, ".github", f"dependabot.{ext}")
            if os.path.isfile(dep):
                files.append(dep)

    elif platform == Platform.GITLAB:
        inventory, _n_dynamic = _discover_gitlab_files(repo_path)
        files.extend(inventory.items)

    elif platform == Platform.JENKINS:
        jenkins_files, _ = _discover_jenkins_files(repo_path)
        return jenkins_files

    elif platform == Platform.CODEBUILD:
        files.extend(_discover_codebuild_files(repo_path))

    # Normalise separators before deduping.  Windows paths returned by
    # ``os.path.join`` use ``\`` while ``glob`` recursion can produce
    # the same file with mixed separators ("C:\repo/Jenkinsfile" vs
    # "C:\repo\Jenkinsfile"); ``set()`` would treat those as distinct
    # and a Jenkinsfile would be scanned twice, doubling findings.
    # ``os.path.normpath`` collapses to the platform's native form.
    return sorted({os.path.normpath(p) for p in files})


def _is_dependabot_config(filepath: str) -> bool:
    norm = os.path.normpath(filepath).replace(os.sep, "/")
    return norm.endswith(("/.github/dependabot.yml", "/.github/dependabot.yaml"))


def _rules_for_file(filepath: str, rules: list[Rule]) -> list[Rule]:
    if _is_dependabot_config(filepath):
        return [r for r in rules if r.id == "SEC8-GH-005"]
    return rules


def scan_repo(
    repo_path: str,
    rules: list[Rule],
    platform: Platform | None = None,
    *,
    explicit_github_repoctx: StaticGuardContext | None = None,
    max_scan_seconds: float | None = None,
    coalesce_overlaps: bool = True,
    respect_inline_suppressions: bool = True,
    gitlab_registry_job: GitLabRegistryJob | None = None,
) -> list[AuditReport]:
    """Scan an entire repository. Returns one report per platform detected.

    ``explicit_github_repoctx`` lets callers (the CLI's ``--github-repo``
    flag, in particular) override ``git remote`` auto-detection for the
    static-guard ``WorkflowContext`` on the GitHub scan path.  Useful
    when the directory is not a git checkout or its remote is not named
    ``origin``.  When omitted, auto-detection is used as before.

    Callers applying their own finding filters may set ``coalesce_overlaps``
    false, then call ``coalesce_input_script_findings`` after those filters
    and before baseline creation or diffing. Apply
    ``coalesce_gitlab_project_include_findings`` after baseline processing,
    before scoring or serialization, to retain both historical fingerprints.
    ``respect_inline_suppressions`` controls source-comment waivers separately
    for this scan, without changing configuration or semantic guard handling.
    """
    import sys as _sys

    validate_scan_seconds(max_scan_seconds)
    repo_path, explicit_files = _normalize_input_path(repo_path)
    if gitlab_registry_job is not None:
        if platform not in (None, Platform.GITLAB) or explicit_files:
            raise ValueError("GitLab job evidence requires a local GitLab repository scan")
        platform = Platform.GITLAB
    if not os.path.isdir(repo_path):
        report = AuditReport(repo_path=repo_path, platform=platform.value if platform else "")
        report.add(
            SourceIssue(
                repo_path, "Scan path is unavailable. Check that it exists and is accessible."
            ).finding()
        )
        report.summarize()
        return [report]
    # Explicit paths bypass discovery, so enforce the real-path boundary
    # before platform classification can inspect file content.
    explicit_issues = [
        _outside_repo_issue(path) for path in explicit_files if not is_within_repo(repo_path, path)
    ]
    if explicit_issues:
        report = AuditReport(repo_path=repo_path, platform=platform.value if platform else "")
        for issue in explicit_issues:
            report.add(issue.finding())
        report.summarize()
        return [report]
    if explicit_files:
        # Surface that we're operating in scoped mode so a misconfigured
        # caller doesn't conclude "clean" from "we only scanned 1 file".
        print(
            f"taintly: scoped to {len(explicit_files)} explicit file(s); "
            f"use the repo root for full coverage.",
            file=_sys.stderr,
        )

    reports = []

    jenkins_files: list[str] = []
    jenkins_issues: list[SourceIssue] = []
    if not explicit_files and platform in (None, Platform.JENKINS):
        jenkins_files, jenkins_issues = _discover_jenkins_files(repo_path)

    platforms_to_scan = []
    if platform:
        platforms_to_scan = [platform]
    else:
        jenkins_present = bool(jenkins_files or jenkins_issues)
        detected = detect_platform(
            repo_path, _jenkins_present=jenkins_present if not explicit_files else None
        )
        if detected:
            platforms_to_scan = [detected]
        else:
            for candidate_platform in Platform:
                if explicit_files:
                    present = any(
                        _file_matches_platform(path, candidate_platform) for path in explicit_files
                    )
                elif candidate_platform == Platform.JENKINS:
                    present = jenkins_present
                else:
                    present = bool(discover_files(repo_path, candidate_platform))
                if present:
                    platforms_to_scan.append(candidate_platform)

    if not platforms_to_scan:
        report = AuditReport(repo_path=repo_path)
        return [report]

    for plat in platforms_to_scan:
        report = AuditReport(repo_path=repo_path, platform=plat.value)
        platform_rules = [r for r in rules if r.platform == plat]
        n_dynamic_includes = 0
        gitlab_issues: tuple[SourceIssue, ...] = ()
        if explicit_files:
            # Scoped mode: caller named specific files; scan ONLY those
            # (and only the ones that match this platform).  The repo
            # root is still used so platform-aware context (path-based
            # rules, etc.) sees the file in its real location.
            files = [ef for ef in explicit_files if _file_matches_platform(ef, plat)]
        elif plat == Platform.GITLAB:
            inventory, n_dynamic_includes = _discover_gitlab_files(repo_path)
            files = list(inventory.items)
            gitlab_issues = inventory.issues
        elif plat == Platform.JENKINS:
            files = jenkins_files
        else:
            files = discover_files(repo_path, plat)
        report.files_scanned = len(files)
        report.rules_loaded = len(platform_rules)
        # Discovery-confidence map: findings on weakly-discovered files get
        # capped at review-needed by _apply_discovery_confidence below.
        if explicit_files and plat == Platform.GITLAB:
            discovery_conf = {os.path.normpath(f): "high" for f in files}
        else:
            discovery_conf = _discovery_confidence(repo_path, plat, files)

        source_issues = jenkins_issues if plat == Platform.JENKINS else gitlab_issues
        all_findings = [issue.finding() for issue in source_issues]
        if n_dynamic_includes and files:
            # Coverage disclosure: GitLab ``include: local:`` refs that
            # interpolate a runtime variable resolve only at pipeline-run
            # time, so their target is unknowable from static bytes.
            # Keep the aggregate disclosure attached to the primary file.
            all_findings.append(
                Finding(
                    rule_id="ENGINE-ERR",
                    severity=Severity.LOW,
                    title=(
                        f"{n_dynamic_includes} GitLab include(s) interpolate a "
                        "runtime variable and could not be resolved statically; "
                        "pipeline behind them was not scanned"
                    ),
                    description=(
                        "An ``include: local:`` path containing a CI/CD variable "
                        "or spec input ($VAR / ${VAR} / $[[ inputs.x ]]) only "
                        "resolves at pipeline-run time, so its target file is "
                        "unknowable from static bytes. The configuration "
                        "behind these dynamic includes was not scanned. If they "
                        "pull in security-relevant jobs, review those targets "
                        "manually or pin the include to a static path."
                    ),
                    file=files[0],
                )
            )
        if plat == Platform.GITHUB:
            if explicit_github_repoctx is not None:
                repoctx = explicit_github_repoctx
                report.repo_identity_source = "explicit"
            else:
                repoctx = detect_github_workflow_context(repo_path)
                if repoctx.repository:
                    report.repo_identity_source = "auto"
                else:
                    report.repo_identity_source = "unset"
            if repoctx.repository:
                report.repo_identity_value = repoctx.repository
        else:
            repoctx = None
        # Retain anchor telemetry for ContextPattern rules with a family.
        # It describes only this subset of rules and cannot prove a
        # family-wide negative result.
        from taintly.models import ContextPattern as _ContextPattern

        ctx_rules_by_family: dict[str, list[Rule]] = {}
        for r in platform_rules:
            if isinstance(r.pattern, _ContextPattern) and r.finding_family:
                ctx_rules_by_family.setdefault(r.finding_family, []).append(r)
        report.families_with_ctx_coverage = set(ctx_rules_by_family)

        # Auto-detect GitLab context from CI predefined variables when
        # taintly itself runs inside a GitLab CI job.  Outside that
        # environment every field is None and the result is
        # indistinguishable from ``GitLabContext()``, preserving the
        # conservative-by-default suppression path.
        if plat == Platform.GITLAB:
            gitlabctx = detect_gitlab_context()
            for field_name in ("pipeline_source", "commit_branch", "default_branch"):
                value = getattr(gitlabctx, field_name)
                if value:
                    report.gitlab_ctx_detected[field_name] = value
        else:
            gitlabctx = None
        # JenkinsContext is currently empty (reserved as a typed
        # extension point); ``evaluate_jenkins_when`` discards ctx.
        # We still instantiate one per-Jenkins-scan so downstream
        # callers that take ``JenkinsContext | None`` see the same
        # truthy-but-empty marker they did before.
        jenkinsctx = JenkinsContext() if plat == Platform.JENKINS else None
        capture_workflows = plat == Platform.GITHUB and any(
            isinstance(rule.pattern, CorpusPattern) for rule in platform_rules
        )
        workflow_dir = os.path.join(repo_path, ".github", "workflows")
        workflow_contents: dict[str, str] = {}
        workflow_reads: set[str] = set()
        for fpath in files:
            source_path = os.path.realpath(fpath) if plat == Platform.JENKINS else fpath
            if plat == Platform.JENKINS and not is_within_repo(repo_path, source_path):
                report.files_scanned -= 1
                all_findings.append(_outside_repo_issue(fpath).finding())
                continue
            file_rules = _rules_for_file(fpath, platform_rules)
            # Share the read across the scan and surface evaluation. For
            # captured workflows, a failed read cannot acquire a different
            # generation via a retry in either analysis pass.
            workflow_source = (
                capture_workflows
                and os.path.dirname(fpath) == workflow_dir
                and fpath.endswith((".yml", ".yaml"))
            )
            if workflow_source:
                workflow_reads.add(fpath)
            try:
                with open(source_path, encoding="utf-8", errors="replace") as _f:
                    _content = _f.read()
            except OSError as exc:
                if workflow_source or plat == Platform.JENKINS:
                    all_findings.append(_file_read_error(fpath, exc))
                    continue
                _content = None
            if workflow_source and _content is not None:
                workflow_contents[fpath] = _content
            all_findings.extend(
                scan_file(
                    fpath,
                    file_rules,
                    _content=_content,
                    repoctx=repoctx,
                    gitlabctx=gitlabctx,
                    jenkinsctx=jenkinsctx,
                    max_scan_seconds=max_scan_seconds,
                    respect_inline_suppressions=respect_inline_suppressions,
                )
            )
            # Legacy anchor telemetry (reusing the content read above).
            # No anchor match does not establish inapplicability.
            if ctx_rules_by_family and _content is not None:
                _lines = _content.splitlines()
                for family, fam_rules in ctx_rules_by_family.items():
                    if family in report.families_with_surface:
                        continue
                    for r in fam_rules:
                        pattern = r.pattern
                        if (
                            isinstance(pattern, _ContextPattern)
                            and pattern.count_anchor_matches(_content, _lines) > 0
                        ):
                            report.families_with_surface.add(family)
                            break
        # IAM context: only an exact local snapshot inline attachment and
        # owning credential configuration can raise the configured severity.
        # Lexical policy matches and effective AWS access remain review-needed.
        # GitHub-only (the rule is GH-platform).
        if plat == Platform.GITHUB:
            all_findings = enrich_pse_findings(all_findings, repo_path)
            # Scoped scans still need sibling workflows as context. Capture each
            # of those once, without promoting it to a per-file scan target.
            if capture_workflows and explicit_files:
                for path in discover_files(repo_path, Platform.GITHUB):
                    if os.path.dirname(path) != workflow_dir or path in workflow_reads:
                        continue
                    try:
                        with open(path, encoding="utf-8", errors="replace") as source:
                            workflow_contents[path] = source.read()
                    except OSError as exc:
                        all_findings.append(_file_read_error(path, exc))
            # Both passes consume the same captured workflows. Each gets a
            # fresh corpus because callbacks can mutate its summaries.
            summary_cache: dict[str, tuple[str, WorkflowSummary]] = {}
            all_findings.extend(
                _run_corpus_rules(
                    repo_path,
                    platform_rules,
                    _summary_cache=summary_cache,
                    _contents=workflow_contents,
                )
            )
            # B3 composer pass: re-invoke corpus rules whose
            # finding_family is "chain-composition", this time with
            # the full per-file + corpus findings list seeded as EDB.
            # These rules read prior findings via composer.run_composer
            # and emit composite (CHAIN-GH-1xx) findings.
            all_findings.extend(
                _run_corpus_rules(
                    repo_path,
                    platform_rules,
                    prior_findings=list(all_findings),
                    composer_only=True,
                    _summary_cache=summary_cache,
                    _contents=workflow_contents,
                )
            )
            # A0: a composite must not silently outrank the per-file guard
            # calibration of the leg it was built on — propagate the leg's
            # low-exploitability + caveat onto the composite (never suppress).
            _propagate_guard_calibration_to_composites(all_findings)
        if plat == Platform.GITLAB and not explicit_files:
            # Explicit selection promises only the named files. The GitLab
            # corpus independently selects a repository entry point.
            # GitLab CHAIN composer pass: build the GitLabWorkflowCorpus
            # (entry file + resolved local includes) once per scan and
            # run any rule whose pattern is a GitLabCorpusPattern.
            # Mirrors the GH _run_corpus_rules shape; per-file rules
            # are unaffected because GitLabCorpusPattern.check stubs to [].
            all_findings.extend(
                _run_gitlab_corpus_rules(repo_path, platform_rules, gitlab_registry_job)
            )
        # Order matters: drop superseded same-line duplicates first so
        # the project-scope dedup sees the post-supersedes finding set
        # (otherwise a superseded finding could "win" the project-scope
        # first-seen slot and silently mask the canonical finding).
        _apply_discovery_confidence(all_findings, discovery_conf)
        all_findings = _dedupe_supersedes(all_findings, platform_rules)
        if coalesce_overlaps:
            if plat == Platform.GITLAB:
                all_findings = coalesce_gitlab_project_include_findings(all_findings)
            all_findings = coalesce_input_script_findings(all_findings)
        source_errors: set[tuple[str, str, int, str]] = set()
        for f in _dedupe_project_scope(all_findings):
            if f._source_acquisition_issue:
                error_key = (f.file, f.title, f.line, f.description)
                if error_key in source_errors:
                    continue
                source_errors.add(error_key)
            report.add(f)

        report.summarize()
        reports.append(report)

    return reports


def _run_corpus_rules(
    repo_path: str,
    rules: list[Rule],
    *,
    prior_findings: list[Finding] | None = None,
    composer_only: bool = False,
    _summary_cache: dict[str, tuple[str, WorkflowSummary]] | None = None,
    _contents: Mapping[str, str] | None = None,
) -> list[Finding]:
    """Build a WorkflowCorpus and run every CorpusPattern rule against it.

    Returns the findings list (already wrapped in :class:`Finding` with
    the rule's metadata).  No-op when no CorpusPattern rules are loaded;
    the corpus build is then skipped entirely so non-cross-file users
    don't pay the walk cost.

    Composer pass: when ``composer_only=True`` we ONLY run rules tagged
    ``"chain-composition"`` in ``Rule.composition_tags`` (the CHAIN-GH-1xx
    composer family).  Their callbacks read ``corpus._prior_findings``
    to compose new findings from existing ones; we smuggle the prior
    list onto the corpus object so the regular CorpusPattern contract
    stays unchanged.

    Routing is keyed on ``composition_tags`` — NOT the reporting
    ``finding_family`` — so a family rename for presentation can never
    silently re-route the composer (R5/P3.1a decoupling).
    """
    from .local_call_graph import share_local_flows

    corpus_rules = [r for r in rules if isinstance(r.pattern, CorpusPattern)]
    if composer_only:
        corpus_rules = [r for r in corpus_rules if "chain-composition" in r.composition_tags]
    else:
        # Non-composer pass: exclude composer rules so they only fire
        # in the dedicated post-pass with the seeded findings list.
        corpus_rules = [r for r in corpus_rules if "chain-composition" not in r.composition_tags]
    if not corpus_rules:
        return []

    if _contents is None and _summary_cache is None:
        corpus = build_corpus(repo_path)
    else:
        corpus = build_corpus(repo_path, _summary_cache=_summary_cache, _contents=_contents)
    if prior_findings is not None:
        # Smuggled onto the corpus object for composer rules to read.
        corpus._prior_findings = prior_findings  # type: ignore[attr-defined]
    findings: list[Finding] = []
    composer_cache: AbstractContextManager[None] = nullcontext()
    if composer_only:
        from .composer import composer_execution_structure_cache

        composer_cache = composer_execution_structure_cache()
    with composer_cache, scan_session(), share_local_flows(corpus):
        for rule in corpus_rules:
            # The isinstance(r.pattern, CorpusPattern) filter above
            # guarantees this method exists; assert the narrow type
            # for mypy without paying a runtime check at the call.
            corpus_pattern = rule.pattern
            assert isinstance(corpus_pattern, CorpusPattern)  # nosec B101
            try:
                hits = corpus_pattern.check_corpus(corpus)
            except Exception as e:
                findings.append(
                    Finding(
                        rule_id="ENGINE-ERR",
                        severity=Severity.INFO,
                        title=f"Corpus rule {rule.id} failed: {e}",
                        description=str(e),
                        file=repo_path,
                    )
                )
                continue
            source_gaps: dict[str, list[str]] = {}
            for hit in hits:
                if isinstance(hit, CorpusAnalysisGap):
                    source_gaps.setdefault(hit.file, []).append(f"Line {hit.line}: {hit.reason}")
                    continue
                # A corpus callback may emit a 4-tuple to override the
                # static rule title per-finding (e.g. XF-GH-004 names the
                # specific pwn-request event that fired). mypy narrows the
                # tuple union by length.
                evidence = hit if isinstance(hit, CorpusEvidence) else None
                if isinstance(hit, CorpusEvidence):
                    filepath, line_num, snippet, title = hit.file, hit.line, hit.snippet, hit.title
                elif len(hit) == 4:
                    filepath, line_num, snippet, title = hit
                else:
                    filepath, line_num, snippet = hit
                    title = rule.title
                family = rule.finding_family or classify_rule(rule.id, rule.owasp_cicd)
                confidence = rule.confidence or default_confidence(rule.id)
                review_needed = rule.review_needed or default_review_needed(rule.id)
                path_narrative = evidence.threat_narrative if evidence is not None else ""
                if evidence is not None:
                    review_needed = review_needed or evidence.review_needed
                # Cross-file findings don't have a single workflow_context
                # to derive exploitability from — the rule's own logic is
                # the exploitability gate.  Default to "medium" so the
                # reporter doesn't downrank the finding without basis.
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        severity=rule.severity,
                        title=title,
                        description=rule.description,
                        file=filepath,
                        line=line_num,
                        snippet=snippet,
                        remediation=evidence.remediation
                        if evidence is not None
                        else rule.remediation,
                        reference=rule.reference,
                        owasp_cicd=rule.owasp_cicd,
                        stride=rule.stride,
                        threat_narrative=path_narrative or rule.threat_narrative,
                        _path_threat_narrative=bool(path_narrative),
                        incidents=rule.incidents,
                        origin="cross-workflow",
                        finding_family=family,
                        composition_tags=rule.composition_tags,
                        confidence=confidence,
                        exploitability="medium",
                        review_needed=review_needed,
                        context_notes=list(evidence.context_notes) if evidence is not None else [],
                        context_tags=list(evidence.context_tags) if evidence is not None else [],
                        calibration_reason=evidence.calibration_reason
                        if evidence is not None
                        else "",
                    )
                )
            for filepath, reasons in source_gaps.items():
                # Redact each source reference before joining independent gaps.
                reasons_text = "\n".join(
                    dict.fromkeys(redact_snippet(reason) for reason in reasons)
                )
                findings.append(SourceIssue(filepath, f"Rule {rule.id}.\n{reasons_text}").finding())
    return findings


def _run_gitlab_corpus_rules(
    repo_path: str, rules: list[Rule], registry_job: GitLabRegistryJob | None = None
) -> list[Finding]:
    """Build a GitLabWorkflowCorpus and run every GitLabCorpusPattern
    rule against it.

    Mirrors :func:`_run_corpus_rules` but for the GitLab side.  Returns
    findings already wrapped in :class:`Finding` with the rule's
    metadata.  No-op when no GitLabCorpusPattern rules are loaded; the
    corpus build is then skipped entirely so non-cross-file GL scans
    don't pay the walk cost.
    """
    from .gitlab_workflow_corpus import (
        GitLabCorpusMatches,
        GitLabCorpusPattern,
        build_gitlab_corpus,
    )

    corpus_rules = [r for r in rules if isinstance(r.pattern, GitLabCorpusPattern)]
    if not corpus_rules and registry_job is None:
        return []

    corpus = build_gitlab_corpus(repo_path)
    findings = [
        issue.finding()
        for issue in sorted(corpus.issues, key=lambda item: (item.source, item.reason))
    ]
    registry_gap: str | None = "No supported root-config path belongs to this GitLab registry job"
    with scan_session():
        for rule in corpus_rules:
            corpus_pattern = rule.pattern
            assert isinstance(corpus_pattern, GitLabCorpusPattern)  # nosec B101
            try:
                hits = corpus_pattern.check_corpus(corpus)
            except Exception as e:
                findings.append(
                    Finding(
                        rule_id="ENGINE-ERR",
                        severity=Severity.INFO,
                        title=f"GitLab corpus rule {rule.id} failed: {e}",
                        description=str(e),
                        file=repo_path,
                    )
                )
                continue
            for filepath, line_num, snippet in hits:
                key = (filepath, line_num, snippet)
                notes = (
                    list(hits.notes.get(key, ())) if isinstance(hits, GitLabCorpusMatches) else []
                )
                tags: list[str] = []
                if registry_job is not None and isinstance(hits, GitLabCorpusMatches):
                    path = hits.registry_paths.get(key)
                    workflow = corpus.by_filepath(filepath)
                    if (
                        path is not None
                        and path.job == registry_job.job_name
                        and workflow is not None
                    ):
                        try:
                            observation = registry_job.observe(
                                Path(repo_path).absolute(),
                                Path(filepath).absolute(),
                                workflow.content,
                                path,
                            )
                        except RegistryJobError as exc:
                            registry_gap = str(exc)
                        else:
                            notes.append(observation.note)
                            tags.append(observation.tag)
                            registry_gap = None
                family = rule.finding_family or classify_rule(rule.id, rule.owasp_cicd)
                confidence = rule.confidence or default_confidence(rule.id)
                review_needed = rule.review_needed or default_review_needed(rule.id)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        severity=rule.severity,
                        title=rule.title,
                        description=rule.description,
                        file=filepath,
                        line=line_num,
                        snippet=snippet,
                        remediation=rule.remediation,
                        reference=rule.reference,
                        owasp_cicd=rule.owasp_cicd,
                        stride=rule.stride,
                        threat_narrative=rule.threat_narrative,
                        incidents=rule.incidents,
                        origin="cross-workflow",
                        finding_family=family,
                        composition_tags=rule.composition_tags,
                        confidence=confidence,
                        exploitability="medium",
                        review_needed=review_needed,
                        context_notes=notes,
                        context_tags=tags,
                    )
                )
    if registry_job is not None and registry_gap is not None:
        findings.append(
            SourceIssue(
                repo_path,
                f"GitLab registry evidence for project {registry_job.project_id}, "
                f"job {registry_job.job_id} is unresolved: {registry_gap}",
            ).finding()
        )
    return findings
