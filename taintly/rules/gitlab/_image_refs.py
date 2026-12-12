"""Shared structural selector reading for GitLab CI images and services."""

import re

from taintly.models import IncompletePatternMatches
from taintly.parsers.structural import EventKind, walk_workflow

_IMAGE_VARIABLE_RE = re.compile(r"(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})\Z")
_IMAGE_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}\Z")
_LITERAL_IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*\Z")
_NON_IMAGE_OWNERS = frozenset({"variables", "stages", "include", "cache", "workflow", "services"})


class GitlabUnpinnedImagePattern:
    """Inspect owned GitLab job and service image scalars.

    This checks the configured reference. A variable supplying the whole image
    or a nonliteral digest cannot be resolved from this scalar alone.
    """

    def __init__(self, *, latest_only: bool = False) -> None:
        self.latest_only = latest_only
        self.rule_id = "SEC8-GL-001" if latest_only else "SEC3-GL-005"

    def self_test_mutation_applicable(self, source: str, mutant: str, operator: str) -> bool:
        # Removing the space after YAML mapping keys changes them into plain
        # scalars; the mutated text is not a semantically equivalent image job.
        return not (
            operator == "whitespace_pad" and ": " in source and mutant == source.replace(": ", ":")
        )

    def check_with_filepath(
        self, content: str, lines: list[str], filepath: str
    ) -> list[tuple[int, str]]:
        # scan_file's broad rule-pack gate also sends Jenkinsfiles here.
        # Product scans select rules by platform; the single-file contract
        # deliberately accepts generic .yml fixture names as GitLab YAML.
        if not filepath.lower().endswith((".yml", ".yaml")):
            return []
        return self.check(content, lines)

    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        if "image" not in content and (self.latest_only or "services" not in content):
            return []
        matches: list[tuple[int, str]] = []
        incomplete_yaml = False
        unresolved_lines: set[int] = set()
        events = tuple(
            walk_workflow(
                ".gitlab-ci.yml", content=content, include_keys=True, include_merge_origins=True
            )
        )
        explicit_keys = {
            event.path
            for event in events
            if event.kind is EventKind.MAP_KEY and not event.merge_origins
        }
        for event in events:
            if event.kind in {EventKind.ERROR, EventKind.CUTOFF}:
                incomplete_yaml = True
                continue
            if event.kind is not EventKind.LEAF_SCALAR or event.value is None:
                continue
            path = event.path
            is_image = (
                path == ("image",)
                or path == ("image", "name")
                or (len(path) == 2 and path[1] == "image")
                or (len(path) == 3 and path[1:] == ("image", "name"))
            )
            service_tail = path[1:] if path and path[0] == "services" else path[2:]
            is_service = (
                (path and path[0] == "services") or (len(path) > 1 and path[1] == "services")
            ) and (
                (len(service_tail) == 1 and isinstance(service_tail[0], int))
                or (
                    len(service_tail) == 2
                    and isinstance(service_tail[0], int)
                    and service_tail[1] == "name"
                )
            )
            if not (is_image or (is_service and not self.latest_only)):
                continue
            if not isinstance(path[0], str) or (
                path[0] in _NON_IMAGE_OWNERS and not (is_service and path[0] == "services")
            ):
                continue
            if any(base + (key,) in explicit_keys for base, key in event.merge_origins):
                continue
            reference = event.value.strip()
            if not reference or _IMAGE_VARIABLE_RE.fullmatch(reference):
                unresolved_lines.add(event.line)
                continue
            if _IMAGE_DIGEST_RE.search(reference):
                continue
            if "@" in reference:
                # An expression or unsupported digest syntax is not evidence
                # that the effective image is either pinned or unpinned.
                unresolved_lines.add(event.line)
                continue
            if self.latest_only:
                # A variable may select a different tag. A registry port, in
                # contrast, appears before the last slash and is not a tag.
                if not _LITERAL_IMAGE_RE.fullmatch(reference):
                    unresolved_lines.add(event.line)
                    continue
                image_name = reference.rsplit("/", 1)[-1]
                _, separator, tag = image_name.rpartition(":")
                if not image_name or (separator and not tag):
                    unresolved_lines.add(event.line)
                    continue
                if separator and tag != "latest":
                    continue
            if 0 < event.line <= len(lines):
                matches.append((event.line, lines[event.line - 1].strip()))
        reasons = []
        if incomplete_yaml:
            reasons.append("GitLab YAML could not be fully read")
        if unresolved_lines:
            first_lines = sorted(line for line in unresolved_lines if line > 0)
            display_lines = ", ".join(str(line) for line in first_lines[:5])
            locations = "line" if len(first_lines) == 1 else "lines"
            location = f" at source {locations} {display_lines}" if display_lines else ""
            if len(first_lines) > 5:
                location += " and additional lines"
            reasons.append(
                f"image reference could not be resolved{location}. "
                "Check the reference and variable values for this pipeline"
            )
        if reasons:
            return IncompletePatternMatches(
                matches,
                reason=f"{self.rule_id}: " + "; ".join(reasons),
            )
        return matches
