"""Owned GitLab project include checks and the historical SEC8 identity."""

import re
from collections import Counter

from taintly.gitlab_workflow_corpus import inspect_gitlab_include_refs
from taintly.models import IncompletePatternMatches, SequencePattern

# Keep the old decision boundary for historical IDs and baseline fingerprints.
# The result cannot establish an include, its ownership, or its ref.
_LEGACY_SELECTOR = SequencePattern(
    pattern_a=r"^\s+(?:-\s*)?project:\s+['\"]?[a-zA-Z0-9]",
    absent_within=r"ref:\s+['\"]?[a-f0-9]{40}['\"]?",
    requires_within=r"\bfile\s*:",
    lookahead_lines=4,
    exclude=[r"^\s*#"],
)


_INVENTORY_KINDS = frozenset({"project", "component"})


class _IncludeInventoryPattern:
    """List configured external includes from their owning YAML declarations."""

    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        return self.check_with_filepath(content, lines, ".gitlab-ci.yml")

    def check_with_filepath(
        self, content: str, lines: list[str], filepath: str
    ) -> list[tuple[int, str]]:
        if not filepath.lower().endswith((".yml", ".yaml")):
            return []
        refs, unresolved = inspect_gitlab_include_refs(
            filepath, content, inventory_kinds=_INVENTORY_KINDS
        )
        refs = [ref for ref in refs if ref.kind in _INVENTORY_KINDS and 0 < ref.line <= len(lines)]
        occurrences = Counter(ref.line for ref in refs)
        matches = [
            (
                ref.line,
                lines[ref.line - 1].strip()
                if occurrences[ref.line] == 1
                else f"{ref.kind}: {ref.target}",
            )
            for ref in refs
        ]
        if unresolved:
            return IncompletePatternMatches(
                matches, reason="GitLab external include declaration could not be fully resolved"
            )
        return matches


class _IncludeProjectMutableRefPattern:
    """Check the revision selector of each owned include:project item."""

    def self_test_mutation_applicable(self, source: str, mutant: str, operator: str) -> bool:
        # Removing the required separator from a block project entry makes
        # it a plain scalar. Padding or editing a flow mapping is still tested.
        return not (
            operator == "whitespace_pad"
            and mutant == source.replace(": ", ":")
            and re.search(r"(?m)^include:\n[ \t]*-[ \t]+project: \S", source)
        )

    def check_with_filepath(
        self, content: str, lines: list[str], filepath: str
    ) -> list[tuple[int, str]]:
        if not filepath.lower().endswith((".yml", ".yaml")):
            return []
        return self.check(content, lines)

    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        refs, unresolved = inspect_gitlab_include_refs(".gitlab-ci.yml", content)
        matches = [
            (ref.line, lines[ref.line - 1].strip())
            for ref in refs
            if ref.is_unpinned_project and 0 < ref.line <= len(lines)
        ]
        if unresolved:
            return IncompletePatternMatches(
                matches, reason="GitLab project include revision could not be resolved"
            )
        return matches


class _LegacyProjectIncludePattern:
    """Keep the legacy ID only where it applied to a supported owned match."""

    _owned = _IncludeProjectMutableRefPattern()

    def check(self, content: str, lines: list[str]) -> list[tuple[int, str]]:
        return self.check_with_filepath(content, lines, ".gitlab-ci.yml")

    def check_with_filepath(
        self, content: str, lines: list[str], filepath: str
    ) -> list[tuple[int, str]]:
        owned = self._owned.check_with_filepath(content, lines, filepath)
        if not owned:
            return owned
        legacy_matches = set(_LEGACY_SELECTOR.check(content, lines))
        retained = [match for match in owned if match in legacy_matches]
        if isinstance(owned, IncompletePatternMatches):
            return IncompletePatternMatches(retained, reason=owned.reason)
        return retained
