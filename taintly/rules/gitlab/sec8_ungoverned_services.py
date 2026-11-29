"""GitLab CI SEC-8 rules — Ungoverned Usage of 3rd Party Services.

Covers the Docker image used as the CI execution environment (global and
job-level `image:`) and external CI configuration included via `project:`.

In GitLab CI, the `image:` key defines the Docker container every job runs
inside — it is the execution environment, not just a tool. A compromised
or unexpectedly-updated image has access to all job secrets, variables,
artefacts, and the GitLab token. This makes image pinning more critical
in GitLab than in GitHub Actions (where job containers are optional).
"""

from taintly.models import Platform, Rule, SequencePattern, Severity
from taintly.rules.gitlab._image_refs import GitlabUnpinnedImagePattern

RULES: list[Rule] = [
    # =========================================================================
    # SEC8-GL-001: Global or job image with :latest or no tag
    # =========================================================================
    Rule(
        id="SEC8-GL-001",
        title="GitLab CI image uses mutable :latest tag or has no version tag",
        severity=Severity.HIGH,
        platform=Platform.GITLAB,
        owasp_cicd="CICD-SEC-8",
        description=(
            "A GitLab CI global, default or job-level image declaration selects the latest "
            "tag explicitly or by omitting a tag. The registry can supply a different image "
            "when that tag changes. This finding identifies the configured reference. "
            "The effective image, actual execution and access to credentials depend on "
            "the selected job and its runtime settings."
        ),
        pattern=GitlabUnpinnedImagePattern(latest_only=True),
        remediation=(
            "Pin the image to a SHA256 digest for a reproducible execution environment:\n"
            "  image: ubuntu@sha256:abc123...   # was ubuntu:latest\n\n"
            "Or specify an explicit version tag as a minimum:\n"
            "  image: ubuntu:22.04\n\n"
            "Find the current digest:\n"
            "  docker pull ubuntu:latest && docker inspect ubuntu:latest | grep RepoDigests\n\n"
            "For CI templates, consider using a private registry mirror with image scanning "
            "and approval workflows before promoting new versions."
        ),
        reference="https://docs.gitlab.com/ee/ci/docker/using_docker_images.html",
        test_positive=[
            "image: ubuntu:latest",
            "default:\n  image: python:latest",
            "build:\n  image: ubuntu",
            "build:\n  image:\n    name: registry.example:5000/team/base",
            "build:\n  image:\n    name: ubuntu:latest",
        ],
        test_negative=[
            "image: ubuntu:22.04",
            "image: python:3.11-slim",
            "image: ubuntu:latest@sha256:" + "a" * 64,
            "build:\n  services:\n    - postgres:latest",
            "build:\n  script: |\n    echo 'image: ubuntu:latest'",
            "build:\n  artifacts:\n    name: ubuntu:latest",
            "  # image: ubuntu:latest",
        ],
        stride=["T"],
        threat_narrative=(
            "If the selected job runs this image and the latest tag has moved, the job "
            "can run a different image without a CI configuration change. If the "
            "replacement is malicious, it can access only the data and credentials "
            "made available to that job. The configuration does not establish that "
            "the tag moved or that the image ran."
        ),
        confidence="high",
    ),
    # =========================================================================
    # SEC8-GL-002 was a near-perfect duplicate of SEC3-GL-002 (same
    # SequencePattern, same severity, same remediation in spirit). Both
    # fired on every ``include: project:`` without a pinned ref. The
    # distinction was OWASP-category framing (SEC-8 ungoverned-services
    # vs SEC-3 supply-chain) but at the line level it produced 2x the
    # findings on the same workflow line.  Removed after a 1:1 line
    # overlap with SEC3-GL-002 was confirmed.  Use SEC3-GL-002.
    # =========================================================================
    Rule(
        id="SEC8-GL-002",
        title="External CI configuration included from project without pinned ref",
        severity=Severity.HIGH,
        platform=Platform.GITLAB,
        owasp_cicd="CICD-SEC-8",
        description=(
            "A GitLab CI `include: project:` directive pulls CI configuration from an "
            "external project without specifying a commit SHA as the `ref:`. If `ref:` "
            "is omitted, GitLab retrieves the file from the project's `HEAD`; an explicit "
            "branch or tag ref selects that named ref, which is not necessarily the default "
            "branch. Branch and tag refs can move or be retargeted, so the included "
            "configuration may change as the referenced ref changes. "
            "Pin to a full 40-character commit SHA so the included configuration is "
            "immutable and auditable."
        ),
        pattern=SequencePattern(
            # Fires when `project:` appears in an include block but is NOT followed
            # by a `ref:` containing a full 40-char commit SHA within the next 4 lines.
            pattern_a=r"^\s+(?:-\s*)?project:\s+['\"]?[a-zA-Z0-9]",
            absent_within=r"ref:\s+['\"]?[a-f0-9]{40}['\"]?",
            # Scope to `include: project:` only. An include item ALWAYS carries
            # `file:`; a `trigger: project:` (branch-pinned downstream pipeline)
            # and `needs: project:` (cross-project artifact dep) do not — and
            # those are legitimate, not unpinned includes. Requiring `file:`
            # drops that false-positive class (the same one SEC3-GL-002's walker
            # migration closed; this SequencePattern had reintroduced it).
            requires_within=r"\bfile\s*:",
            lookahead_lines=4,
            exclude=[r"^\s*#"],
        ),
        remediation=(
            "Pin the included configuration to a commit SHA:\n\n"
            "include:\n"
            "  - project: my-group/shared-ci\n"
            "    ref: abc123def456abc123def456abc123def456abc1   # was: main\n"
            "    file: /templates/default.yml\n\n"
            "Find the current SHA:\n"
            "  git ls-remote https://gitlab.com/my-group/shared-ci refs/heads/main"
        ),
        reference="https://docs.gitlab.com/ee/ci/yaml/includes.html",
        test_positive=[
            "include:\n  - project: my-group/shared-ci\n    file: /templates/ci.yml",
            "include:\n  - project: org/ci-templates\n    ref: main\n    file: /ci.yml",
            "include:\n  - project: org/ci-templates\n    ref: v1.2.3\n    file: /ci.yml",
        ],
        test_negative=[
            "include:\n  - project: org/ci-templates\n"
            "    ref: abc123def456abc123def456abc123def456abc1\n    file: /ci.yml",
            "include:\n  - remote: https://example.com/ci.yml",
            "include:\n  - local: /templates/ci.yml",
            # trigger: project: is a downstream-pipeline trigger (branch-pinned,
            # legitimate) — no file:, so it must NOT fire as an unpinned include.
            "trigger:\n  - project: org/downstream\n    branch: main",
            # needs: project: is a cross-project artifact dependency — no file:.
            "needs:\n  - project: org/upstream\n    job: build\n    ref: main\n    artifacts: true",
        ],
        stride=["T", "E"],
        threat_narrative=(
            "If the referenced branch or tag moves, the included configuration used by "
            "later pipeline creation can change. The impact depends on the included "
            "configuration and on who can change or use that ref. This include alone does "
            "not establish that a particular job runs or that protected variables are "
            "available; GitLab limits protected variables to eligible protected-branch or "
            "protected-tag pipelines, with additional conditions for merge-request "
            "pipelines."
        ),
        confidence="high",
    ),
]
