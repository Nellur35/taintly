"""Check direct development requirements against the hashed CI lock."""

from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent


def _read_requirements(path: Path) -> list[Requirement]:
    requirements = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "--hash=sha256:")):
            continue
        requirement = Requirement(line.removesuffix("\\").rstrip())
        if requirement.url:
            raise ValueError(f"{path.name} uses an unsupported direct URL for {requirement.name}")
        requirements.append(requirement)
    return requirements


def _active(requirements, environment):
    return [
        req for req in requirements if req.marker is None or req.marker.evaluate(environment)
    ]


def mismatches(
    manifest: Path, lock: Path, environment: Mapping[str, str] | None = None
) -> list[str]:
    """Check direct requirement coverage for the current CI interpreter."""
    env = default_environment() if environment is None else environment
    direct = _active(_read_requirements(manifest), env)
    locked = _active(_read_requirements(lock), env)
    versions = defaultdict(list)
    for pin in locked:
        versions[canonicalize_name(pin.name)].append(pin)

    problems = []
    for required in direct:
        pins = versions[canonicalize_name(required.name)]
        location = f"{env['sys_platform']} Python {env['python_full_version']}: {required.name}"
        if len(pins) != 1:
            problems.append(f"{location}: expected one lock entry, found {len(pins)}")
            continue
        specifiers = list(pins[0].specifier)
        if len(specifiers) != 1 or specifiers[0].operator != "==":
            problems.append(f"{location}: lock must use one exact version")
            continue
        try:
            version = Version(specifiers[0].version)
        except ValueError:
            problems.append(f"{location}: lock must use one exact version")
            continue
        if not required.specifier.contains(version):
            problems.append(f"{location}: lock selects {version}, requires {required.specifier}")
    return problems


def main() -> int:
    try:
        problems = mismatches(ROOT / "requirements-dev.in", ROOT / "requirements-dev.lock")
    except (OSError, ValueError) as exc:
        print(f"Could not check the development lock: {exc}")
        return 1
    if problems:
        print("\n".join(problems))
        print("Regenerate requirements-dev.lock using the command in requirements-dev.in.")
        return 1
    print("Direct development requirements agree with the CI lock.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
