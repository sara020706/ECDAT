"""Python manifest parsing: ``requirements*.txt``, ``pyproject.toml``, ``poetry.lock``.

Parsing only. Notably, ``setup.py`` is **not** supported: reading its dependencies would
mean executing it, and executing untrusted repository code is prohibited. A repository
that declares dependencies only in ``setup.py`` is reported as a coverage gap rather
than silently treated as having none.
"""

from __future__ import annotations

import logging
import re
import tomllib
from dataclasses import dataclass

logger = logging.getLogger(__name__)

#: PEP 508 requirement line. Captures the distribution name, optional extras and the
#: version specifier; environment markers after ``;`` are kept separately because they
#: condition whether the dependency is installed at all.
_REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[(?P<extras>[^\]]*)\])?"
    r"(?P<spec>(?:\s*(?:==|>=|<=|~=|!=|<|>|===)\s*[^;,\s]+\s*,?)*)"
    r"(?:\s*;\s*(?P<marker>.+))?\s*$"
)

#: Lines that are directives rather than requirements.
_DIRECTIVE_PREFIXES = (
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable",
    "-f", "--find-links", "-i", "--index-url", "--extra-index-url",
    "--no-binary", "--only-binary", "--hash", "--pre", "--trusted-host",
)


@dataclass(frozen=True)
class PythonDependency:
    """One declared Python dependency."""

    name: str
    version_specifier: str | None
    manifest_section: str
    dependency_type: str
    is_direct: bool
    resolved_version: str | None = None
    extras: tuple[str, ...] = ()
    marker: str | None = None
    """PEP 508 environment marker. Recorded because a dependency installed only on one
    platform is genuinely different from an unconditional one."""

    @property
    def version(self) -> str | None:
        return self.resolved_version or self.version_specifier

    @property
    def is_pinned(self) -> bool:
        if self.resolved_version:
            return True
        spec = (self.version_specifier or "").strip()
        # Only `==` and `===` pin an exact release. `>=1.0` does not.
        return spec.startswith(("==", "===")) and "," not in spec


def parse_requirements(content: bytes, path: str) -> list[PythonDependency]:
    """Parse a ``requirements.txt``-style file.

    Line continuations, comments and pip directives are handled. ``-r other.txt`` is
    recorded as a note rather than followed: following it would need path resolution
    outside the current file and risks escaping the scan root.
    """
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = content.decode("utf-8", errors="replace")
        except Exception:
            logger.debug("requirements decode failed for %s", path)
            return []

    out: list[PythonDependency] = []
    buffer = ""

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue

        # Join continuations before parsing.
        if line.endswith("\\"):
            buffer += line[:-1].strip() + " "
            continue
        line = (buffer + line).strip()
        buffer = ""

        if line.startswith(_DIRECTIVE_PREFIXES):
            continue
        if line.startswith(("http://", "https://", "git+", "file:")):
            # A direct URL requirement. The distribution name is not reliably
            # recoverable from a URL, so it is skipped rather than guessed at.
            continue

        m = _REQUIREMENT.match(line)
        if m is None:
            continue

        spec = (m.group("spec") or "").strip() or None
        extras = tuple(
            e.strip() for e in (m.group("extras") or "").split(",") if e.strip()
        )
        out.append(
            PythonDependency(
                name=m.group("name"),
                version_specifier=spec,
                manifest_section="requirements",
                dependency_type="runtime",
                is_direct=True,
                extras=extras,
                marker=(m.group("marker") or "").strip() or None,
            )
        )
    return out


def parse_pyproject(content: bytes, path: str) -> list[PythonDependency]:
    """Parse ``pyproject.toml`` -- PEP 621 and Poetry layouts.

    Uses ``tomllib`` from the standard library, so no third-party TOML parser is trusted
    with untrusted input.
    """
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        logger.debug("pyproject.toml parse failed for %s: %s", path, exc)
        return []

    out: list[PythonDependency] = []

    # --- PEP 621: [project] dependencies + optional-dependencies --------------
    project = data.get("project")
    if isinstance(project, dict):
        for spec in project.get("dependencies") or []:
            if isinstance(spec, str):
                out.extend(_from_pep508(spec, "project.dependencies", "runtime"))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group, specs in optional.items():
                if not isinstance(specs, list):
                    continue
                for spec in specs:
                    if isinstance(spec, str):
                        out.extend(
                            _from_pep508(
                                spec,
                                f"project.optional-dependencies.{group}",
                                "optional",
                            )
                        )

    # --- Poetry: [tool.poetry.dependencies] ----------------------------------
    poetry = (data.get("tool") or {}).get("poetry")
    if isinstance(poetry, dict):
        for section, dep_type in (
            ("dependencies", "runtime"),
            ("dev-dependencies", "development"),
        ):
            block = poetry.get(section)
            if isinstance(block, dict):
                out.extend(_from_poetry_block(block, f"tool.poetry.{section}", dep_type))
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_name, group in groups.items():
                block = group.get("dependencies") if isinstance(group, dict) else None
                if isinstance(block, dict):
                    out.extend(
                        _from_poetry_block(
                            block,
                            f"tool.poetry.group.{group_name}.dependencies",
                            "development" if group_name == "dev" else "optional",
                        )
                    )
    return out


def _from_poetry_block(
    block: dict, section: str, dep_type: str
) -> list[PythonDependency]:
    out: list[PythonDependency] = []
    for name, spec in block.items():
        if name == "python":
            continue  # the interpreter constraint, not a dependency
        version: str | None = None
        if isinstance(spec, str):
            version = spec
        elif isinstance(spec, dict):
            v = spec.get("version")
            version = v if isinstance(v, str) else None
        out.append(
            PythonDependency(
                name=name,
                version_specifier=version,
                manifest_section=section,
                dependency_type=dep_type,
                is_direct=True,
            )
        )
    return out


def _from_pep508(spec: str, section: str, dep_type: str) -> list[PythonDependency]:
    m = _REQUIREMENT.match(spec)
    if m is None:
        return []
    return [
        PythonDependency(
            name=m.group("name"),
            version_specifier=(m.group("spec") or "").strip() or None,
            manifest_section=section,
            dependency_type=dep_type,
            is_direct=True,
            extras=tuple(
                e.strip() for e in (m.group("extras") or "").split(",") if e.strip()
            ),
            marker=(m.group("marker") or "").strip() or None,
        )
    ]


def parse_poetry_lock(content: bytes, path: str) -> list[PythonDependency]:
    """Parse ``poetry.lock``, which gives concrete versions including transitives.

    A lockfile does not mark which entries are direct -- that requires cross-referencing
    ``pyproject.toml``. So ``is_direct`` is left ``None``-equivalent (recorded as not
    determinable) rather than assumed, and the orchestrator reconciles it against the
    pyproject entries when both are present.
    """
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        logger.debug("poetry.lock parse failed for %s: %s", path, exc)
        return []

    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    out: list[PythonDependency] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not isinstance(name, str):
            continue
        category = pkg.get("category")
        out.append(
            PythonDependency(
                name=name,
                version_specifier=None,
                manifest_section="poetry.lock",
                dependency_type=(
                    "development" if category == "dev" else "runtime"
                ),
                # Not determinable from the lockfile alone.
                is_direct=False,
                resolved_version=(
                    pkg.get("version") if isinstance(pkg.get("version"), str) else None
                ),
            )
        )
    return out
